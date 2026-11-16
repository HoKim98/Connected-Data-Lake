//! Filesystem bandwidth and completion latency through native core workers.
use super::{host_path, locations, name, native_path};
use crate::{Settings, telemetry};
use alloc::{format, vec::Vec};
use serde::Serialize;
use serde_json::{Value, json};
use wasm_direct_console::{Document, identity};
use wasm_direct_core::{
    RuntimeBuilder,
    buf::{BufDyn, PagedBytesMut},
    builtins,
    error::{ErrorKind, bail},
    fs::{File, FileOptions},
    path::PathBuf,
    pipe::TypedTx,
    result::Result,
    thread::pool::{PoolBuilder, ThreadArgs, ThreadPool},
};

// 교시: "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의 벤치마킹 시
// 각각 H/W 성능과 드라이버 성능을 거의 동일하게 최대한 낼 수 있어야 하며,
// 여기서 성능이란 대역폭과 지연시간을 의미한다."
#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct Sample {
    bytes: u64,
    operations: u64,
    latency_ns: u64,
    maximum_ns: u64,
    flush_ns: u64,
    started_ns: u64,
    finished_ns: u64,
}

impl Sample {
    fn merge(&mut self, other: Self) {
        if self.operations == 0 {
            self.started_ns = other.started_ns;
        } else {
            self.started_ns = self.started_ns.min(other.started_ns);
        }
        self.finished_ns = self.finished_ns.max(other.finished_ns);
        self.bytes += other.bytes;
        self.operations += other.operations;
        self.latency_ns += other.latency_ns;
        self.maximum_ns = self.maximum_ns.max(other.maximum_ns);
        self.flush_ns += other.flush_ns;
    }
}

enum Command {
    Run {
        path: PathBuf,
        bytes: u64,
        chunk: usize,
        write: bool,
        direct: bool,
        complete: TypedTx<Result<Sample>>,
    },
    Stop,
}

fn now() -> Result<u64> {
    telemetry::now().ok_or_else(|| ErrorKind::InvalidData.into())
}

// File lifetime and reads/writes follow core's FileSrc and FileSink. A worker
// retains its aligned buffer and descriptor for the complete measured phase.
async fn measure(
    path: &PathBuf,
    bytes: u64,
    chunk: usize,
    write: bool,
    direct: bool,
) -> Result<Sample> {
    let mut buffer = PagedBytesMut::new(chunk);
    buffer.fill(0);
    if write {
        builtins::clock::fill_random(&mut buffer).await?;
    }
    let options = if write {
        FileOptions::default().write_only().create()
    } else {
        FileOptions::default().read_only()
    };
    let options = if direct { options.direct() } else { options };
    let file = File::open(path, options).await?;
    let result: Result<Sample> = async {
        let mut sample = Sample {
            started_ns: now()?,
            ..Sample::default()
        };
        while sample.bytes < bytes {
            let length = (bytes - sample.bytes).min(chunk as u64);
            let offset = i64::try_from(sample.bytes)
                .map_err(|_| ErrorKind::InvalidInput)?;
            if !write {
                buffer.clear();
            }
            let before = now()?;
            let count = if write {
                file.write_to(offset, &buffer[..length as usize]).await?
            } else {
                file.read_buf(&mut buffer, offset, length).await?
            };
            let latency = now()?.saturating_sub(before);
            if count == 0 {
                bail!(UnexpectedEof, "filesystem measurement ended early");
            }
            sample.bytes += count;
            sample.operations += 1;
            sample.latency_ns += latency;
            sample.maximum_ns = sample.maximum_ns.max(latency);
        }
        if write {
            let before = now()?;
            file.flush().await?;
            sample.flush_ns = now()?.saturating_sub(before);
        }
        sample.finished_ns = now()?;
        Ok(sample)
    }
    .await;
    let closed = file.close().await;
    let sample = result?;
    closed?;
    Ok(sample)
}

async fn worker(args: ThreadArgs<Command>) -> Result<()> {
    loop {
        match args.signal.next().await? {
            Command::Run {
                path,
                bytes,
                chunk,
                write,
                direct,
                complete,
            } => {
                let result = measure(&path, bytes, chunk, write, direct).await;
                let sent = complete.send(result).await;
                let closed = complete.close().await;
                sent?;
                closed?;
            }
            Command::Stop => return args.signal.close().await,
        }
    }
}

async fn phase(
    pool: &ThreadPool<Command>,
    paths: &[PathBuf],
    bytes: u64,
    chunk: usize,
    write: bool,
    direct: bool,
) -> Result<Sample> {
    let mut pending = Vec::with_capacity(paths.len());
    let mut fault = None;
    for path in paths {
        let pipe = builtins::pipe::pipe2(1).await?;
        let result = pool
            .send(Command::Run {
                path: path.clone(),
                bytes,
                chunk,
                write,
                direct,
                complete: pipe.tx,
            })
            .await;
        if let Err(error) = result {
            let _ = pipe.rx.close().await;
            fault = Some(error);
            break;
        }
        pending.push(pipe.rx);
    }
    let mut sample = Sample::default();
    for reply in pending {
        let result = reply.next().await.and_then(|sample| sample);
        let closed = reply.close().await;
        match result {
            Ok(value) => sample.merge(value),
            Err(error) => fault = Some(error),
        }
        if let Err(error) = closed {
            fault = Some(error);
        }
    }
    if let Some(error) = fault {
        return Err(error);
    }
    Ok(sample)
}

async fn run(
    runtime: &RuntimeBuilder,
    root: &PathBuf,
    threads: usize,
    bytes: u64,
    chunk: usize,
    direct: bool,
) -> Result<Value> {
    // 교시: "쓰레드의 수를 조정해 100GbE 이상의 고성능 환경에서의 벤치마킹과
    // 대역폭 천장 도달이 가능해야 한다."
    let pool = PoolBuilder {
        cpu_affinity: false,
        max_local_threads: threads,
        rt: runtime.clone(),
    }
    .build(worker)
    .await?;
    let paths: Vec<_> = (0..threads)
        .map(|index| root.join(&format!("{index}")))
        .collect();
    let result: Result<Value> = async {
        let write = phase(&pool, &paths, bytes, chunk, true, direct).await?;
        let read = phase(&pool, &paths, bytes, chunk, false, direct).await?;
        Ok(json!({"read":read,"write":write}))
    }
    .await;
    for _ in 0..threads {
        pool.send(Command::Stop).await?;
    }
    drop(pool);
    let mut cleanup = Ok(());
    for path in paths {
        if let Err(error) = builtins::fs::unlink(&path).await {
            if *error.kind() != ErrorKind::NotFound {
                cleanup = Err(error);
            }
        }
    }
    let value = result?;
    cleanup?;
    Ok(value)
}

pub(super) async fn execute(
    settings: &Settings,
    document: &Document,
    scope: Option<&str>,
    request: &Value,
    runtime: &RuntimeBuilder,
) -> Result<Value> {
    let location_id = scope
        .or_else(|| request["location"].as_str())
        .ok_or(ErrorKind::InvalidInput)?;
    let location = locations(settings, document, Some(location_id))
        .await?
        .into_iter()
        .next()
        .ok_or(ErrorKind::NotFound)?;
    let path = name(request["path"].as_str().unwrap_or_default())?;
    let threads = usize::try_from(
        request["threads"].as_u64().ok_or(ErrorKind::InvalidInput)?,
    )
    .map_err(|_| ErrorKind::InvalidInput)?;
    let bytes = request["bytes"].as_u64().ok_or(ErrorKind::InvalidInput)?;
    let chunk = usize::try_from(
        request["chunk"].as_u64().ok_or(ErrorKind::InvalidInput)?,
    )
    .map_err(|_| ErrorKind::InvalidInput)?;
    if threads == 0
        || bytes == 0
        || chunk == 0
        || chunk % 4096 != 0
        || bytes % chunk as u64 != 0
        || bytes > i64::MAX as u64
    {
        return Err(ErrorKind::InvalidInput.into());
    }
    let mounted = document
        .mounts
        .values()
        .any(|mount| mount.resource == location.id && mount.state == "mounted");
    let mut original = None;
    if mounted {
        if let Some(point) = document
            .resources
            .get(&location.id)
            .and_then(|resource| resource.details["mountPoint"].as_str())
        {
            let mut source = location.clone();
            source.root = PathBuf::try_from(point)?;
            original =
                Some(native_path(&host_path(&source, path, false).await?)?);
        }
    }
    let root = native_path(&host_path(&location, path, false).await?)?;
    let mut random = [0; 16];
    builtins::clock::fill_random(&mut random).await?;
    random[6] = (random[6] & 15) | 64;
    random[8] = (random[8] & 63) | 128;
    let uuid = identity::native(&wasm_direct_fs::hex(&random))
        .ok_or(ErrorKind::InvalidData)?;
    let directory = format!(".cdl-benchmark-{uuid}");
    let root = root.join(&directory);
    builtins::fs::mkdir(&root, 0o700, false).await?;
    let result: Result<Value> = async {
        let baseline = if let Some(original) = original {
            Some(run(runtime, &original.join(&directory), threads, bytes, chunk, false).await?)
        } else {
            None
        };
        let measured = run(runtime, &root, threads, bytes, chunk, mounted).await?;
        Ok(json!({"resource":location.id,"threads":threads,"bytesPerThread":bytes,
            "chunk":chunk,"mounted":mounted,"sourceCache":true,
            "clientCache":!mounted,"baseline":baseline,"measured":measured}))
    }
    .await;
    let removed = builtins::fs::rmdir(&root).await;
    let value = result?;
    removed?;
    Ok(value)
}
