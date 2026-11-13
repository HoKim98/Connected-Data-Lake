//! Native catalog operations on the existing filesystem submission queues.
//! A native mount retains its source root for its complete queue session.
use super::{Location, native_path};
mod consts;

use alloc::{boxed::Box, vec::Vec};
use consts::*;
use serde_json::{Value, json};
#[cfg(target_os = "linux")]
use wasm_direct_core::{
    RuntimeBuilder,
    thread::pool::{PoolBuilder, ThreadArgs, ThreadPool},
};
use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind, bail},
    fd::{AsRawFd, RawFd},
    fs::{File, FileMetadata, FileOptions, FileType},
    path::PathBuf,
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};
use wasm_direct_fs_driver::{
    filesystem::{Metadata, WriteResult},
    remote::Command,
};
use wasm_direct_fs_websocket::{Reply, wire::MAX_DATA};

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이
// 해당 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는
// 식으로 작업 큐를 구성해 처리해야 한다."
pub(crate) struct Queue {
    requests: TypedTx<Request, RawFd>,
    virtual_filesystem: bool,
    #[cfg(target_os = "linux")]
    _worker: Option<ThreadPool<Start>>,
}

#[cfg(target_os = "linux")]
struct Start {
    source: Location,
    store: Option<wasm_direct_fs::Filesystem>,
    started: TypedTx<Result<TypedTx<Request, RawFd>>>,
}

enum Request {
    Execute {
        metadata: Value,
        data: Vec<u8>,
        completion: TypedTx<Result<Reply>>,
    },
    Close {
        completion: TypedTx<Result<()>>,
    },
}

struct Owner {
    source: Location,
    store: Option<wasm_direct_fs::Filesystem>,
    root: PathBuf,
}

impl Queue {
    pub(super) async fn new(
        source: Location,
        store: Option<wasm_direct_fs::Filesystem>,
    ) -> Result<Self> {
        let virtual_filesystem = store.is_some();
        let (requests, _) = Self::owner(source, store).await?;
        Ok(Self {
            requests,
            virtual_filesystem,
            #[cfg(target_os = "linux")]
            _worker: None,
        })
    }

    // 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기"
    // A mounted source can itself contain another mounted filesystem. Its
    // native metadata waits belong to a core worker while the resident and
    // the other source queues continue completing their WebSocket requests.
    #[cfg(target_os = "linux")]
    pub(super) async fn mounted(
        source: Location,
        store: Option<wasm_direct_fs::Filesystem>,
        runtime: RuntimeBuilder,
    ) -> Result<Self> {
        let virtual_filesystem = store.is_some();
        let started = builtins::pipe::pipe2(REPLY_DEPTH).await?;
        let worker = PoolBuilder {
            cpu_affinity: false,
            max_local_threads: WORKER_THREADS,
            rt: runtime,
        }
        .build(run)
        .await?;
        worker
            .send(Start {
                source,
                store,
                started: started.tx,
            })
            .await?;
        let answer = crate::task::receive(&started.rx).await;
        let closed = started.rx.close().await;
        let requests = answer??;
        closed?;
        Ok(Self {
            requests,
            virtual_filesystem,
            _worker: Some(worker),
        })
    }

    async fn owner(
        source: Location,
        store: Option<wasm_direct_fs::Filesystem>,
    ) -> Result<(
        TypedTx<Request, RawFd>,
        crate::task::LocalJoinHandle<Result<()>>,
    )> {
        let owner = Owner {
            root: native_path(&source.root)?,
            source,
            store,
        };
        crate::task::owner(REQUEST_DEPTH, move |requests| {
            process(owner, requests)
        })
        .await
    }

    pub(crate) fn is_virtual(&self) -> bool {
        self.virtual_filesystem
    }

    pub(crate) async fn execute(
        &self,
        metadata: &Value,
        data: &[u8],
    ) -> Result<Reply> {
        let completion = builtins::pipe::pipe2(REPLY_DEPTH).await?;
        self.requests
            .send(Request::Execute {
                metadata: metadata.clone(),
                data: data.to_vec(),
                completion: completion.tx,
            })
            .await?;
        let result = crate::task::receive(&completion.rx).await?;
        completion.rx.close().await?;
        result
    }

    pub(crate) async fn close(&self) -> Result<()> {
        let completion = builtins::pipe::pipe2(REPLY_DEPTH).await?;
        self.requests
            .send(Request::Close {
                completion: completion.tx,
            })
            .await?;
        let result = crate::task::receive(&completion.rx).await?;
        completion.rx.close().await?;
        result
    }
}

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
#[cfg(target_os = "linux")]
async fn run(args: ThreadArgs<Start>) -> Result<()> {
    let Start {
        source,
        store,
        started,
    } = args.signal.next().await?;
    let result = crate::task::run(async move {
        let owner = Owner {
            root: native_path(&source.root)?,
            source,
            store,
        };
        let requests = builtins::pipe::pipe2(REQUEST_DEPTH).await;
        let endpoint = requests.as_ref().map(|queue| queue.tx.detach());
        let sent = started.send(endpoint.map_err(Clone::clone)).await;
        let closed = started.close().await;
        let requests = requests?;
        sent.and(closed)?;
        Box::pin(process(owner, requests)).await
    })
    .await;
    let closed = args.signal.close().await;
    result.and(closed)
}

async fn process(
    mut owner: Owner,
    requests: TypedPipe2<Request>,
) -> Result<()> {
    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
    while let Ok(request) = requests.rx.next().await {
        match request {
            Request::Execute {
                metadata,
                data,
                completion,
            } => {
                let result = owner.execute(&metadata, &data).await;
                let _ = completion.send(result).await;
                let _ = completion.close().await;
            }
            Request::Close { completion } => {
                let read = requests.rx.close().await;
                let write = requests.tx.close().await;
                let closed = read.and(write);
                let _ = completion.send(closed).await;
                let _ = completion.close().await;
                return Ok(());
            }
        }
    }
    let read = requests.rx.close().await;
    let write = requests.tx.close().await;
    read.and(write)
}

impl Owner {
    // 교시: "사용자는 컨트롤러를 설치하는 것으로, 해당 PC 의 모든 권한을
    // 제공하는 것에 동의한 것이다."
    // 교시: "여기서 성능이란 대역폭과 지연시간을 의미한다."
    // The session already owns this source. Native filesystem operations
    // resolve its relative names and links under the installed controller.
    fn path(&self, path: &str) -> Result<PathBuf> {
        Ok(self.root.join(super::name(path)?))
    }

    // 교시: "Windows/Linux 에서의 마운트 빨리 구현해라."
    // 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket 만
    // 허용하고, 예외는 없다."
    async fn execute(&mut self, request: &Value, data: &[u8]) -> Result<Reply> {
        let source = &self.source;
        if let Some(store) = self.store {
            let filesystem =
                wasm_direct_fs_driver::filesystem::Filesystem::from_store(
                    store,
                    source.read_only,
                );
            return wasm_direct_fs_driver::remote::execute(
                &filesystem,
                request,
                data,
            )
            .await;
        }
        // 교시: "직접 화면과 로그를 보면서 제어하는 방식만 허용한다."
        #[cfg(feature = "lifecycle-trace")]
        let started = crate::telemetry::now();
        let result = self.execute_inner(request, data).await;
        #[cfg(feature = "lifecycle-trace")]
        trace(request, &result, started).await;
        result
    }

    async fn execute_inner(
        &mut self,
        request: &Value,
        data: &[u8],
    ) -> Result<Reply> {
        let source = &self.source;
        let command: Command = serde_json::from_value(request.clone())?;
        if data.len() > MAX_DATA
            || !data.is_empty() && !matches!(&command, Command::Write { .. })
        {
            return Err(ErrorKind::InvalidInput.into());
        }
        if source.read_only
            && matches!(
                &command,
                Command::Create { .. }
                    | Command::Write { .. }
                    | Command::Mkdir { .. }
                    | Command::Remove { .. }
                    | Command::Rename { .. }
            )
        {
            return Err(ErrorKind::ReadOnlyFilesystem.into());
        }
        let mut bytes = Vec::new();
        let metadata = match command {
            Command::Stat { path } => {
                let path = self.path(&path)?;
                let metadata = cfg_select! {
                    windows => super::windows::metadata(&path).await?,
                    _ => {{
                        let stat = builtins::fs::statx(&path).await?;
                        if !matches!(
                            stat.ty(),
                            FileType::File | FileType::Directory
                        ) {
                            bail!(
                                PermissionDenied,
                                "the exported entry is not a file or directory"
                            );
                        }
                        Metadata {
                            directory: matches!(stat.ty(), FileType::Directory),
                            size: stat.size,
                            created_ms: 0,
                            modified_ms: stat.last_modified()?.as_millisecond(),
                            reparse_tag: None,
                        }
                    }}
                };
                serde_json::to_value(metadata)?
            }
            #[cfg(windows)]
            Command::Reparse { path } => {
                // 교시: "마운트 드라이버는 NVMe-over-WebSocket,
                // FS-over-WebSocket 만 허용하고, 예외는 없다."
                bytes =
                    crate::platform::path::reparse(&self.path(&path)?).await?;
                Value::Null
            }
            Command::List { path, offset } => {
                let path = self.path(&path)?;
                // 교시: "파일시스템이든 파일 목록이든 뭐든 로드 분명 즉각
                // 하라고 했을텐데?" Native directory
                // enumeration carries the metadata needed by
                // the mounted directory; no second
                // open is required per entry.
                let mut entries = cfg_select! {
                    windows => super::windows::entries(&path).await?,
                    _ => super::native::list(&path, true)
                        .await?
                        .into_iter()
                        .map(|entry| {
                            (
                                entry.name,
                                Metadata {
                                    directory: entry.directory,
                                    size: entry.size.unwrap_or(0),
                                    created_ms: 0,
                                    modified_ms: entry.modified.unwrap_or(0),
                                    reparse_tag: None,
                                },
                            )
                        })
                        .collect::<Vec<_>>(),
                };
                entries.sort_by(|left, right| left.0.cmp(&right.0));
                let total = entries.len();
                let entries = entries
                    .into_iter()
                    .skip(offset)
                    .take(LIST_PAGE)
                    .collect::<Vec<_>>();
                let next = (offset.saturating_add(entries.len()) < total)
                    .then_some(offset + entries.len());
                json!({"entries":entries,"next":next})
            }
            Command::Read {
                path,
                offset,
                length,
            } => {
                if length > MAX_DATA as u64 {
                    bail!(
                        InvalidInput,
                        "filesystem read exceeds its queue limit"
                    );
                }
                let path = self.path(&path)?;
                let file =
                    File::open(&path, FileOptions::default().read_only())
                        .await?;
                let answer = async {
                    if !matches!(file.metadata.ty(), FileType::File) {
                        bail!(
                            PermissionDenied,
                            "the exported entry is not a regular file"
                        );
                    }
                    let offset = i64::try_from(offset)
                        .map_err(|_| ErrorKind::InvalidInput)?;
                    // 교시: "모든 권한과 기능이 콘솔에서 제어할 수 있어야
                    // 하며"
                    // fs::File::read_buf uses the size captured at open.
                    // Native streams and growing files complete at their
                    // current EOF, so submit the requested range directly.
                    builtins::pipe::pread(
                        file.as_raw_fd(),
                        offset,
                        &mut bytes,
                        length,
                        false,
                    )
                    .await
                }
                .await;
                let closed = file.close().await;
                answer?;
                closed?;
                Value::Null
            }
            Command::Capacity => json!([
                source.total_bytes.unwrap_or(0),
                source.available_bytes.unwrap_or(0)
            ]),
            Command::Create { path, mode } => {
                let path = self.path(&path)?;
                let file = File::open(
                    &path,
                    FileOptions::default().read_write().create(),
                )
                .await?;
                // 교시: "당연히 브라우저에서 '마운트'를 누르고 읽기/쓰기가
                // 잘 작동되는지 검증해야 하며"
                // The new file carries the creator's permission bits.
                let result = cfg_select! {
                    unix => libc::mode_t::try_from(mode)
                        .map_err(|_| Error::from(ErrorKind::InvalidInput))
                        .and_then(|mode| {
                            // SAFETY: the descriptor remains open for the
                            // native permission update.
                            if unsafe { libc::fchmod(file.as_raw_fd(), mode) }
                                == 0
                            {
                                Ok(())
                            } else {
                                Err(Error::last_os_error())
                            }
                        }),
                    windows => {{
                        let _ = mode;
                        Ok(())
                    }}
                };
                result.and(file.close().await)?;
                Value::Null
            }
            Command::Write {
                path,
                options,
                length,
            } => {
                let path = self.path(&path)?;
                // 교시: "당연히 브라우저에서 '마운트'를 누르고 읽기/쓰기가
                // 잘 작동되는지 검증해야 하며"
                // Each write owns its native handle through flush and close.
                // Projected drives require no separate file-ID capability.
                let file =
                    File::open(&path, FileOptions::default().read_write())
                        .await?;
                let result = async {
                    // The queue task owns append offsets and constrained
                    // writes.
                    // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를
                    // 통해서만 가능하고, 예외는 없다."
                    let size = if options.append || options.constrained {
                        file.metadata.size
                    } else {
                        0
                    };
                    let offset =
                        if options.append { size } else { options.offset };
                    let data = if options.constrained {
                        &data[..data
                            .len()
                            .min(size.saturating_sub(offset) as usize)]
                    } else {
                        data
                    };
                    let count = if data.is_empty() {
                        0
                    } else {
                        file.write_to(
                            i64::try_from(offset)
                                .map_err(|_| ErrorKind::InvalidInput)?,
                            data,
                        )
                        .await?
                    };
                    if let Some(length) = length {
                        resize(file.as_raw_fd(), length)?;
                    }
                    let stat = metadata(&path).await?;
                    Ok::<_, Error>(serde_json::to_value(WriteResult {
                        written: count as usize,
                        metadata: Metadata {
                            directory: false,
                            size: stat.size,
                            created_ms: 0,
                            modified_ms: stat.last_modified()?.as_millisecond(),
                            reparse_tag: None,
                        },
                    })?)
                }
                .await;
                let flushed = file.flush().await;
                let closed = file.close().await;
                let result = result?;
                flushed?;
                closed?;
                result
            }
            Command::Mkdir { path } => {
                let path = self.path(&path)?;
                builtins::fs::mkdir(&path, DIRECTORY, false).await?;
                Value::Null
            }
            Command::Remove { path, directory } => {
                let path = self.path(&path)?;
                if directory {
                    builtins::fs::rmdir(&path).await?;
                } else {
                    builtins::fs::unlink(&path).await?;
                }
                Value::Null
            }
            Command::Rename { path, destination } => {
                let from = self.path(&path)?;
                let to = self.path(&destination)?;
                builtins::fs::rename(&from, &to).await?;
                Value::Null
            }
            // Every completed write has already flushed its native handle.
            Command::Sync => Value::Null,
        };
        Ok(Reply {
            metadata,
            data: bytes,
        })
    }
}

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고,
// 예외는 없다."
// Opening through eDMA follows the same link target as the completed write.
async fn metadata(path: &PathBuf) -> Result<FileMetadata> {
    let file = File::open(path, FileOptions::default().read_only()).await?;
    let metadata = file.metadata;
    file.close().await?;
    Ok(metadata)
}

#[cfg(feature = "lifecycle-trace")]
async fn trace(request: &Value, result: &Result<Reply>, started: Option<u64>) {
    let elapsed = started.zip(crate::telemetry::now()).map(|(start, end)| {
        end.saturating_sub(start) / NANOSECONDS_PER_MICROSECOND
    });
    let message = alloc::format!(
        "filesystem queue: {} {} {} us={elapsed:?} error={:?}\n",
        if result.is_ok() { "complete" } else { "error" },
        request["command"].as_str().unwrap_or_default(),
        request["path"].as_str().unwrap_or_default(),
        result.as_ref().err(),
    );
    let _ = builtins::pipe::write(
        message.as_bytes(),
        STDERR,
        message.len() as u64,
        false,
    )
    .await;
}

// 교시: "Windows/Linux 에서의 마운트 빨리 구현해라."
// Set the native EOF without replacing the inode that applications hold open.
fn resize(fd: RawFd, length: u64) -> Result<()> {
    let length = i64::try_from(length).map_err(|_| ErrorKind::InvalidInput)?;
    cfg_select! {
        unix => {
            // SAFETY: the caller retains the open file through this operation.
            if unsafe { libc::ftruncate(fd, length) } != 0 {
                return Err(Error::last_os_error());
            }
        }
        windows => {
            use windows_sys::Win32::Storage::FileSystem::*;
            let handle =
                core::ptr::without_provenance_mut(fd.cast_unsigned() as usize);
            // SAFETY: core owns this native handle. Set EOF on that same locked
            // file without reopening the pathname or transferring ownership.
            unsafe {
                let eof = FILE_END_OF_FILE_INFO { EndOfFile: length };
                let result = SetFileInformationByHandle(
                    handle,
                    FileEndOfFileInfo,
                    (&eof as *const FILE_END_OF_FILE_INFO).cast(),
                    size_of::<FILE_END_OF_FILE_INFO>() as u32,
                );
                if result == 0 {
                    return Err(Error::last_os_error());
                }
            }
        }
    }
    Ok(())
}
