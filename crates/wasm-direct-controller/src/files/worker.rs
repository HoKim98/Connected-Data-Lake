//! File operations use a core worker while the resident serves mount queues.
mod consts;
#[cfg(target_os = "linux")]
mod linux;

use crate::Settings;
use alloc::{boxed::Box, string::String, vec::Vec};
use consts::*;
use serde_json::Value;
use wasm_direct_console::{Document, User};
use wasm_direct_core::{
    RuntimeBuilder, builtins,
    fd::RawFd,
    future::LocalJoinHandle,
    pipe::{TypedPipe2, TypedTx},
    result::Result,
    thread::pool::{PoolBuilder, ThreadArgs, ThreadPool},
};
use wasm_direct_fs_websocket::Reply;

enum Command {
    Execute {
        settings: Settings,
        user: User,
        document: Document,
        location: Option<String>,
        request: Value,
        bytes: Vec<u8>,
        runtime: RuntimeBuilder,
        complete: TypedTx<Result<Reply>>,
    },
    Stop {
        complete: TypedTx<bool>,
    },
    Barrier {
        complete: TypedTx<bool>,
    },
    Done,
}

struct Start {
    done: TypedTx<Command, RawFd>,
    started: TypedTx<Result<TypedTx<Command, RawFd>>>,
}

type Worker = (TypedTx<Command, RawFd>, ThreadPool<Start>);

// 교시: "비동기 엔진, 문법 체계, 정렬 체계, 코딩 체계는 wasm-direct-core 의
// eDMA 체계를 따르라."
// 교시: "브라우저에서 '마운트'를 누르고 읽기/쓰기가 잘 작동되는지 검증해야"
// Native volume queries can enter the mounted driver. The WebSocket peer
// must retain its own runtime so that it can complete those same queries.
pub(crate) struct Operations {
    _work: LocalJoinHandle<Result<()>>,
    requests: TypedTx<Command, RawFd>,
    runtime: RuntimeBuilder,
}

impl Operations {
    // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고, 여러 작업이 동시에
    // 닥쳐 바쁠 땐 스케줄러가 자동으로 busy-poll 을 하므로"
    // The resident owner receives every operation. It opens the worker
    // thread with the first operation and retires it once every admitted
    // operation has answered, so idle receives stay on the resident.
    pub(crate) async fn new(runtime: RuntimeBuilder) -> Result<Self> {
        let builder = runtime.clone();
        let (requests, work) =
            crate::task::owner(REQUEST_DEPTH, move |requests| {
                own(builder, requests)
            })
            .await?;
        Ok(Self {
            _work: work,
            requests,
            runtime,
        })
    }

    pub(crate) async fn execute(
        &self,
        settings: &Settings,
        user: &User,
        document: &Document,
        location: Option<&str>,
        request: &Value,
        bytes: &[u8],
    ) -> Result<Reply> {
        let reply = builtins::pipe::pipe2(REPLY_DEPTH).await?;
        let submitted = self
            .requests
            .send(Command::Execute {
                settings: settings.clone(),
                user: user.clone(),
                document: document.clone(),
                location: location.map(String::from),
                request: request.clone(),
                bytes: bytes.to_vec(),
                runtime: self.runtime.clone(),
                complete: reply.tx,
            })
            .await;
        let result = match submitted {
            Ok(()) => crate::task::receive(&reply.rx)
                .await
                .and_then(|result| result),
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        let result = result?;
        closed?;
        Ok(result)
    }

    // 교시: "마운트 해제 등 관리는 모두 이 대시보드에서 할 수 있어야 한다."
    pub(crate) async fn drain(&self) -> Result<()> {
        let reply = builtins::pipe::pipe2(REPLY_DEPTH).await?;
        self.requests
            .send(Command::Barrier { complete: reply.tx })
            .await?;
        let result = crate::task::receive(&reply.rx).await;
        let closed = reply.rx.close().await;
        result?;
        closed
    }

    // 교시: "사용자가 직접 종료하거나 장소를 떠나기 전까진 반드시
    // 연결되어있어야 한다."
    pub(crate) async fn is_idle(&self) -> Result<bool> {
        self.drain().await?;
        Ok(true)
    }

    pub(crate) async fn close(&self) -> Result<()> {
        let reply = builtins::pipe::pipe2(REPLY_DEPTH).await?;
        self.requests
            .send(Command::Stop { complete: reply.tx })
            .await?;
        let result = crate::task::receive(&reply.rx).await;
        let closed = reply.rx.close().await;
        result?;
        closed
    }
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
// The owner holds the worker thread while an admitted operation is
// outstanding. Each answered operation returns Done through this queue.
async fn own(
    runtime: RuntimeBuilder,
    requests: TypedPipe2<Command>,
) -> Result<()> {
    let done = requests.tx.detach();
    let mut opened = None::<Worker>;
    let mut outstanding = 0_usize;
    let mut retiring = crate::task::Retiring::new();
    let answer: Result<TypedTx<bool>> = async {
        loop {
            retiring.reap().await;
            let command = requests.rx.next().await?;
            match command {
                Command::Execute { .. } => {
                    let (worker, pool) = match opened.take() {
                        Some(worker) => worker,
                        None => start(runtime.clone(), done.clone()).await?,
                    };
                    worker.send(command).await?;
                    outstanding += 1;
                    opened = Some((worker, pool));
                }
                Command::Stop { complete } => {
                    if let Some((worker, pool)) = opened.take() {
                        retiring.push(retire(worker, pool));
                    }
                    return Ok(complete);
                }
                // 교시: "마운트 해제 등 관리는 모두 이 대시보드에서 할 수
                // 있어야 한다." A barrier follows the admitted operations.
                Command::Barrier { complete } => match &opened {
                    Some((worker, _)) => {
                        worker.send(Command::Barrier { complete }).await?;
                    }
                    None => retiring.complete(complete, true),
                },
                Command::Done => {
                    outstanding -= 1;
                    if outstanding == 0
                        && let Some((worker, pool)) = opened.take()
                    {
                        retiring.push(retire(worker, pool));
                    }
                }
            }
        }
    }
    .await;
    let retired = retiring.close().await;
    let read = requests.rx.close().await;
    let write = requests.tx.close().await;
    let complete = answer?;
    let sent = complete.send(true).await;
    let closed = complete.close().await;
    retired.and(read).and(write).and(sent).and(closed)
}

// 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기"
async fn start(
    runtime: RuntimeBuilder,
    done: TypedTx<Command, RawFd>,
) -> Result<Worker> {
    let started = builtins::pipe::pipe2(REPLY_DEPTH).await?;
    let pool = PoolBuilder {
        cpu_affinity: false,
        max_local_threads: WORKER_THREADS,
        rt: runtime,
    }
    .build(worker)
    .await?;
    pool.send(Start {
        done,
        started: started.tx,
    })
    .await?;
    let answer = crate::task::receive(&started.rx).await;
    let closed = started.rx.close().await;
    let requests = answer??;
    closed?;
    Ok((requests, pool))
}

// 교시: "느긋할 땐 자원을 절약하고 바쁠 땐 DPDK 가 되는"
// Stop rides the worker queue behind every admitted operation.
async fn retire(
    requests: TypedTx<Command, RawFd>,
    pool: ThreadPool<Start>,
) -> Result<()> {
    let reply = builtins::pipe::pipe2(REPLY_DEPTH).await?;
    let answer = match requests.send(Command::Stop { complete: reply.tx }).await
    {
        Ok(()) => crate::task::receive(&reply.rx).await.map(|_| ()),
        Err(error) => Err(error),
    };
    let closed = reply.rx.close().await;
    drop(pool);
    answer.and(closed)
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이
// 해당 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는
// 식으로 작업 큐를 구성해 처리해야 한다."
async fn worker(args: ThreadArgs<Start>) -> Result<()> {
    let Start { done, started } = args.signal.next().await?;
    let complete = crate::task::run(async move {
        let requests = builtins::pipe::pipe2(REQUEST_DEPTH).await;
        let endpoint = requests.as_ref().map(|queue| queue.tx.detach());
        let sent = started.send(endpoint.map_err(Clone::clone)).await;
        let closed = started.close().await;
        let requests = requests?;
        sent.and(closed)?;
        // 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
        // 서브시스템이기도 하다."
        // The worker owns its operation state in pinned task storage.
        Box::pin(process(requests, done)).await
    })
    .await;
    args.signal.close().await?;
    let complete = complete?;
    let sent = complete.send(true).await;
    let closed = complete.close().await;
    sent.and(closed)
}

async fn process(
    requests: TypedPipe2<Command>,
    done: TypedTx<Command, RawFd>,
) -> Result<TypedTx<bool>> {
    loop {
        // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
        match requests.rx.next().await? {
            Command::Execute {
                settings,
                user,
                document,
                location,
                request,
                bytes,
                runtime,
                complete,
            } => {
                // 교시: "단일/다중 블록/파일시스템 스토리지 벤치마킹이
                // NVMe-over-WebSocket 및 FS-over-WebSocket 프로토콜로
                // 지원되어야 한다." Path setup also enters the mounted
                // driver, so it belongs on this worker with the measured IO.
                let result = if request["operation"] == "benchmark" {
                    Box::pin(super::benchmark::execute(
                        &settings,
                        &document,
                        location.as_deref(),
                        &request,
                        &runtime,
                    ))
                    .await
                    .map(|metadata| Reply {
                        metadata,
                        data: Vec::new(),
                    })
                } else {
                    Box::pin(operation(
                        &settings,
                        &user,
                        &document,
                        location.as_deref(),
                        &request,
                        &bytes,
                    ))
                    .await
                };
                // 교시: "직접 화면과 로그를 보면서 제어하는 방식만 허용한다."
                #[cfg(feature = "lifecycle-trace")]
                if let Err(error) = &result {
                    let operation = request["operation"].as_str().unwrap_or("");
                    let message = alloc::format!(
                        "filesystem operation: {operation}: {error:?}\n"
                    );
                    let _ = builtins::pipe::write(
                        message.as_bytes(),
                        STDERR,
                        message.len() as u64,
                        false,
                    )
                    .await;
                }
                let _ = complete.send(result).await;
                complete.close().await?;
                done.send(Command::Done).await?;
            }
            Command::Stop { complete } => {
                let read = requests.rx.close().await;
                let write = requests.tx.close().await;
                read.and(write)?;
                return Ok(complete);
            }
            Command::Barrier { complete } => {
                let _ = complete.send(true).await;
                let _ = complete.close().await;
            }
            Command::Done => {}
        }
    }
}

// 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로
// 컨트롤러를 무중단 배포하라."
// The queue stays resident. Each admitted operation owns its implementation
// and native callback task until every submitted I/O has completed.
async fn operation(
    settings: &Settings,
    user: &User,
    document: &Document,
    location: Option<&str>,
    request: &Value,
    bytes: &[u8],
) -> Result<Reply> {
    cfg_select! {
        all(windows, feature = "lifecycle") => {
            if let Some(generation) = settings.processes.generation().await? {
                let request = crate::implementation::files::request(
                    settings,
                    user,
                    document,
                    location.map(String::from),
                    request.clone(),
                )?;
                let (native, work) =
                    crate::implementation::Native::open(settings.clone())
                        .await?;
                let answer = generation
                    .files(native.descriptor(), request, bytes.to_vec())
                    .await;
                let closed = native.close().await;
                let joined = work.busy_join().await;
                let answer = answer?;
                closed?;
                joined?;
                return crate::implementation::files::reply(answer);
            }
        }
        _ => {}
    }
    // 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기"
    // The existing worker serializes browser operations; its Linux identity
    // spans each submitted operation and returns before the next command.
    #[cfg(target_os = "linux")]
    let credentials =
        linux::credentials(settings, document, location, request).await?;
    let result = match location {
        Some(location) => {
            Box::pin(super::execute_binary(
                settings, user, document, location, request, bytes,
            ))
            .await
        }
        None => Box::pin(super::execute(settings, user, document, request))
            .await
            .map(|metadata| Reply {
                metadata,
                data: Vec::new(),
            }),
    };
    #[cfg(target_os = "linux")]
    let restored = credentials
        .map(crate::platform::credentials::Credentials::close)
        .transpose();
    let result = result?;
    #[cfg(target_os = "linux")]
    restored?;
    Ok(result)
}
