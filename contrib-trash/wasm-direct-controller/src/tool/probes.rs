//! Native volume observations run on the resident's dedicated eDMA worker.

mod consts;

use super::{Exit, Probe};
use wasm_direct_core::{
    RuntimeBuilder, builtins,
    fd::RawFd,
    future::LocalJoinHandle,
    pipe::{TypedPipe2, TypedTx},
    result::Result,
    thread::pool::{PoolBuilder, ThreadArgs, ThreadPool},
};

// 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는
// 트레이 아이콘을 가져야 한다."
// Native volume calls can request the resident's own mounted filesystem.
// Their dedicated worker leaves the filesystem and desktop runtime serving.
#[derive(Clone, Debug)]
pub struct Probes {
    commands: TypedTx<Command, RawFd>,
}

struct Start {
    done: TypedTx<Command, RawFd>,
    started: TypedTx<Result<TypedTx<Command, RawFd>>>,
}

#[derive(Debug)]
enum Command {
    Read(Probe, TypedTx<Result<Exit>>),
    Close(TypedTx<bool>),
    Done,
}

type Worker = (TypedTx<Command, RawFd>, ThreadPool<Start>);

impl Probes {
    // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고, 여러 작업이 동시에
    // 닥쳐 바쁠 땐 스케줄러가 자동으로 busy-poll 을 하므로"
    // The resident owner receives every observation. It opens the worker
    // thread with the first observation and retires it once every admitted
    // observation has answered, so idle receives stay on the resident.
    pub(crate) async fn open(
        runtime: RuntimeBuilder,
    ) -> Result<(Self, LocalJoinHandle<Result<()>>)> {
        let (commands, work) =
            crate::task::owner(consts::REQUESTS, move |commands| {
                own(runtime, commands)
            })
            .await?;
        Ok((Self { commands }, work))
    }

    pub(crate) async fn read(&self, probe: Probe) -> Result<Exit> {
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        let answer =
            match self.commands.send(Command::Read(probe, reply.tx)).await {
                Ok(()) => crate::task::receive(&reply.rx).await,
                Err(error) => Err(error),
            };
        let closed = reply.rx.close().await;
        let answer = answer??;
        closed?;
        Ok(answer)
    }

    pub(crate) async fn close(&self) -> Result<()> {
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        let answer = match self.commands.send(Command::Close(reply.tx)).await {
            Ok(()) => crate::task::receive(&reply.rx).await,
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        answer?;
        closed
    }
}

async fn observe(probe: Probe) -> Result<Exit> {
    let stdout = match probe {
        // 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기
        // 제출+대기" The OS counter reading waits here while the resident
        // runtime keeps serving, and its counters return through the reply.
        #[cfg(all(feature = "inventory", not(target_os = "linux")))]
        Probe::Counters(counters, reply) => {
            let sent =
                reply.send(crate::telemetry::refresh(counters).await).await;
            let closed = reply.close().await;
            sent.and(closed)?;
            alloc::string::String::new()
        }
        #[cfg(all(feature = "inventory", not(windows)))]
        Probe::Disks {
            #[cfg(target_os = "linux")]
            tools,
        } => {
            cfg_select! {
                target_os = "linux" => {
                    let disks = crate::telemetry::linux::disks(&tools).await?;
                    serde_json::to_string(&disks)?
                }
                _ => serde_json::to_string(&crate::telemetry::disk_snapshot())?,
            }
        }
        #[cfg(all(windows, feature = "inventory"))]
        Probe::Inventory => {
            serde_json::to_string(&crate::discovery::snapshot()?)?
        }
        #[cfg(all(
            target_os = "linux",
            any(feature = "filesystem", feature = "desktop")
        ))]
        Probe::Unmount(target) => {
            // 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기
            // 제출+대기" The native detach can wait for FUSE while
            // its source owner continues serving the filesystem
            // queue on the main runtime.
            crate::mount::linux::unmount(&target).await?;
            alloc::string::String::new()
        }
    };
    Ok(Exit {
        code: 0,
        stdout,
        ..Default::default()
    })
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
// The owner holds the worker thread while an admitted observation is
// outstanding. Each answered observation returns Done through this queue.
async fn own(
    runtime: RuntimeBuilder,
    commands: TypedPipe2<Command>,
) -> Result<()> {
    let done = commands.tx.detach();
    let mut opened = None::<Worker>;
    let mut outstanding = 0_usize;
    let mut retiring = crate::task::Retiring::new();
    let answer: Result<TypedTx<bool>> = async {
        loop {
            retiring.reap().await;
            let command = commands.rx.next().await?;
            match command {
                // 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기
                // 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
                // A worker start error answers its own observation, and this
                // owner keeps receiving the next one on the same queue.
                Command::Read(probe, reply) => {
                    let worker = match opened.take() {
                        Some(worker) => Ok(worker),
                        None => start(runtime.clone(), done.clone()).await,
                    };
                    match worker {
                        Ok((worker, pool)) => {
                            worker.send(Command::Read(probe, reply)).await?;
                            outstanding += 1;
                            opened = Some((worker, pool));
                        }
                        Err(error) => retiring.complete(reply, Err(error)),
                    }
                }
                Command::Close(reply) => {
                    if let Some((worker, pool)) = opened.take() {
                        retiring.push(retire(worker, pool));
                    }
                    return Ok(reply);
                }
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
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    let reply = answer?;
    let sent = reply.send(true).await;
    let closed = reply.close().await;
    retired.and(read).and(write).and(sent).and(closed)
}

// 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기"
async fn start(
    runtime: RuntimeBuilder,
    done: TypedTx<Command, RawFd>,
) -> Result<Worker> {
    let started = builtins::pipe::pipe2(consts::REPLIES).await?;
    let workers = PoolBuilder {
        cpu_affinity: false,
        max_local_threads: consts::WORKERS,
        rt: runtime,
    }
    .build(run)
    .await?;
    workers
        .send(Start {
            done,
            started: started.tx,
        })
        .await?;
    let answer = crate::task::receive(&started.rx).await;
    let closed = started.rx.close().await;
    let commands = answer??;
    closed?;
    Ok((commands, workers))
}

// 교시: "느긋할 땐 자원을 절약하고 바쁠 땐 DPDK 가 되는"
// Close rides the worker queue behind every admitted observation.
async fn retire(
    commands: TypedTx<Command, RawFd>,
    workers: ThreadPool<Start>,
) -> Result<()> {
    let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
    let answer = match commands.send(Command::Close(reply.tx)).await {
        Ok(()) => crate::task::receive(&reply.rx).await.map(|_| ()),
        Err(error) => Err(error),
    };
    let closed = reply.rx.close().await;
    drop(workers);
    answer.and(closed)
}

// 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기"
async fn run(args: ThreadArgs<Start>) -> Result<()> {
    let Start { done, started } = args.signal.next().await?;
    let commands = builtins::pipe::pipe2(consts::REQUESTS).await;
    let endpoint = commands.as_ref().map(|queue| queue.tx.detach());
    let sent = started.send(endpoint.map_err(Clone::clone)).await;
    let closed = started.close().await;
    let commands = commands?;
    sent.and(closed)?;
    let answer = async {
        loop {
            match commands.rx.next().await? {
                Command::Read(probe, reply) => {
                    let _ = reply.send(observe(probe).await).await;
                    let _ = reply.close().await;
                    done.send(Command::Done).await?;
                }
                Command::Close(reply) => {
                    let _ = reply.send(true).await;
                    let _ = reply.close().await;
                    return Ok(());
                }
                Command::Done => {}
            }
        }
    }
    .await;
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    let signal = args.signal.close().await;
    answer.and(read).and(write).and(signal)
}
