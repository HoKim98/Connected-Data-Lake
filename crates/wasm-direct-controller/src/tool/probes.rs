//! Native volume observations run on the resident's dedicated eDMA worker.

mod consts;

use super::{Exit, Probe};
use wasm_direct_core::{
    RuntimeBuilder, builtins,
    fd::RawFd,
    pipe::TypedTx,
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

pub(crate) struct Start(TypedTx<Result<TypedTx<Command, RawFd>>>);

#[derive(Debug)]
enum Command {
    Read(Probe, TypedTx<Result<Exit>>),
    Close(TypedTx<bool>),
}

impl Probes {
    pub(crate) async fn open(
        runtime: RuntimeBuilder,
    ) -> Result<(Self, ThreadPool<Start>)> {
        let started = builtins::pipe::pipe2(consts::REPLIES).await?;
        let workers = PoolBuilder {
            cpu_affinity: false,
            max_local_threads: consts::WORKERS,
            rt: runtime,
        }
        .build(run)
        .await?;
        workers.send(Start(started.tx)).await?;
        let answer = crate::task::receive(&started.rx).await;
        let closed = started.rx.close().await;
        let commands = answer??;
        closed?;
        Ok((Self { commands }, workers))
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
        #[cfg(feature = "inventory")]
        Probe::Disks {
            #[cfg(target_os = "linux")]
            tools,
        } => {
            #[cfg(target_os = "linux")]
            let disks = crate::telemetry::linux::disks(&tools).await?;
            #[cfg(target_os = "linux")]
            let answer = serde_json::to_string(&disks)?;
            #[cfg(not(target_os = "linux"))]
            let answer =
                serde_json::to_string(&crate::telemetry::disk_snapshot())?;
            answer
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

// 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기"
async fn run(args: ThreadArgs<Start>) -> Result<()> {
    let Start(started) = args.signal.next().await?;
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
                }
                Command::Close(reply) => {
                    let _ = reply.send(true).await;
                    let _ = reply.close().await;
                    return Ok(());
                }
            }
        }
    }
    .await;
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    let signal = args.signal.close().await;
    answer.and(read).and(write).and(signal)
}
