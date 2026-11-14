//! Report notifications and their cadence belong to one queue owner.
use super::consts;
use crate::task::{LocalJoinHandle, spawn_local};
use alloc::{rc::Rc, vec::Vec};
use core::{cell::Cell, time::Duration};
use wasm_direct_core::{
    builtins,
    fd::RawFd,
    futures::{self, FutureExt},
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

#[derive(Copy, Clone)]
pub(super) struct Wake {
    commands: TypedTx<Command, RawFd>,
}

enum Command {
    Notify,
    Pace(bool),
    Wait(TypedTx<bool>),
    Close(TypedTx<bool>),
}

impl Wake {
    // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
    // wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이 해당
    // 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는 식으로
    // 작업 큐를 구성해 처리해야 한다."
    pub async fn open(
        shutdown: crate::shutdown::Signal,
    ) -> Result<(Self, LocalJoinHandle<Result<()>>)> {
        let (commands, work) =
            crate::task::owner(consts::REQUESTS, move |commands| async move {
                let wake = Self {
                    commands: commands.tx.detach(),
                };
                // 교시: "느긋할 땐 자원을 절약하고 바쁠 땐 DPDK 가 되는"
                // The owner sets the report pause from each pass, and the
                // cadence takes it at its next delay.
                let pause = Rc::new(Cell::new(consts::REPORT));
                let paced = pause.clone();
                let cadence = spawn_local(async move {
                    let result = async {
                        // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
                        // The cadence awaits its report delay and the stop
                        // watch together through eDMA recv, so an idle
                        // resident wakes once per report.
                        let stop = shutdown.watch().await?;
                        let answer = async {
                            let requested = stop.wait().fuse();
                            futures::pin_mut!(requested);
                            loop {
                                let delay =
                                    crate::time::delay(paced.get()).fuse();
                                futures::pin_mut!(delay);
                                futures::select! {
                                    stopped = requested => return stopped,
                                    delayed = delay => delayed?,
                                }
                                wake.notify().await?;
                            }
                        }
                        .await;
                        let unwatched = stop.close().await;
                        answer.and(unwatched)
                    }
                    .await;
                    let notified = wake.notify().await;
                    result.and(notified)
                });
                run(commands, cadence, pause).await
            })
            .await?;
        Ok((Self { commands }, work))
    }

    pub async fn notify(&self) -> Result<()> {
        self.commands.send(Command::Notify).await
    }

    pub async fn pace(&self, answered: bool) -> Result<()> {
        self.commands.send(Command::Pace(answered)).await
    }

    async fn submit(
        &self,
        command: impl FnOnce(TypedTx<bool>) -> Command,
    ) -> Result<()> {
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        let result = match self.commands.send(command(reply.tx)).await {
            Ok(()) => crate::task::receive(&reply.rx).await,
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        result?;
        closed
    }

    pub async fn next(&self) -> Result<()> {
        self.submit(Command::Wait).await
    }

    pub async fn close(&self) -> Result<()> {
        self.submit(Command::Close).await
    }
}

async fn complete(reply: TypedTx<bool>, value: bool) {
    let _ = reply.send(value).await;
    let _ = reply.close().await;
}

async fn run(
    commands: TypedPipe2<Command>,
    cadence: LocalJoinHandle<Result<()>>,
    pause: Rc<Cell<Duration>>,
) -> Result<()> {
    let mut notified = false;
    let mut pending = Vec::<TypedTx<bool>>::new();
    let result = async {
        loop {
            match commands.rx.next().await? {
                Command::Notify => {
                    notified = pending.is_empty();
                    for reply in core::mem::take(&mut pending) {
                        complete(reply, true).await;
                    }
                }
                Command::Pace(answered) => pause.set(match answered {
                    true => consts::REPORT,
                    false => (pause.get() * 2).min(consts::REPORT_LIMIT),
                }),
                Command::Wait(reply) => {
                    if core::mem::take(&mut notified) {
                        complete(reply, true).await;
                    } else {
                        pending.push(reply);
                    }
                }
                Command::Close(reply) => {
                    for reply in core::mem::take(&mut pending) {
                        complete(reply, false).await;
                    }
                    complete(reply, true).await;
                    return Ok(());
                }
            }
        }
    }
    .await;
    let cadence = cadence.await;
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    result.and(cadence).and(read).and(write)
}
