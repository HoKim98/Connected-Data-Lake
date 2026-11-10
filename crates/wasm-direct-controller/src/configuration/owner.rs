//! A single eDMA queue owns persistent controller preferences.
#[path = "consts.rs"]
mod consts;

use super::Resident;
use crate::task::{LocalJoinHandle, spawn_local};
use alloc::{boxed::Box, vec::Vec};
use wasm_direct_core::{
    builtins,
    fd::RawFd,
    future::DynFuture,
    futures::future::FusedFuture,
    path::{Path, PathBuf},
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

type Operation = Box<
    dyn for<'a> FnOnce(
            &'a mut Resident,
            &'a Path,
            &'a mut Vec<LocalJoinHandle<()>>,
        ) -> DynFuture<'a, ()>
        + Send,
>;

enum Command {
    Execute(Operation),
    Close(TypedTx<Result<()>>),
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
#[derive(Clone)]
pub struct Owner {
    commands: TypedTx<Command, RawFd>,
}

impl Owner {
    pub(crate) async fn open(
        path: PathBuf,
    ) -> Result<(Self, LocalJoinHandle<Result<()>>)> {
        let state = super::state(&path).await?;
        let (commands, work) =
            crate::task::owner(consts::REQUESTS, move |commands| {
                run(state, path, commands)
            })
            .await?;
        Ok((Self { commands }, work))
    }

    async fn submit<T: Send + Unpin + 'static>(
        &self,
        function: impl FnOnce(&mut Resident) -> Result<T> + Send + 'static,
        persist: bool,
    ) -> Result<T> {
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        let operation: Operation = Box::new(move |state, path, completions| {
            Box::pin(async move {
                let result = if persist {
                    let mut pending = state.clone();
                    match function(&mut pending) {
                        Ok(result) => match super::change(path, |stored| {
                            *stored = pending.clone();
                            Ok(())
                        })
                        .await
                        {
                            Ok(()) => {
                                *state = pending;
                                Ok(result)
                            }
                            Err(error) => Err(error),
                        },
                        Err(error) => Err(error),
                    }
                } else {
                    function(state)
                };
                // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를
                // 구성해 처리해야 한다."
                // The state owner publishes a value; a separate eDMA task
                // completes the caller's reply without retaining the state.
                completions.push(spawn_local(async move {
                    let _ = reply.tx.send(result).await;
                    let _ = reply.tx.close().await;
                }));
            })
        });
        let answer = match self.commands.send(Command::Execute(operation)).await
        {
            Ok(()) => crate::task::receive(&reply.rx).await,
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        let answer = answer??;
        closed?;
        Ok(answer)
    }

    pub(crate) async fn read<T: Send + Unpin + 'static>(
        &self,
        function: impl FnOnce(&Resident) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.submit(move |state| function(state), false).await
    }

    pub(crate) async fn change<T: Send + Unpin + 'static>(
        &self,
        function: impl FnOnce(&mut Resident) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.submit(function, true).await
    }

    pub(crate) async fn close(&self) -> Result<()> {
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        let answer = match self.commands.send(Command::Close(reply.tx)).await {
            Ok(()) => crate::task::receive(&reply.rx).await,
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        answer??;
        closed
    }
}

async fn run(
    mut state: Resident,
    path: PathBuf,
    commands: TypedPipe2<Command>,
) -> Result<()> {
    let mut completions = Vec::<LocalJoinHandle<()>>::new();
    let result = async {
        loop {
            completions.retain(|work| !work.is_terminated());
            match commands.rx.next().await? {
                Command::Execute(operation) => {
                    operation(&mut state, &path, &mut completions).await;
                }
                Command::Close(reply) => {
                    for work in completions.drain(..) {
                        work.busy_join().await;
                    }
                    let _ = reply.send(Ok(())).await;
                    let _ = reply.close().await;
                    return Ok(());
                }
            }
        }
    }
    .await;
    for work in completions {
        work.busy_join().await;
    }
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    result.and(read).and(write)
}
