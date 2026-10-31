//! A single eDMA queue owns persistent controller preferences.
#[path = "consts.rs"]
mod consts;

use super::Resident;
use alloc::boxed::Box;
use wasm_direct_core::{
    builtins,
    fd::RawFd,
    future::{DynFuture, LocalJoinHandle, spawn_local},
    path::{Path, PathBuf},
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

type Operation = Box<
    dyn for<'a> FnOnce(&'a mut Resident, &'a Path) -> DynFuture<'a, ()> + Send,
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
        let commands = builtins::pipe::pipe2(consts::REQUESTS).await?;
        let owner = Self {
            commands: commands.tx.detach(),
        };
        let work = spawn_local(run(state, path, commands));
        Ok((owner, work))
    }

    async fn submit<T: Send + Unpin + 'static>(
        &self,
        function: impl FnOnce(&mut Resident) -> Result<T> + Send + 'static,
        persist: bool,
    ) -> Result<T> {
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        let operation: Operation = Box::new(move |state, path| {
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
                let _ = reply.tx.send(result).await;
                let _ = reply.tx.close().await;
            })
        });
        let answer = match self.commands.send(Command::Execute(operation)).await
        {
            Ok(()) => reply.rx.next().await,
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
            Ok(()) => reply.rx.next().await,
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
    let result = async {
        loop {
            match commands.rx.next().await? {
                Command::Execute(operation) => {
                    operation(&mut state, &path).await
                }
                Command::Close(reply) => {
                    let _ = reply.send(Ok(())).await;
                    let _ = reply.close().await;
                    return Ok(());
                }
            }
        }
    }
    .await;
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    result.and(read).and(write)
}
