//! The ledger task owns mutations, durable writes and their completion.

use super::{Ledger, consts::*};
use alloc::boxed::Box;
use wasm_direct_console::{Document, User};
use wasm_direct_core::{
    builtins,
    fd::RawFd,
    future::{DynFuture, LocalJoinHandle, spawn_local},
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

type Operation = Box<
    dyn for<'a> FnOnce(
            &'a mut Ledger,
            &'a crate::configuration::Owner,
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
pub(crate) struct Owner {
    commands: TypedTx<Command, RawFd>,
}

impl Owner {
    pub(crate) async fn open(
        ledger: Ledger,
        preferences: crate::configuration::Owner,
    ) -> Result<(Self, LocalJoinHandle<Result<()>>)> {
        let commands = builtins::pipe::pipe2(REQUESTS).await?;
        let owner = Self {
            commands: commands.tx.detach(),
        };
        let work = spawn_local(run(ledger, preferences, commands));
        Ok((owner, work))
    }

    async fn submit<T: Send + Unpin + 'static>(
        &self,
        function: impl FnOnce(&mut Ledger) -> Result<T> + Send + 'static,
        persist: bool,
    ) -> Result<T> {
        let reply = builtins::pipe::pipe2(REPLIES).await?;
        let execute: Operation = Box::new(move |ledger, preferences| {
            Box::pin(async move {
                let answer = if persist {
                    let mut pending = ledger.clone();
                    match function(&mut pending) {
                        Ok(answer) => match pending.save(preferences).await {
                            Ok(()) => {
                                *ledger = pending;
                                Ok(answer)
                            }
                            Err(error) => Err(error),
                        },
                        Err(error) => Err(error),
                    }
                } else {
                    function(ledger)
                };
                let _ = reply.tx.send(answer).await;
                let _ = reply.tx.close().await;
            })
        });
        let answer = match self.commands.send(Command::Execute(execute)).await {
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
        function: impl FnOnce(&mut Ledger) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.submit(function, false).await
    }

    pub(crate) async fn update<T: Send + Unpin + 'static>(
        &self,
        function: impl FnOnce(&mut Ledger) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.submit(function, true).await
    }

    pub(crate) async fn change<T: Send + Unpin + 'static>(
        &self,
        function: impl FnOnce(&mut Ledger) -> Result<(T, bool)> + Send + 'static,
    ) -> Result<T> {
        let reply = builtins::pipe::pipe2(REPLIES).await?;
        let execute: Operation = Box::new(move |ledger, preferences| {
            Box::pin(async move {
                let mut pending = ledger.clone();
                let answer = match function(&mut pending) {
                    Ok((answer, false)) => Ok(answer),
                    Ok((answer, true)) => match pending.save(preferences).await
                    {
                        Ok(()) => {
                            *ledger = pending;
                            Ok(answer)
                        }
                        Err(error) => Err(error),
                    },
                    Err(error) => Err(error),
                };
                let _ = reply.tx.send(answer).await;
                let _ = reply.tx.close().await;
            })
        });
        let answer = match self.commands.send(Command::Execute(execute)).await {
            Ok(()) => reply.rx.next().await,
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        let answer = answer??;
        closed?;
        Ok(answer)
    }

    pub(crate) async fn document(&self, user: &User) -> Result<Document> {
        let user = user.clone();
        self.read(move |ledger| Ok(ledger.document(&user).clone()))
            .await
    }

    pub(crate) async fn snapshot(&self) -> Result<Ledger> {
        self.read(|ledger| Ok(ledger.clone())).await
    }

    pub(crate) async fn close(&self) -> Result<()> {
        let reply = builtins::pipe::pipe2(REPLIES).await?;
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
    mut ledger: Ledger,
    preferences: crate::configuration::Owner,
    commands: TypedPipe2<Command>,
) -> Result<()> {
    let result = async {
        loop {
            match commands.rx.next().await? {
                Command::Execute(operation) => {
                    operation(&mut ledger, &preferences).await;
                }
                Command::Close(reply) => {
                    let answer = ledger.save(&preferences).await;
                    let _ = reply.send(answer).await;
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
