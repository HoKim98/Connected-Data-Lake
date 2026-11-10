//! The ledger task owns mutations, durable writes and their completion.

use super::{Ledger, consts::*};
use crate::task::{LocalJoinHandle, spawn_local};
use alloc::{boxed::Box, vec::Vec};
use wasm_direct_console::{Document, User};
use wasm_direct_core::{
    builtins,
    fd::RawFd,
    future::DynFuture,
    futures::future::FusedFuture,
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

type Operation = Box<
    dyn for<'a> FnOnce(
            &'a mut Ledger,
            &'a crate::configuration::Owner,
            Option<&'a crate::platform::Diagnostics>,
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
pub(crate) struct Owner {
    commands: TypedTx<Command, RawFd>,
    diagnostics: Option<crate::platform::Diagnostics>,
}

impl Owner {
    pub(crate) async fn open(
        ledger: Ledger,
        preferences: crate::configuration::Owner,
        diagnostics: Option<crate::platform::Diagnostics>,
    ) -> Result<(Self, LocalJoinHandle<Result<()>>)> {
        let owned_diagnostics = diagnostics.clone();
        let (commands, work) = crate::task::owner(REQUESTS, move |commands| {
            run(ledger, preferences, commands, owned_diagnostics)
        })
        .await?;
        Ok((
            Self {
                commands,
                diagnostics,
            },
            work,
        ))
    }

    async fn submit<T: Send + Unpin + 'static>(
        &self,
        function: impl FnOnce(&mut Ledger) -> Result<T> + Send + 'static,
        persist: bool,
    ) -> Result<T> {
        let reply = builtins::pipe::pipe2(REPLIES).await?;
        let execute: Operation =
            Box::new(move |ledger, preferences, diagnostics, completions| {
                Box::pin(async move {
                    let answer = if persist {
                        let mut pending = ledger.clone();
                        match function(&mut pending) {
                            Ok(answer) => match crate::task::observe(
                                diagnostics,
                                PERSIST,
                                pending.save(preferences),
                            )
                            .await
                            {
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
                    let diagnostics = diagnostics.cloned();
                    // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를
                    // 구성해 처리해야 한다."
                    // Each reply owns its completion independently of ledger
                    // admission; its value no longer borrows the ledger.
                    completions.push(spawn_local(async move {
                        let _ = crate::task::observe(
                            diagnostics.as_ref(),
                            COMPLETE,
                            reply.tx.send(answer),
                        )
                        .await;
                        let _ = reply.tx.close().await;
                    }));
                })
            });
        let answer = match crate::task::observe(
            self.diagnostics.as_ref(),
            SUBMIT,
            self.commands.send(Command::Execute(execute)),
        )
        .await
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
        let execute: Operation =
            Box::new(move |ledger, preferences, diagnostics, completions| {
                Box::pin(async move {
                    let mut pending = ledger.clone();
                    let answer = match function(&mut pending) {
                        Ok((answer, false)) => Ok(answer),
                        Ok((answer, true)) => match crate::task::observe(
                            diagnostics,
                            PERSIST,
                            pending.save(preferences),
                        )
                        .await
                        {
                            Ok(()) => {
                                *ledger = pending;
                                Ok(answer)
                            }
                            Err(error) => Err(error),
                        },
                        Err(error) => Err(error),
                    };
                    let diagnostics = diagnostics.cloned();
                    completions.push(spawn_local(async move {
                        let _ = crate::task::observe(
                            diagnostics.as_ref(),
                            COMPLETE,
                            reply.tx.send(answer),
                        )
                        .await;
                        let _ = reply.tx.close().await;
                    }));
                })
            });
        let answer = match crate::task::observe(
            self.diagnostics.as_ref(),
            SUBMIT,
            self.commands.send(Command::Execute(execute)),
        )
        .await
        {
            Ok(()) => crate::task::receive(&reply.rx).await,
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
            Ok(()) => crate::task::receive(&reply.rx).await,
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
    diagnostics: Option<crate::platform::Diagnostics>,
) -> Result<()> {
    let mut completions = Vec::<LocalJoinHandle<()>>::new();
    let result = async {
        loop {
            completions.retain(|work| !work.is_terminated());
            match commands.rx.next().await? {
                Command::Execute(operation) => {
                    operation(
                        &mut ledger,
                        &preferences,
                        diagnostics.as_ref(),
                        &mut completions,
                    )
                    .await;
                }
                Command::Close(reply) => {
                    for work in completions.drain(..) {
                        work.busy_join().await;
                    }
                    let answer = ledger.save(&preferences).await;
                    let _ = reply.send(answer).await;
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
