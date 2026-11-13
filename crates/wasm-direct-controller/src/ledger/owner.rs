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
            &'a TypedTx<Persist, RawFd>,
            Option<&'a crate::platform::Diagnostics>,
            &'a mut Vec<LocalJoinHandle<()>>,
        ) -> DynFuture<'a, ()>
        + Send,
>;

enum Command {
    Execute(Operation),
    Close(TypedTx<Result<()>>),
}

// 교시: "해당 작업담당자 task 를 전용으로 만들어 작업을 비동기
// 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
// Preferences commits run in their own task in ledger order while the
// ledger answers from its state at once.
enum Persist {
    Save(Ledger),
    Close,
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
            Box::new(move |ledger, saves, diagnostics, completions| {
                Box::pin(async move {
                    let answer = if persist {
                        let mut pending = ledger.clone();
                        match function(&mut pending) {
                            Ok(answer) => match crate::task::observe(
                                diagnostics,
                                PERSIST,
                                saves.send(Persist::Save(pending.clone())),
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
            Box::new(move |ledger, saves, diagnostics, completions| {
                Box::pin(async move {
                    let mut pending = ledger.clone();
                    let answer = match function(&mut pending) {
                        Ok((answer, false)) => Ok(answer),
                        Ok((answer, true)) => match crate::task::observe(
                            diagnostics,
                            PERSIST,
                            saves.send(Persist::Save(pending.clone())),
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

// 교시: "직접 화면과 로그를 보면서 제어하는 방식만 허용한다."
#[cfg(feature = "lifecycle-trace")]
async fn label(stage: alloc::string::String) {
    let message = alloc::format!("ledger {stage}\n");
    let _ = builtins::pipe::write(
        message.as_bytes(),
        STDERR,
        message.len() as u64,
        false,
    )
    .await;
}

async fn run(
    mut ledger: Ledger,
    preferences: crate::configuration::Owner,
    commands: TypedPipe2<Command>,
    diagnostics: Option<crate::platform::Diagnostics>,
) -> Result<()> {
    let mut completions = Vec::<LocalJoinHandle<()>>::new();
    let owned_diagnostics = diagnostics.clone();
    let (saves, saves_work) = crate::task::owner(SAVES, move |saves| {
        self::saves(preferences, saves, owned_diagnostics)
    })
    .await?;
    let result = async {
        loop {
            completions.retain(|work| !work.is_terminated());
            match commands.rx.next().await? {
                Command::Execute(operation) => {
                    #[cfg(feature = "lifecycle-trace")]
                    label(alloc::format!(
                        "owner: execute begin completions {}",
                        completions.len()
                    ))
                    .await;
                    operation(
                        &mut ledger,
                        &saves,
                        diagnostics.as_ref(),
                        &mut completions,
                    )
                    .await;
                    #[cfg(feature = "lifecycle-trace")]
                    label("owner: execute end".into()).await;
                }
                Command::Close(reply) => return Ok(reply),
            }
        }
    }
    .await;
    for work in completions {
        work.busy_join().await;
    }
    let saved = match &result {
        Ok(_) => saves.send(Persist::Save(ledger)).await,
        Err(_) => Ok(()),
    };
    let closed = saves.send(Persist::Close).await;
    let answer = saved.and(closed).and(saves_work.busy_join().await);
    let result = match result {
        Ok(reply) => {
            let _ = reply.send(answer).await;
            let _ = reply.close().await;
            Ok(())
        }
        Err(error) => Err(error),
    };
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    result.and(read).and(write)
}

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데,
// 작업이 없으면 스케줄러가 CPU를 할당하지 않고"
// Each commit completes before the next one, so the last ledger wins.
async fn saves(
    preferences: crate::configuration::Owner,
    saves: TypedPipe2<Persist>,
    diagnostics: Option<crate::platform::Diagnostics>,
) -> Result<()> {
    let mut answer = Ok(());
    let result = async {
        loop {
            match saves.rx.next().await? {
                Persist::Save(ledger) => {
                    #[cfg(feature = "lifecycle-trace")]
                    label("saves: save begin".into()).await;
                    answer = crate::task::observe(
                        diagnostics.as_ref(),
                        PERSIST,
                        ledger.save(&preferences),
                    )
                    .await;
                    #[cfg(feature = "lifecycle-trace")]
                    label("saves: save end".into()).await;
                }
                Persist::Close => return Ok(()),
            }
        }
    }
    .await;
    let read = saves.rx.close().await;
    let write = saves.tx.close().await;
    result.and(answer).and(read).and(write)
}
