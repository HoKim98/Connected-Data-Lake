//! The ledger task owns mutations, durable writes and their completion.

use super::{Ledger, consts::*};
use crate::task::{LocalJoinHandle, spawn_local};
use alloc::{boxed::Box, vec::Vec};
use wasm_direct_console::{Document, User};
use wasm_direct_core::{
    builtins,
    fd::RawFd,
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

// 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
// An operation changes the ledger in the owner's turn and answers whether
// its ledger goes to the preferences commit.
type Operation = Box<
    dyn for<'a> FnOnce(
            &'a mut Ledger,
            Option<&'a crate::platform::Diagnostics>,
            &'a mut Vec<LocalJoinHandle<()>>,
        ) -> bool
        + Send,
>;

enum Command {
    Execute(Operation),
    // 교시: "해당 작업담당자 task 를 전용으로 만들어 작업을 비동기
    // 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
    // A preferences commit returns its answer through the ledger SQ.
    Saved(Result<()>),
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
            Box::new(move |ledger, diagnostics, completions| {
                let (answer, persist) = if persist {
                    let mut pending = ledger.clone();
                    match function(&mut pending) {
                        Ok(answer) => {
                            *ledger = pending;
                            (Ok(answer), true)
                        }
                        Err(error) => (Err(error), false),
                    }
                } else {
                    (function(ledger), false)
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
                persist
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
            Box::new(move |ledger, diagnostics, completions| {
                let mut pending = ledger.clone();
                let (answer, persist) = match function(&mut pending) {
                    Ok((answer, false)) => (Ok(answer), false),
                    Ok((answer, true)) => {
                        *ledger = pending;
                        (Ok(answer), true)
                    }
                    Err(error) => (Err(error), false),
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
                persist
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

// 교시: "느긋할 땐 자원을 절약하고 바쁠 땐 DPDK 가 되는"
// One preferences commit runs at a time; a newer ledger takes the place of
// the waiting one, so the ledger answers every caller while it commits.
fn save(
    ledger: Ledger,
    preferences: &crate::configuration::Owner,
    diagnostics: Option<&crate::platform::Diagnostics>,
    saved: &TypedTx<Command>,
) -> LocalJoinHandle<()> {
    let preferences = preferences.clone();
    let diagnostics = diagnostics.cloned();
    let saved = saved.detach();
    spawn_local(async move {
        let answer = crate::task::observe(
            diagnostics.as_ref(),
            PERSIST,
            ledger.save(&preferences),
        )
        .await;
        let _ = saved.send(Command::Saved(answer)).await;
    })
}

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데,
// 작업이 없으면 스케줄러가 CPU를 할당하지 않고"
async fn run(
    mut ledger: Ledger,
    preferences: crate::configuration::Owner,
    commands: TypedPipe2<Command>,
    diagnostics: Option<crate::platform::Diagnostics>,
) -> Result<()> {
    let mut completions = Vec::<LocalJoinHandle<()>>::new();
    let mut saving = false;
    let mut waiting = false;
    let mut answer = Ok(());
    let mut closing = None;
    // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
    // An owner whose queue ends before its close names the cause in the log
    // at once; its closed queue then answers every caller with that end.
    let result = crate::task::observe(diagnostics.as_ref(), OWNER_END, async {
        loop {
            crate::task::reap(&mut completions).await;
            if !saving && let Some(reply) = closing.take() {
                return Ok(reply);
            }
            match commands.rx.next().await? {
                Command::Execute(operation) => {
                    #[cfg(feature = "lifecycle-trace")]
                    label(alloc::format!(
                        "owner: execute begin completions {}",
                        completions.len()
                    ))
                    .await;
                    if operation(
                        &mut ledger,
                        diagnostics.as_ref(),
                        &mut completions,
                    ) {
                        if saving {
                            waiting = true;
                        } else {
                            saving = true;
                            completions.push(save(
                                ledger.clone(),
                                &preferences,
                                diagnostics.as_ref(),
                                &commands.tx,
                            ));
                        }
                    }
                    #[cfg(feature = "lifecycle-trace")]
                    label("owner: execute end".into()).await;
                }
                Command::Saved(saved) => {
                    answer = saved;
                    if waiting {
                        waiting = false;
                        completions.push(save(
                            ledger.clone(),
                            &preferences,
                            diagnostics.as_ref(),
                            &commands.tx,
                        ));
                    } else {
                        saving = false;
                    }
                }
                Command::Close(reply) => closing = Some(reply),
            }
        }
    })
    .await;
    let read = commands.rx.close().await;
    for work in completions {
        work.busy_join().await;
    }
    let result = match result {
        Ok(reply) => {
            let _ = reply.send(answer).await;
            let _ = reply.close().await;
            Ok(())
        }
        Err(error) => Err(error),
    };
    let write = commands.tx.close().await;
    result.and(read).and(write)
}
