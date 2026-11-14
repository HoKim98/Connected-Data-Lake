//! A single eDMA queue owns persistent controller preferences.

use super::{Resident, consts::*};
use crate::task::{LocalJoinHandle, spawn_local};
use alloc::{boxed::Box, vec::Vec};
use wasm_direct_core::{
    builtins,
    fd::RawFd,
    future::DynFuture,
    path::PathBuf,
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

type Operation = Box<
    dyn for<'a> FnOnce(
            &'a mut Resident,
            &'a TypedTx<Persist, RawFd>,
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
// Preference writes run in their own task in change order while the
// preferences answer from their state at once.
enum Persist {
    Save(Resident),
    Close,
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
        let (commands, work) = crate::task::owner(REQUESTS, move |commands| {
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
        let reply = builtins::pipe::pipe2(REPLIES).await?;
        let operation: Operation =
            Box::new(move |state, saves, completions| {
                Box::pin(async move {
                    let result = if persist {
                        let mut pending = state.clone();
                        match function(&mut pending) {
                            // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지
                            // 않고" A change that leaves the preferences as
                            // they stand keeps the stored file.
                            Ok(result)
                                if serde_json::to_value(&pending).is_ok_and(
                                    |value| {
                                        serde_json::to_value(&*state)
                                            .is_ok_and(|stored| stored == value)
                                    },
                                ) =>
                            {
                                Ok(result)
                            }
                            Ok(result) => {
                                match saves
                                    .send(Persist::Save(pending.clone()))
                                    .await
                                {
                                    Ok(()) => {
                                        *state = pending;
                                        Ok(result)
                                    }
                                    Err(error) => Err(error),
                                }
                            }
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
    let message = alloc::format!("configuration {stage}\n");
    let _ = builtins::pipe::write(
        message.as_bytes(),
        STDERR,
        message.len() as u64,
        false,
    )
    .await;
}

async fn run(
    mut state: Resident,
    path: PathBuf,
    commands: TypedPipe2<Command>,
) -> Result<()> {
    let mut completions = Vec::<LocalJoinHandle<()>>::new();
    let (saves, saves_work) =
        crate::task::owner(SAVES, move |saves| self::saves(path, saves))
            .await?;
    let result = async {
        loop {
            crate::task::reap(&mut completions).await;
            match commands.rx.next().await? {
                Command::Execute(operation) => {
                    #[cfg(feature = "lifecycle-trace")]
                    label(alloc::format!(
                        "owner: execute begin completions {}",
                        completions.len()
                    ))
                    .await;
                    operation(&mut state, &saves, &mut completions).await;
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
    let closed = saves.send(Persist::Close).await;
    let answer = closed.and(saves_work.busy_join().await);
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
// Each write completes before the next one, so the last change wins.
async fn saves(path: PathBuf, saves: TypedPipe2<Persist>) -> Result<()> {
    let mut answer = Ok(());
    let result = async {
        loop {
            match saves.rx.next().await? {
                Persist::Save(resident) => {
                    #[cfg(feature = "lifecycle-trace")]
                    label("saves: save begin".into()).await;
                    answer = super::change(&path, |stored| {
                        *stored = resident;
                        Ok(())
                    })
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
