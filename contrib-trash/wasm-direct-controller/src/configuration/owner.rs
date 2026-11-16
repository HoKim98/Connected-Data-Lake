//! A single eDMA queue owns persistent controller preferences.

use super::{Resident, consts::*};
use crate::task::{LocalJoinHandle, spawn_local};
use alloc::{boxed::Box, vec::Vec};
use wasm_direct_core::{
    builtins,
    fd::RawFd,
    path::PathBuf,
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

// 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
// An operation changes the preferences in the owner's turn and answers
// whether its preferences go to the file write.
type Operation = Box<
    dyn for<'a> FnOnce(
            &'a mut Resident,
            &'a mut Vec<LocalJoinHandle<()>>,
        ) -> bool
        + Send,
>;

enum Command {
    Execute(Operation),
    // 교시: "해당 작업담당자 task 를 전용으로 만들어 작업을 비동기
    // 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
    // A preference write returns its answer through the preferences SQ.
    Written(Result<()>),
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
        let operation: Operation = Box::new(move |state, completions| {
            let (result, persist) = if persist {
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
                        (Ok(result), false)
                    }
                    Ok(result) => {
                        *state = pending;
                        (Ok(result), true)
                    }
                    Err(error) => (Err(error), false),
                }
            } else {
                (function(state), false)
            };
            // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를
            // 구성해 처리해야 한다."
            // The state owner publishes a value; a separate eDMA task
            // completes the caller's reply without retaining the state.
            completions.push(spawn_local(async move {
                let _ = reply.tx.send(result).await;
                let _ = reply.tx.close().await;
            }));
            persist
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

// 교시: "느긋할 땐 자원을 절약하고 바쁠 땐 DPDK 가 되는"
// One file write runs at a time; newer preferences take the place of the
// waiting ones, so the owner answers every caller while the file writes.
fn write(
    resident: Resident,
    path: &PathBuf,
    written: &TypedTx<Command>,
) -> LocalJoinHandle<()> {
    let path = path.clone();
    let written = written.detach();
    spawn_local(async move {
        #[cfg(feature = "lifecycle-trace")]
        label("write: begin".into()).await;
        let answer = super::change(&path, |stored| {
            *stored = resident;
            Ok(())
        })
        .await;
        #[cfg(feature = "lifecycle-trace")]
        label("write: end".into()).await;
        let _ = written.send(Command::Written(answer)).await;
    })
}

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데,
// 작업이 없으면 스케줄러가 CPU를 할당하지 않고"
async fn run(
    mut state: Resident,
    path: PathBuf,
    commands: TypedPipe2<Command>,
) -> Result<()> {
    let mut completions = Vec::<LocalJoinHandle<()>>::new();
    let mut writing = false;
    let mut waiting = false;
    let mut answer = Ok(());
    let mut closing = None;
    let result = async {
        loop {
            crate::task::reap(&mut completions).await;
            if !writing && let Some(reply) = closing.take() {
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
                    if operation(&mut state, &mut completions) {
                        if writing {
                            waiting = true;
                        } else {
                            writing = true;
                            completions.push(write(
                                state.clone(),
                                &path,
                                &commands.tx,
                            ));
                        }
                    }
                    #[cfg(feature = "lifecycle-trace")]
                    label("owner: execute end".into()).await;
                }
                Command::Written(written) => {
                    answer = written;
                    if waiting {
                        waiting = false;
                        completions.push(write(
                            state.clone(),
                            &path,
                            &commands.tx,
                        ));
                    } else {
                        writing = false;
                    }
                }
                Command::Close(reply) => closing = Some(reply),
            }
        }
    }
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
