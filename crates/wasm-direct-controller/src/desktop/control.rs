//! One session task owns its stop state until every capture worker has joined.
use super::consts::{CONTROL_REQUESTS, REPLY_MESSAGES};
use crate::task::{LocalJoinHandle, spawn_local};
#[cfg(windows)]
use alloc::collections::BTreeSet;
use wasm_direct_core::{
    builtins,
    fd::RawFd,
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

type Reply<T> = TypedTx<Result<T>>;

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
#[derive(Clone)]
pub(super) struct Signal {
    commands: TypedTx<Command, RawFd>,
    diagnostics: Option<crate::platform::Diagnostics>,
}

enum Command {
    Read(Reply<bool>),
    Stop(Reply<()>),
    #[cfg(windows)]
    Attach(u64, Reply<bool>),
    #[cfg(windows)]
    Detach(u64, Reply<()>),
    #[cfg(windows)]
    Socket(Option<RawFd>, Reply<()>),
    Close(Reply<()>),
}

impl Signal {
    pub(super) async fn open(
        diagnostics: Option<crate::platform::Diagnostics>,
        #[cfg(windows)] processes: crate::process::Processes,
    ) -> Result<(Self, LocalJoinHandle<Result<()>>)> {
        let started = builtins::pipe::pipe2(REPLY_MESSAGES).await?;
        // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
        let work = spawn_local(async move {
            let commands = match builtins::pipe::pipe2(CONTROL_REQUESTS).await {
                Ok(commands) => commands,
                Err(error) => {
                    complete(started.tx, Err(error)).await;
                    return Ok(());
                }
            };
            complete(started.tx, Ok(commands.tx.detach())).await;
            run(
                commands,
                #[cfg(windows)]
                processes,
            )
            .await
        });
        let answer = crate::task::receive(&started.rx).await;
        let closed = started.rx.close().await;
        let commands = answer??;
        closed?;
        Ok((
            Self {
                commands,
                diagnostics,
            },
            work,
        ))
    }

    async fn request<T: Send + Unpin>(
        &self,
        command: impl FnOnce(Reply<T>) -> Command,
    ) -> Result<T> {
        let response = builtins::pipe::pipe2(REPLY_MESSAGES).await?;
        // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
        // Identify the pending session queue operation in the resident log.
        let submitted = crate::task::observe(
            self.diagnostics.as_ref(),
            super::consts::CONTROL_SUBMISSION,
            self.commands.send(command(response.tx)),
        )
        .await;
        let answer = match submitted {
            Ok(()) => {
                crate::task::observe(
                    self.diagnostics.as_ref(),
                    super::consts::CONTROL_COMPLETION,
                    crate::task::receive(&response.rx),
                )
                .await
            }
            Err(error) => Err(error),
        };
        let closed = crate::task::observe(
            self.diagnostics.as_ref(),
            super::consts::CONTROL_RETIREMENT,
            response.rx.close(),
        )
        .await;
        let answer = answer??;
        closed?;
        Ok(answer)
    }

    pub(super) async fn stopped(&self) -> Result<bool> {
        self.request(Command::Read).await
    }

    pub(super) async fn stop(&self) -> Result<()> {
        self.request(Command::Stop).await
    }

    #[cfg(windows)]
    pub(super) async fn attach(&self, process: u64) -> Result<bool> {
        self.request(|reply| Command::Attach(process, reply)).await
    }

    #[cfg(windows)]
    pub(super) async fn detach(&self, process: u64) -> Result<()> {
        self.request(|reply| Command::Detach(process, reply)).await
    }

    #[cfg(windows)]
    pub(super) async fn socket(&self, socket: Option<RawFd>) -> Result<()> {
        self.request(|reply| Command::Socket(socket, reply)).await
    }

    pub(super) async fn close(&self) -> Result<()> {
        self.request(Command::Close).await
    }
}

async fn complete<T: Send + Unpin>(reply: Reply<T>, value: Result<T>) {
    let _ = reply.send(value).await;
    let _ = reply.close().await;
}

async fn run(
    commands: TypedPipe2<Command>,
    #[cfg(windows)] processes: crate::process::Processes,
) -> Result<()> {
    let mut stopped = false;
    let mut retiring = crate::task::Retiring::new();
    #[cfg(windows)]
    let mut children = BTreeSet::new();
    #[cfg(windows)]
    let mut socket = None;
    let answer: Result<()> = loop {
        retiring.reap().await;
        match commands.rx.next().await {
            Ok(Command::Read(reply)) => {
                // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를
                // 구성해 처리해야 한다."
                retiring.push(async move {
                    complete(reply, Ok(stopped)).await;
                    Ok(())
                });
            }
            Ok(Command::Stop(reply)) => {
                stopped = true;
                // 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기
                // 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
                // The stop owner interrupts the transport and producers.
                // Capture joins retain every pending eDMA buffer and handle.
                let result = cfg_select! {
                    windows => {{
                        if let Some(socket) = socket {
                            crate::http::shutdown(socket);
                        }
                        let mut result = Ok(());
                        for process in &children {
                            result =
                                result.and(processes.terminate(*process).await);
                        }
                        result
                    }},
                    _ => Ok(()),
                };
                retiring.push(async move {
                    complete(reply, result).await;
                    Ok(())
                });
            }
            #[cfg(windows)]
            Ok(Command::Attach(process, reply)) => {
                children.insert(process);
                let result = if stopped {
                    processes.terminate(process).await.map(|()| false)
                } else {
                    Ok(true)
                };
                retiring.push(async move {
                    complete(reply, result).await;
                    Ok(())
                });
            }
            #[cfg(windows)]
            Ok(Command::Detach(process, reply)) => {
                children.remove(&process);
                retiring.push(async move {
                    complete(reply, Ok(())).await;
                    Ok(())
                });
            }
            #[cfg(windows)]
            Ok(Command::Socket(value, reply)) => {
                socket = value;
                if stopped && let Some(socket) = socket {
                    crate::http::shutdown(socket);
                }
                retiring.push(async move {
                    complete(reply, Ok(())).await;
                    Ok(())
                });
            }
            Ok(Command::Close(reply)) => {
                let retired = retiring.close().await;
                complete(reply, Ok(())).await;
                let read = commands.rx.close().await;
                let write = commands.tx.close().await;
                return retired.and(read).and(write);
            }
            Err(error) => break Err(error),
        }
    };
    let retired = retiring.close().await;
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    answer.and(retired).and(read).and(write)
}
