//! One Linux eDMA task owns outgoing WebSocket records and their completion.

use alloc::{rc::Rc, vec::Vec};
use core::cell::{Cell, RefCell};

use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{AsRawFd, RawFd},
    future::{LocalJoinHandle, spawn_local},
    pipe::{TypedPipe2, TypedRx, TypedTx},
    result::Result,
};

use crate::consts::websocket::{
    COMPLETION_END_BYTES, KEY_UPDATE, NO_RENEGOTIATION, REPLIES, REQUESTS,
};

use super::{Protection, Writer, record};

type Reply = TypedTx<Result<()>>;

enum Command {
    Protect(Protection, Reply),
    Write(Vec<u8>, Reply),
    Frame(u8, Vec<u8>, Reply),
    Handshake(bool, Reply),
    Close(Reply),
}

impl Command {
    fn reply(self) -> Reply {
        match self {
            Self::Protect(_, reply)
            | Self::Write(_, reply)
            | Self::Frame(_, _, reply)
            | Self::Handshake(_, reply)
            | Self::Close(reply) => reply,
        }
    }
}

#[derive(Default)]
struct Submission {
    commands: Option<Result<TypedTx<Command, RawFd>>>,
    pending: Vec<Command>,
}

pub(super) struct Output {
    submission: Rc<RefCell<Submission>>,
    work: Cell<Option<LocalJoinHandle<Result<()>>>>,
}

// 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
async fn receive<T: Send + Unpin>(reply: &TypedRx<T>) -> Result<T> {
    let value = reply.next().await?;
    let mut end = Vec::<u8>::new();
    builtins::pipe::read(
        reply.as_raw_fd(),
        &mut end,
        COMPLETION_END_BYTES,
        false,
    )
    .await?;
    Ok(value)
}

async fn complete(reply: Reply, result: Result<()>) {
    if let Err(error) = reply.send(result).await {
        ::wasm_direct_core::tracing::warn!("failed to send a reply: {error}");
    }
    if let Err(error) = reply.close().await {
        ::wasm_direct_core::tracing::warn!(
            "failed to close a reply channel: {error}"
        );
    }
}

impl Output {
    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
    // Accepted HTTP upgrades retain their synchronous constructor. The
    // writer's task creates its SQ; early callers wait on their own CQ.
    pub(super) fn new(writer: Writer) -> Self {
        let submission = Rc::<RefCell<Submission>>::default();
        let starting = submission.clone();
        let work = spawn_local(async move {
            let commands = builtins::pipe::pipe2(REQUESTS).await;
            let pending = {
                let mut startup = starting.borrow_mut();
                startup.commands = Some(
                    commands
                        .as_ref()
                        .map(|queue| queue.tx.detach())
                        .map_err(Clone::clone),
                );
                core::mem::take(&mut startup.pending)
            };
            match commands {
                Ok(commands) => run(writer, commands, pending).await,
                Err(error) => {
                    for command in pending {
                        complete(command.reply(), Err(error.clone())).await;
                    }
                    Err(error)
                }
            }
        });
        Self {
            submission,
            work: Cell::new(Some(work)),
        }
    }

    async fn request(
        &self,
        command: impl FnOnce(Reply) -> Command,
    ) -> Result<()> {
        let reply = builtins::pipe::pipe2(REPLIES).await?;
        let mut command = Some(command(reply.tx));
        let endpoint = {
            let mut submission = self.submission.borrow_mut();
            match &submission.commands {
                Some(endpoint) => Some(
                    endpoint
                        .as_ref()
                        .map(TypedTx::detach)
                        .map_err(Clone::clone),
                ),
                None => {
                    submission.pending.push(command.take().unwrap());
                    None
                }
            }
        };
        let submitted = match endpoint {
            Some(Ok(endpoint)) => endpoint.send(command.unwrap()).await,
            Some(Err(error)) => {
                complete(command.unwrap().reply(), Err(error)).await;
                Ok(())
            }
            None => Ok(()),
        };
        let answer = match submitted {
            Ok(()) => receive(&reply.rx).await,
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        answer??;
        closed
    }

    pub(super) async fn protect(&self, protection: Protection) -> Result<()> {
        self.request(|reply| Command::Protect(protection, reply))
            .await
    }

    pub(super) async fn write(&self, bytes: &[u8]) -> Result<()> {
        self.request(|reply| Command::Write(bytes.into(), reply))
            .await
    }

    pub(super) async fn frame(&self, opcode: u8, bytes: &[u8]) -> Result<()> {
        self.request(|reply| Command::Frame(opcode, bytes.into(), reply))
            .await
    }

    pub(super) async fn handshake(&self, update: bool) -> Result<()> {
        self.request(|reply| Command::Handshake(update, reply))
            .await
    }

    pub(super) async fn close(&self) -> Result<()> {
        let Some(work) = self.work.take() else {
            return Ok(());
        };
        let closed = self.request(Command::Close).await;
        closed.and(work.busy_join().await)
    }
}

// 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
// 서브시스템이기도 하다."
async fn run(
    mut writer: Writer,
    commands: TypedPipe2<Command>,
    pending: Vec<Command>,
) -> Result<()> {
    let mut pending = pending.into_iter();
    let answer = async {
        loop {
            let command = match pending.next() {
                Some(command) => command,
                None => commands.rx.next().await?,
            };
            let (reply, result, close) = match command {
                Command::Protect(protection, reply) => {
                    writer.protection = Some(protection);
                    (reply, Ok(()), false)
                }
                Command::Write(bytes, reply) => {
                    (reply, writer.write(&bytes).await, false)
                }
                Command::Frame(opcode, bytes, reply) => {
                    (reply, writer.frame(opcode, &bytes).await, false)
                }
                Command::Handshake(update, reply) => {
                    let result = async {
                        let protection = writer
                            .protection
                            .as_mut()
                            .ok_or(ErrorKind::InvalidData)?;
                        if update {
                            protection
                                .send(writer.fd, record::HANDSHAKE, KEY_UPDATE)
                                .await?;
                            protection.update()
                        } else {
                            protection
                                .send(
                                    writer.fd,
                                    record::ALERT,
                                    NO_RENEGOTIATION,
                                )
                                .await
                        }
                    }
                    .await;
                    (reply, result, false)
                }
                Command::Close(reply) => (reply, Ok(()), true),
            };
            complete(reply, result).await;
            if close {
                break Ok(());
            }
        }
    }
    .await;
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    answer.and(read).and(write)
}
