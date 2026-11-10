//! One Windows eDMA task owns a WebSocket's outgoing records.

use alloc::{rc::Rc, vec::Vec};
use core::{
    cell::Cell,
    future::poll_fn,
    task::{Poll, Waker},
};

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

// 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
// Retain the receiving endpoint until the writer has retired its completion.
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

enum Command {
    Protect(Protection, Reply),
    Write(Vec<u8>, Reply),
    Frame(u8, Vec<u8>, Reply),
    Handshake(bool, Reply),
    Close(Reply),
}

// 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
// Retire the writer's final CQ before collecting its join result.
#[derive(Default)]
struct Finished {
    ready: Cell<bool>,
    waiter: Cell<Option<Waker>>,
}

impl Finished {
    async fn wait(&self, work: &LocalJoinHandle<Result<()>>) {
        poll_fn(|cx| {
            if self.ready.get() {
                Poll::Ready(())
            } else {
                self.waiter.set(Some(cx.waker().clone()));
                work.wake();
                Poll::Pending
            }
        })
        .await;
    }
}

struct Retire(Rc<Finished>);

impl Drop for Retire {
    fn drop(&mut self) {
        self.0.ready.set(true);
        if let Some(waiter) = self.0.waiter.take() {
            waiter.wake();
        }
    }
}

pub(super) struct Output {
    commands: TypedTx<Command, RawFd>,
    work: Cell<Option<LocalJoinHandle<Result<()>>>>,
    finished: Rc<Finished>,
}

impl Output {
    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
    pub(super) async fn open(writer: Writer) -> Result<Self> {
        let started = builtins::pipe::pipe2(REPLIES).await?;
        let finished = Rc::<Finished>::default();
        let retired = finished.clone();
        let work = spawn_local(async move {
            let _retire = Retire(retired);
            let commands = builtins::pipe::pipe2(REQUESTS).await;
            let endpoint = commands.as_ref().map(|queue| queue.tx.detach());
            let sent = started.tx.send(endpoint.map_err(Clone::clone)).await;
            let closed = started.tx.close().await;
            match commands {
                Ok(commands) => {
                    if let Err(error) = sent.and(closed) {
                        if let Err(error) = commands.rx.close().await {
                            ::wasm_direct_core::tracing::warn!(
                                "failed to close a command channel: {error}"
                            );
                        }
                        if let Err(error) = commands.tx.close().await {
                            ::wasm_direct_core::tracing::warn!(
                                "failed to close a command channel: {error}"
                            );
                        }
                        return Err(error);
                    }
                    run(writer, commands).await
                }
                Err(error) => Err(error),
            }
        });
        let answer = receive(&started.rx).await;
        let closed = started.rx.close().await;
        let commands = answer??;
        closed?;
        Ok(Self {
            commands,
            work: Cell::new(Some(work)),
            finished,
        })
    }

    async fn request(
        &self,
        command: impl FnOnce(Reply) -> Command,
    ) -> Result<()> {
        let reply = builtins::pipe::pipe2(REPLIES).await?;
        let result = match self.commands.send(command(reply.tx)).await {
            Ok(()) => receive(&reply.rx).await,
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        result??;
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
        self.finished.wait(&work).await;
        closed.and(work.await)
    }
}

// 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
// Frame data, TLS key changes and completion all stay with this SQ owner.
async fn run(mut writer: Writer, commands: TypedPipe2<Command>) -> Result<()> {
    let answer = async {
        loop {
            let (reply, result, close) = match commands.rx.next().await? {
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
            if let Err(error) = reply.send(result).await {
                ::wasm_direct_core::tracing::warn!(
                    "failed to send a reply: {error}"
                );
            }
            if let Err(error) = reply.close().await {
                ::wasm_direct_core::tracing::warn!(
                    "failed to close a reply channel: {error}"
                );
            }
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
