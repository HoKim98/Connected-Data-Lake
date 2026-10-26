//! One task owns the current published driver catalog.

use super::consts::{REPLIES, REQUESTS};
use alloc::vec::Vec;
use wasm_direct_console::config::Driver;
use wasm_direct_core::{
    builtins,
    fd::RawFd,
    future::{LocalJoinHandle, spawn_local},
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

pub(super) struct Catalog {
    commands: TypedTx<Command, RawFd>,
}

pub(super) struct Snapshot {
    pub drivers: Vec<Driver>,
    pub current: bool,
}

enum Command {
    Read(TypedTx<Snapshot>),
    Publish(Vec<Driver>, TypedTx<Result<()>>),
    Close(TypedTx<bool>),
}

impl Catalog {
    // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
    // wasm-direct-core task spawn + pipe2 로"
    pub(super) async fn open(
        drivers: Vec<Driver>,
    ) -> Result<(Self, LocalJoinHandle<Result<()>>)> {
        let commands = builtins::pipe::pipe2(REQUESTS).await?;
        let owner = Self {
            commands: commands.tx.detach(),
        };
        let work = spawn_local(run(drivers, commands));
        Ok((owner, work))
    }

    async fn request<T: Send + Unpin>(
        &self,
        command: impl FnOnce(TypedTx<T>) -> Command,
    ) -> Result<T> {
        let reply = builtins::pipe::pipe2(REPLIES).await?;
        let answer = match self.commands.send(command(reply.tx)).await {
            Ok(()) => reply.rx.next().await,
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        let answer = answer?;
        closed?;
        Ok(answer)
    }

    pub(super) async fn read(&self) -> Result<Snapshot> {
        self.request(Command::Read).await
    }

    pub(super) async fn publish(&self, drivers: Vec<Driver>) -> Result<()> {
        self.request(|reply| Command::Publish(drivers, reply))
            .await?
    }

    pub(super) async fn close(&self) -> Result<()> {
        self.request(Command::Close).await.map(|_| ())
    }
}

async fn complete<T: Send + Unpin>(reply: TypedTx<T>, answer: T) {
    let _ = reply.send(answer).await;
    let _ = reply.close().await;
}

async fn run(
    mut drivers: Vec<Driver>,
    commands: TypedPipe2<Command>,
) -> Result<()> {
    let mut current = false;
    let result = async {
        loop {
            match commands.rx.next().await? {
                Command::Read(reply) => {
                    complete(
                        reply,
                        Snapshot {
                            drivers: drivers.clone(),
                            current,
                        },
                    )
                    .await;
                }
                Command::Publish(next, reply) => {
                    // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은
                    // 존재할 수 없다."
                    let result = async {
                        let bytes = serde_json::to_vec(&next)?;
                        if serde_json::to_vec(&drivers)? != bytes {
                            drivers = next;
                        }
                        current = true;
                        Ok(())
                    }
                    .await;
                    complete(reply, result).await;
                }
                Command::Close(reply) => {
                    complete(reply, true).await;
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
