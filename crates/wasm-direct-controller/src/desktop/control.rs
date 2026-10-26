//! One session task owns its stop state until every capture worker has joined.
use super::consts::{CONTROL_REQUESTS, REPLY_MESSAGES};
use wasm_direct_core::{
    builtins,
    fd::RawFd,
    future::{LocalJoinHandle, spawn_local},
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

type Reply<T> = TypedTx<Result<T>>;

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
#[derive(Clone)]
pub(super) struct Signal {
    commands: TypedTx<Command, RawFd>,
}

enum Command {
    Read(Reply<bool>),
    Activity(u64, Reply<()>),
    LastActivity(Reply<u64>),
    Stop(Reply<()>),
    Close(Reply<()>),
}

impl Signal {
    pub(super) async fn open() -> Result<(Self, LocalJoinHandle<Result<()>>)> {
        let commands = builtins::pipe::pipe2(CONTROL_REQUESTS).await?;
        let signal = Self {
            commands: commands.tx.detach(),
        };
        Ok((signal, spawn_local(run(commands))))
    }

    async fn request<T: Send + Unpin>(
        &self,
        command: impl FnOnce(Reply<T>) -> Command,
    ) -> Result<T> {
        let response = builtins::pipe::pipe2(REPLY_MESSAGES).await?;
        let answer = match self.commands.send(command(response.tx)).await {
            Ok(()) => response.rx.next().await,
            Err(error) => Err(error),
        };
        let closed = response.rx.close().await;
        let answer = answer??;
        closed?;
        Ok(answer)
    }

    pub(super) async fn stopped(&self) -> Result<bool> {
        self.request(Command::Read).await
    }

    pub(super) async fn activity(&self, now: u64) -> Result<()> {
        self.request(|reply| Command::Activity(now, reply)).await
    }

    pub(super) async fn last_activity(&self) -> Result<u64> {
        self.request(Command::LastActivity).await
    }

    pub(super) async fn stop(&self) -> Result<()> {
        self.request(Command::Stop).await
    }

    pub(super) async fn close(&self) -> Result<()> {
        self.request(Command::Close).await
    }
}

async fn complete<T: Send + Unpin>(reply: Reply<T>, value: Result<T>) {
    let _ = reply.send(value).await;
    let _ = reply.close().await;
}

async fn run(commands: TypedPipe2<Command>) -> Result<()> {
    let mut stopped = false;
    let mut last_activity = 0;
    let answer = loop {
        match commands.rx.next().await {
            Ok(Command::Read(reply)) => complete(reply, Ok(stopped)).await,
            Ok(Command::Activity(now, reply)) => {
                last_activity = now;
                complete(reply, Ok(())).await;
            }
            Ok(Command::LastActivity(reply)) => {
                complete(reply, Ok(last_activity)).await
            }
            Ok(Command::Stop(reply)) => {
                stopped = true;
                complete(reply, Ok(())).await;
            }
            Ok(Command::Close(reply)) => {
                complete(reply, Ok(())).await;
                break Ok(());
            }
            Err(error) => break Err(error),
        }
    };
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    answer.and(read).and(write)
}
