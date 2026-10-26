//! A native input task owns the keys and buttons sent by one viewer.
use super::Controls;
use crate::desktop::consts::{INPUT_REQUESTS, REPLY_MESSAGES};
use wasm_direct_console::desktop::{Input, Monitor, Options};
use wasm_direct_core::{
    builtins,
    fd::RawFd,
    future::{LocalJoinHandle, spawn_local},
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

type Reply = TypedTx<Result<()>>;

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
pub(in crate::desktop) struct Owner {
    commands: TypedTx<Command, RawFd>,
}

enum Command {
    Apply(Input, Reply),
    Release(Reply),
    Close(Reply),
}

impl Owner {
    pub(in crate::desktop) async fn open(
        monitor: Monitor,
        options: &Options,
    ) -> Result<(Self, LocalJoinHandle<Result<()>>)> {
        let controls = Controls::new(monitor, options)?;
        let commands = builtins::pipe::pipe2(INPUT_REQUESTS).await?;
        let owner = Self {
            commands: commands.tx.detach(),
        };
        Ok((owner, spawn_local(run(controls, commands))))
    }

    async fn request(
        &self,
        command: impl FnOnce(Reply) -> Command,
    ) -> Result<()> {
        let response = builtins::pipe::pipe2(REPLY_MESSAGES).await?;
        let answer = match self.commands.send(command(response.tx)).await {
            Ok(()) => response.rx.next().await,
            Err(error) => Err(error),
        };
        let closed = response.rx.close().await;
        answer??;
        closed
    }

    pub(in crate::desktop) async fn apply(&self, input: Input) -> Result<()> {
        self.request(|reply| Command::Apply(input, reply)).await
    }

    pub(in crate::desktop) async fn release(&self) -> Result<()> {
        self.request(Command::Release).await
    }

    pub(in crate::desktop) async fn close(&self) -> Result<()> {
        self.request(Command::Close).await
    }
}

async fn complete(reply: Reply, value: Result<()>) {
    let _ = reply.send(value).await;
    let _ = reply.close().await;
}

async fn run(
    mut controls: Controls,
    commands: TypedPipe2<Command>,
) -> Result<()> {
    let answer = loop {
        match commands.rx.next().await {
            Ok(Command::Apply(input, reply)) => {
                complete(reply, controls.apply(&input)).await
            }
            Ok(Command::Release(reply)) => {
                controls.release();
                complete(reply, Ok(())).await;
            }
            Ok(Command::Close(reply)) => {
                controls.release();
                complete(reply, Ok(())).await;
                break Ok(());
            }
            Err(error) => break Err(error),
        }
    };
    controls.release();
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    answer.and(read).and(write)
}
