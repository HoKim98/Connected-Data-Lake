//! A native input task owns the keys and buttons sent by one viewer.
use super::Controls;
use crate::desktop::consts::{INPUT_REQUESTS, REPLY_MESSAGES};
use crate::task::LocalJoinHandle;
use wasm_direct_console::desktop::{Input, Monitor, Options};
use wasm_direct_core::{
    builtins,
    error::Error,
    fd::RawFd,
    pipe::{TypedPipe2, TypedRx, TypedTx},
    result::Result,
};

type Reply = TypedTx<Result<()>>;

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
pub(in crate::desktop) struct Owner {
    commands: TypedTx<Command, RawFd>,
    failures: TypedRx<Option<Error>>,
}

enum Command {
    Apply(Input),
    Release(Reply),
    Close(Reply),
}

impl Owner {
    pub(in crate::desktop) async fn open(
        settings: &crate::Settings,
        monitor: Monitor,
        options: &Options,
    ) -> Result<(Self, LocalJoinHandle<Result<()>>)> {
        let controls = Controls::new(settings, monitor, options).await?;
        // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해
        // 처리해야 한다."
        // Native input completes into one resident CQ. A submission returns
        // once the SQ holds it, and only a failed apply enters the CQ.
        let failures = builtins::pipe::pipe2(INPUT_REQUESTS).await?;
        let (commands, work) =
            crate::task::owner(INPUT_REQUESTS, move |commands| {
                run(controls, commands, failures.tx)
            })
            .await?;
        Ok((
            Self {
                commands,
                failures: failures.rx,
            },
            work,
        ))
    }

    async fn request(
        &self,
        command: impl FnOnce(Reply) -> Command,
    ) -> Result<()> {
        let response = builtins::pipe::pipe2(REPLY_MESSAGES).await?;
        let answer = match self.commands.send(command(response.tx)).await {
            Ok(()) => crate::task::receive(&response.rx).await,
            Err(error) => Err(error),
        };
        let closed = response.rx.close().await;
        answer??;
        closed
    }

    pub(in crate::desktop) async fn submit(&self, input: Input) -> Result<()> {
        self.commands.send(Command::Apply(input)).await
    }

    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
    // The first release ends the failure CQ with None.
    pub(in crate::desktop) async fn failed(&self) -> Result<Option<Error>> {
        self.failures.next().await
    }

    pub(in crate::desktop) async fn release(&self) -> Result<()> {
        self.request(Command::Release).await
    }

    pub(in crate::desktop) async fn close(self) -> Result<()> {
        let closed = self.request(Command::Close).await;
        let failures = self.failures.close().await;
        closed.and(failures)
    }
}

async fn complete(reply: Reply, value: Result<()>) {
    let _ = reply.send(value).await;
    let _ = reply.close().await;
}

async fn run(
    mut controls: Controls,
    commands: TypedPipe2<Command>,
    failures: TypedTx<Option<Error>>,
) -> Result<()> {
    let mut retiring = crate::task::Retiring::new();
    let mut released = false;
    let answer = loop {
        retiring.reap().await;
        match commands.rx.next().await {
            // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를
            // 구성해 처리해야 한다."
            // A released session drops its later input.
            Ok(Command::Apply(_)) if released => (),
            Ok(Command::Apply(input)) => {
                if let Err(error) = controls.apply(&input).await
                    && let Err(error) = failures.send(Some(error)).await
                {
                    break Err(error);
                }
            }
            Ok(Command::Release(reply)) => {
                controls.release().await;
                let sent = if released {
                    Ok(())
                } else {
                    failures.send(None).await
                };
                released = true;
                retiring.complete(reply, sent);
            }
            Ok(Command::Close(reply)) => {
                controls.release().await;
                complete(reply, Ok(())).await;
                break Ok(());
            }
            Err(error) => break Err(error),
        }
    };
    controls.close().await;
    let retired = retiring.close().await;
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    let failed = failures.close().await;
    answer.and(retired).and(read).and(write).and(failed)
}
