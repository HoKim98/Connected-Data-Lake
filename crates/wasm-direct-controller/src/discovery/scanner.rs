//! The scanner owns native observations while the ledger keeps serving data.
mod consts;

use super::{Observation, native, observe};
use crate::Settings;
use crate::task::LocalJoinHandle;
use alloc::vec::Vec;
use wasm_direct_console::model::Cluster;
use wasm_direct_core::{
    builtins,
    fd::RawFd,
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

pub(crate) struct Scanner {
    native: TypedTx<Command, RawFd>,
    commands: TypedTx<Command, RawFd>,
}

enum Command {
    Observe(Option<Vec<Cluster>>, TypedTx<Result<Observation>>),
    Close(TypedTx<bool>),
}

impl Scanner {
    // 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기"
    pub(crate) async fn open(
        settings: Settings,
    ) -> Result<(Self, Vec<LocalJoinHandle<Result<()>>>)> {
        let local = settings.clone();
        let (native, local_work) =
            crate::task::owner(consts::REQUESTS, move |commands| {
                run(local, commands)
            })
            .await?;
        let (commands, work) =
            crate::task::owner(consts::REQUESTS, move |commands| {
                run(settings, commands)
            })
            .await?;
        Ok((Self { native, commands }, alloc::vec![local_work, work]))
    }

    async fn request(
        &self,
        commands: TypedTx<Command, RawFd>,
        known: Option<Vec<Cluster>>,
    ) -> Result<Observation> {
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        let answer =
            match commands.send(Command::Observe(known, reply.tx)).await {
                Ok(()) => crate::task::receive(&reply.rx).await,
                Err(error) => Err(error),
            };
        let closed = reply.rx.close().await;
        let answer = answer??;
        closed?;
        Ok(answer)
    }

    pub(crate) async fn native(&self) -> Result<Observation> {
        self.request(self.native, None).await
    }

    pub(crate) async fn observe(
        &self,
        known: Vec<Cluster>,
    ) -> Result<Observation> {
        self.request(self.commands, Some(known)).await
    }

    pub(crate) async fn close(&self) -> Result<()> {
        for commands in [self.native, self.commands] {
            let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
            let answer = match commands.send(Command::Close(reply.tx)).await {
                Ok(()) => crate::task::receive(&reply.rx).await,
                Err(error) => Err(error),
            };
            let closed = reply.rx.close().await;
            answer?;
            closed?;
        }
        Ok(())
    }
}

async fn run(settings: Settings, commands: TypedPipe2<Command>) -> Result<()> {
    let result = async {
        loop {
            match commands.rx.next().await? {
                Command::Observe(known, reply) => {
                    let answer = match known {
                        Some(known) => observe(&settings, known).await,
                        None => native(&settings).await,
                    };
                    let _ = reply.send(answer).await;
                    let _ = reply.close().await;
                }
                Command::Close(reply) => {
                    let _ = reply.send(true).await;
                    let _ = reply.close().await;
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
