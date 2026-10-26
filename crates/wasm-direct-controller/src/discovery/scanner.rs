//! The scanner owns native observations while the ledger keeps serving data.
mod consts;

use super::{Observation, observe};
use crate::Settings;
use alloc::vec::Vec;
use wasm_direct_console::model::Cluster;
use wasm_direct_core::{
    builtins,
    fd::RawFd,
    future::{LocalJoinHandle, spawn_local},
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

pub(crate) struct Scanner {
    commands: TypedTx<Command, RawFd>,
}

enum Command {
    Observe(Vec<Cluster>, TypedTx<Result<Observation>>),
    Close(TypedTx<bool>),
}

impl Scanner {
    // 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기"
    pub(crate) async fn open(
        settings: Settings,
    ) -> Result<(Self, LocalJoinHandle<Result<()>>)> {
        let commands = builtins::pipe::pipe2(consts::REQUESTS).await?;
        let scanner = Self {
            commands: commands.tx.detach(),
        };
        let work = spawn_local(run(settings, commands));
        Ok((scanner, work))
    }

    pub(crate) async fn observe(
        &self,
        known: Vec<Cluster>,
    ) -> Result<Observation> {
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        let answer =
            match self.commands.send(Command::Observe(known, reply.tx)).await {
                Ok(()) => reply.rx.next().await,
                Err(error) => Err(error),
            };
        let closed = reply.rx.close().await;
        let answer = answer??;
        closed?;
        Ok(answer)
    }

    pub(crate) async fn close(&self) -> Result<()> {
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        let answer = match self.commands.send(Command::Close(reply.tx)).await {
            Ok(()) => reply.rx.next().await,
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        answer?;
        closed
    }
}

async fn run(settings: Settings, commands: TypedPipe2<Command>) -> Result<()> {
    let result = async {
        loop {
            match commands.rx.next().await? {
                Command::Observe(known, reply) => {
                    let answer = observe(&settings, known).await;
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
