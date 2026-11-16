//! Separate owners keep status reads independent of the active network call.
use super::{Connection, Identity, consts};
use crate::Settings;
use crate::task::{LocalJoinHandle, spawn_local};
use alloc::{collections::BTreeMap, string::String, vec::Vec};
use serde::Serialize;
use wasm_direct_console::{User, control};
use wasm_direct_core::{
    builtins,
    error::bail,
    fd::RawFd,
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

#[derive(Clone)]
pub(crate) struct Progress {
    status: TypedTx<Status, RawFd>,
    reports: TypedTx<Report, RawFd>,
}

#[derive(Default, Serialize)]
pub(crate) struct Snapshot {
    stage: &'static str,
    started: i64,
    completed: i64,
    status: Option<u16>,
}

enum Status {
    Read(TypedTx<Snapshot>),
    Stage(&'static str, TypedTx<bool>),
    Begin(i64, TypedTx<bool>),
    Response(u16, TypedTx<bool>),
    Complete(i64, TypedTx<bool>),
    Close(TypedTx<bool>),
}

enum Report {
    Send {
        identity: Identity,
        user: User,
        body: Vec<u8>,
        reply: TypedTx<Result<control::Reply>>,
    },
    Close(TypedTx<Result<bool>>),
}

impl Progress {
    // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
    // wasm-direct-core task spawn + pipe2 로"
    pub async fn open(
        settings: Settings,
    ) -> Result<(Self, LocalJoinHandle<Result<()>>)> {
        let started = builtins::pipe::pipe2(consts::REPLIES).await?;
        let work = spawn_local(async move {
            let queues = async {
                let status = builtins::pipe::pipe2(consts::REQUESTS).await?;
                let reports = builtins::pipe::pipe2(consts::REQUESTS).await?;
                Ok::<_, wasm_direct_core::error::Error>((status, reports))
            }
            .await;
            let endpoint = queues.as_ref().map(|(status, reports)| Self {
                status: status.tx.detach(),
                reports: reports.tx.detach(),
            });
            let sent = started.tx.send(endpoint.map_err(Clone::clone)).await;
            let closed = started.tx.close().await;
            let (status, reports) = queues?;
            sent.and(closed)?;
            let progress = Self {
                status: status.tx.detach(),
                reports: reports.tx.detach(),
            };
            // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
            // Status reads stay ready while this owner's report awaits I/O.
            let (statuses, reporting) =
                wasm_direct_core::futures::future::join(
                    run_status(status),
                    run_reports(settings, progress, reports),
                )
                .await;
            statuses.and(reporting)
        });
        let answer = crate::task::receive(&started.rx).await;
        let closed = started.rx.close().await;
        let progress = answer??;
        closed?;
        Ok((progress, work))
    }

    async fn change(
        &self,
        command: impl FnOnce(TypedTx<bool>) -> Status,
    ) -> Result<()> {
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        let result = match self.status.send(command(reply.tx)).await {
            Ok(()) => crate::task::receive(&reply.rx).await,
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        result?;
        closed
    }

    pub async fn stage(&self, stage: &'static str) -> Result<()> {
        self.change(|reply| Status::Stage(stage, reply)).await
    }

    pub async fn snapshot(&self) -> Result<Snapshot> {
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        let result = match self.status.send(Status::Read(reply.tx)).await {
            Ok(()) => crate::task::receive(&reply.rx).await,
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        let snapshot = result?;
        closed?;
        Ok(snapshot)
    }

    #[cfg(feature = "inventory")]
    pub async fn answered(&self) -> Result<bool> {
        // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
        // The last report exchange reached the relay, or none began yet.
        let snapshot = self.snapshot().await?;
        Ok(snapshot.completed >= snapshot.started)
    }

    pub async fn report(
        &self,
        identity: Identity,
        user: User,
        body: Vec<u8>,
    ) -> Result<control::Reply> {
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        let result = match self
            .reports
            .send(Report::Send {
                identity,
                user,
                body,
                reply: reply.tx,
            })
            .await
        {
            Ok(()) => crate::task::receive(&reply.rx).await?,
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        let report = result?;
        closed?;
        Ok(report)
    }

    pub async fn close(&self) -> Result<()> {
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        let result = match self.reports.send(Report::Close(reply.tx)).await {
            Ok(()) => crate::task::receive(&reply.rx).await?,
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        let statuses = self.change(Status::Close).await;
        result?;
        closed.and(statuses)
    }
}

async fn answer<T: Send + Unpin>(reply: TypedTx<T>, value: T) {
    let _ = reply.send(value).await;
    let _ = reply.close().await;
}

async fn run_status(commands: TypedPipe2<Status>) -> Result<()> {
    let mut snapshot = Snapshot::default();
    let result = async {
        loop {
            match commands.rx.next().await? {
                Status::Read(reply) => {
                    answer(
                        reply,
                        Snapshot {
                            stage: snapshot.stage,
                            started: snapshot.started,
                            completed: snapshot.completed,
                            status: snapshot.status,
                        },
                    )
                    .await;
                }
                Status::Stage(stage, reply) => {
                    snapshot.stage = stage;
                    answer(reply, true).await;
                }
                Status::Begin(started, reply) => {
                    snapshot.started = started;
                    snapshot.stage = "request";
                    snapshot.status = None;
                    answer(reply, true).await;
                }
                Status::Response(status, reply) => {
                    snapshot.status = Some(status);
                    snapshot.stage = "decode";
                    answer(reply, true).await;
                }
                Status::Complete(completed, reply) => {
                    snapshot.completed = completed;
                    snapshot.stage = "connected";
                    answer(reply, true).await;
                }
                Status::Close(reply) => {
                    answer(reply, true).await;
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

async fn send(
    settings: &Settings,
    progress: &Progress,
    connection: &mut Connection,
    identity: &Identity,
    user: &User,
    body: &[u8],
) -> Result<control::Reply> {
    let now = builtins::clock::wall_clock_now().await?.as_second();
    progress.change(|reply| Status::Begin(now, reply)).await?;
    let response = connection
        .call(
            settings,
            identity,
            user,
            control::transport::REPORT,
            body,
            None,
            Some(progress),
        )
        .await?;
    progress
        .change(|reply| Status::Response(response.kind, reply))
        .await?;
    if response.kind != 200 {
        if response.kind == 401 {
            bail!(
                PermissionDenied,
                "controller credential rejected (HTTP 401)"
            );
        }
        // 교시: "직접 화면과 로그를 보면서 제어하는 방식만 허용한다."
        let detail = String::from_utf8_lossy(&response.bytes)
            .replace(&identity.secret, "<credential>");
        bail!(
            ConnectionAborted,
            "controller report rejected (HTTP {}): {}",
            response.kind,
            detail
        );
    }
    let report = serde_json::from_slice(&response.bytes)?;
    let now = builtins::clock::wall_clock_now().await?.as_second();
    progress
        .change(|reply| Status::Complete(now, reply))
        .await?;
    Ok(report)
}

async fn run_reports(
    settings: Settings,
    progress: Progress,
    commands: TypedPipe2<Report>,
) -> Result<()> {
    let mut connections = BTreeMap::<String, Connection>::new();
    let result = async {
        loop {
            match commands.rx.next().await? {
                Report::Send {
                    identity,
                    user,
                    body,
                    reply,
                } => {
                    let result = send(
                        &settings,
                        &progress,
                        connections.entry(user.sub.clone()).or_default(),
                        &identity,
                        &user,
                        &body,
                    )
                    .await;
                    answer(reply, result).await;
                }
                Report::Close(reply) => {
                    let mut result = Ok(true);
                    for connection in connections.values_mut() {
                        let closed = connection.close().await;
                        result = result.and(closed.map(|_| true));
                    }
                    answer(reply, result).await;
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
