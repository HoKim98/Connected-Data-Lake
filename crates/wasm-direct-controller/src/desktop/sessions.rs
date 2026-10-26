//! Native capture workers and their control queues belong to one session task.
use super::{
    consts::{REPLY_MESSAGES, SESSION_REQUESTS},
    control::Signal,
};
use crate::Settings;
use alloc::{
    boxed::Box,
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::future::pending;
use serde_json::{Value, json};
use wasm_direct_console::{User, desktop::Start, storage};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    fd::RawFd,
    future::{LocalJoinHandle, spawn_local},
    futures::{self, FutureExt, StreamExt, stream::FuturesUnordered},
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

type Reply<T> = TypedTx<Result<T>>;

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
pub struct Sessions {
    commands: TypedTx<Command, RawFd>,
}

struct Request {
    settings: Settings,
    user: User,
    start: Start,
}

struct Active {
    owner: String,
    stop: Signal,
    work: LocalJoinHandle<Result<()>>,
    replies: Vec<Reply<Value>>,
}

enum Command {
    Start(Box<Request>, Reply<Value>),
    Stop(String, String, Reply<Value>),
    Count(Reply<u32>),
    Close(Reply<()>),
}

enum Event {
    Command(Result<Command>),
    Completed(String),
}

impl Sessions {
    pub(crate) async fn open() -> Result<(Self, LocalJoinHandle<Result<()>>)> {
        let commands = builtins::pipe::pipe2(SESSION_REQUESTS).await?;
        let sessions = Self {
            commands: commands.tx.detach(),
        };
        Ok((sessions, spawn_local(run(commands))))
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

    pub async fn start(
        &self,
        settings: &Settings,
        user: &User,
        start: Start,
    ) -> Result<Value> {
        let request = Box::new(Request {
            settings: settings.clone(),
            user: user.clone(),
            start,
        });
        self.request(|reply| Command::Start(request, reply)).await
    }

    pub async fn stop(&self, user: &User, id: &str) -> Result<Value> {
        self.request(|reply| Command::Stop(user.sub.clone(), id.into(), reply))
            .await
    }

    pub(crate) async fn count(&self) -> Result<u32> {
        self.request(Command::Count).await
    }

    pub(crate) async fn is_idle(&self) -> Result<bool> {
        Ok(self.count().await? == 0)
    }

    pub async fn close(&self) -> Result<()> {
        self.request(Command::Close).await
    }
}

pub(super) async fn complete<T: Send + Unpin>(
    reply: Reply<T>,
    value: Result<T>,
) {
    let _ = reply.send(value).await;
    let _ = reply.close().await;
}

async fn finish(active: &mut BTreeMap<String, Active>, id: &str) -> Result<()> {
    let Some(active) = active.remove(id) else {
        return Ok(());
    };
    let closed = active.stop.close().await;
    let answer = closed.and(active.work.await);
    // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해
    // 처리해야 한다." Capture completion owns each stop reply; accepting
    // the stop command alone does not release the encoder or native worker.
    for reply in active.replies {
        complete(
            reply,
            answer
                .as_ref()
                .map(|_| json!({"stopped":true}))
                .map_err(|error| (*error.kind()).into()),
        )
        .await;
    }
    answer
}

async fn run(commands: TypedPipe2<Command>) -> Result<()> {
    let mut active = BTreeMap::<String, Active>::new();
    let mut workers = FuturesUnordered::new();
    let mut closing = None;
    let mut answer = Ok(());
    {
        let command = commands.rx.next().fuse();
        futures::pin_mut!(command);
        loop {
            let event = {
                let completed = async {
                    if workers.is_empty() {
                        pending().await
                    } else {
                        workers.next().await
                    }
                }
                .fuse();
                futures::pin_mut!(completed);
                futures::select! {
                    command = command => Event::Command(command),
                    id = completed => Event::Completed(id.unwrap()),
                }
            };
            match event {
                Event::Command(Ok(Command::Start(request, reply))) => {
                    let Request {
                        settings,
                        user,
                        start,
                    } = *request;
                    if let Some(current) = active.get(&start.session) {
                        let value = if current.owner == user.sub {
                            Ok(json!({"session":start.session}))
                        } else {
                            Err(ErrorKind::PermissionDenied.into())
                        };
                        complete(reply, value).await;
                    } else {
                        let prepared =
                            async {
                                super::validate(&settings, &start).await?;
                                #[cfg(windows)]
                                let target =
                                    super::session::target(&settings).await?;
                                #[cfg(windows)]
                                if target.is_none() {
                                    super::gstreamer::check_desktop()?;
                                }
                                #[cfg(not(windows))]
                            let target: Option<u32> = None;
                                let (stop, work) = Signal::open().await?;
                                Ok::<_, wasm_direct_core::error::Error>((
                                    target, stop, work,
                                ))
                            }
                            .await;
                        match prepared {
                            Ok((target, stop, work)) => {
                                let id = start.session.clone();
                                active.insert(
                                    id.clone(),
                                    Active {
                                        owner: user.sub.clone(),
                                        stop: stop.clone(),
                                        work,
                                        replies: Vec::new(),
                                    },
                                );
                                workers.push(spawn_local(async move {
                                    capture(
                                        settings, user.sub, start, target,
                                        stop, reply,
                                    )
                                    .await;
                                    id
                                }));
                            }
                            Err(error) => complete(reply, Err(error)).await,
                        }
                    }
                    command.set(commands.rx.next().fuse());
                }
                Event::Command(Ok(Command::Stop(owner, id, reply))) => {
                    let result = async {
                        if let Some(current) = active.get(&id) {
                            if current.owner != owner {
                                bail!(
                                    PermissionDenied,
                                    "desktop session belongs to another account"
                                );
                            }
                            current.stop.stop().await?;
                        }
                        Ok(json!({"stopped":true}))
                    }
                    .await;
                    match (result, active.get_mut(&id)) {
                        (Ok(_), Some(current)) => current.replies.push(reply),
                        (result, _) => complete(reply, result).await,
                    }
                    command.set(commands.rx.next().fuse());
                }
                Event::Command(Ok(Command::Count(reply))) => {
                    complete(
                        reply,
                        Ok(u32::try_from(active.len()).unwrap_or(u32::MAX)),
                    )
                    .await;
                    command.set(commands.rx.next().fuse());
                }
                Event::Command(Ok(Command::Close(reply))) => {
                    closing = Some(reply);
                    break;
                }
                Event::Command(Err(error)) => {
                    answer = Err(error);
                    break;
                }
                Event::Completed(id) => {
                    answer = answer.and(finish(&mut active, &id).await);
                }
            }
        }
    }
    for current in active.values() {
        answer = answer.and(current.stop.stop().await);
    }
    while let Some(id) = workers.next().await {
        answer = answer.and(finish(&mut active, &id).await);
    }
    if let Some(reply) = closing {
        complete(
            reply,
            answer
                .as_ref()
                .map(|_| ())
                .map_err(|error| (*error.kind()).into()),
        )
        .await;
    }
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    answer.and(read).and(write)
}

async fn capture(
    settings: Settings,
    owner: String,
    start: Start,
    target: Option<u32>,
    stop: Signal,
    reply: Reply<Value>,
) {
    let result = async {
        #[cfg(windows)]
        if let Some(target) = target {
            return super::session::run(
                &settings, target, &owner, &start, stop, reply,
            )
            .await;
        }
        #[cfg(not(windows))]
        let _ = target;
        complete(
            reply,
            Ok(json!({"session":start.session,"state":"connecting"})),
        )
        .await;
        super::run(&settings, &owner, &start, stop).await
    }
    .await;
    if let Err(error) = result {
        crate::relay::trace(format_args!("desktop session ended: {error}"));
        let path = format!("desktop/{}/state.yaml", start.session);
        if let Ok((_, key)) =
            storage::read::<Value>(settings.filesystem, &path).await
        {
            let _ = storage::write(
                settings.filesystem,
                &path,
                &json!({"state":"failed","error":error.to_string()}),
                key.as_deref(),
            )
            .await;
        }
    }
}
