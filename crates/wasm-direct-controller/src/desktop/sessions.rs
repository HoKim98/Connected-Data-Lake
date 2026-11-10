//! Native capture workers and their control queues belong to one session task.
use super::{
    consts::{REPLY_MESSAGES, SESSION_REQUESTS},
    control::Signal,
};
use crate::Settings;
use crate::task::{LocalJoinHandle, spawn_local};
use alloc::{
    boxed::Box,
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec::Vec,
};
use serde_json::{Value, json};
#[cfg(windows)]
use wasm_direct_console::desktop::Capabilities;
use wasm_direct_console::{User, desktop::Start, storage};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::RawFd,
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
    diagnostics: Option<crate::platform::Diagnostics>,
    stop: Signal,
    work: LocalJoinHandle<Result<()>>,
    capture: LocalJoinHandle<Result<()>>,
    stops: Vec<LocalJoinHandle<Result<()>>>,
    replies: Vec<Reply<Value>>,
}

enum Command {
    Start(Box<Request>, Reply<Value>),
    #[cfg(windows)]
    Capabilities(Reply<Capabilities>),
    Stop(String, String, Reply<Value>),
    Stopped(String, Result<()>),
    Count(Reply<u32>),
    Close(Reply<()>),
    Completed(String),
}

impl Sessions {
    pub(crate) async fn open(
        settings: &Settings,
    ) -> Result<(Self, LocalJoinHandle<Result<()>>)> {
        // 교시: "모든 클릭 행위가 0.1초 안에 반응해야 한다고 했을텐데?"
        // The desktop owner discovers installed encoders before serving
        // requests. Each click reads this owner's in-memory catalog.
        cfg_select! {
            windows => {
                let capabilities = super::capture::capabilities(settings).await?;
            }
            _ => {
                let _ = settings;
            }
        }
        let started = builtins::pipe::pipe2(REPLY_MESSAGES).await?;
        // 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
        // 서브시스템이기도 하다."
        let work = spawn_local(async move {
            let commands = match builtins::pipe::pipe2(SESSION_REQUESTS).await {
                Ok(commands) => commands,
                Err(error) => {
                    complete(started.tx, Err(error)).await;
                    return Ok(());
                }
            };
            complete(started.tx, Ok(commands.tx.detach())).await;
            run(
                commands,
                #[cfg(windows)]
                capabilities,
            )
            .await
        });
        let answer = crate::task::receive(&started.rx).await;
        let closed = started.rx.close().await;
        let commands = answer??;
        closed?;
        Ok((Self { commands }, work))
    }

    pub async fn capabilities(&self, settings: &Settings) -> Result<Value> {
        cfg_select! {
            windows => {
                super::gstreamer::check_desktop()?;
                let mut capabilities =
                    self.request(Command::Capabilities).await?;
                capabilities.monitors =
                    super::capture::monitors(settings).await?;
                Ok(serde_json::to_value(capabilities)?)
            }
            _ => super::capabilities(settings).await,
        }
    }

    async fn request<T: Send + Unpin>(
        &self,
        command: impl FnOnce(Reply<T>) -> Command,
    ) -> Result<T> {
        let response = builtins::pipe::pipe2(REPLY_MESSAGES).await?;
        let answer = match self.commands.send(command(response.tx)).await {
            Ok(()) => crate::task::receive(&response.rx).await,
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

async fn finish(active: Active) -> Result<()> {
    // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
    let mut captured = crate::task::observe(
        active.diagnostics.as_ref(),
        super::consts::CAPTURE_RETIREMENT,
        active.capture.busy_join(),
    )
    .await;
    for stop in active.stops {
        captured = captured.and(stop.busy_join().await);
    }
    let closed = crate::task::observe(
        active.diagnostics.as_ref(),
        super::consts::CONTROL_CLOSE,
        active.stop.close(),
    )
    .await;
    let joined = crate::task::observe(
        active.diagnostics.as_ref(),
        super::consts::CONTROL_RETIREMENT,
        active.work.busy_join(),
    )
    .await;
    let answer = captured.and(closed).and(joined);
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

async fn run(
    commands: TypedPipe2<Command>,
    #[cfg(windows)] capabilities: Capabilities,
) -> Result<()> {
    let mut active = BTreeMap::<String, Active>::new();
    let mut retiring = crate::task::Retiring::new();
    let mut closing = None;
    let mut answer = Ok(());
    {
        loop {
            retiring.reap().await;
            // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
            // Capture completion enters the same owner queue as requests.
            // Each native receive wakes its core task directly.
            match commands.rx.next().await {
                Ok(Command::Start(request, reply)) => {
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
                        retiring.complete(reply, value);
                    } else {
                        let prepared = async {
                            super::validate(&settings, &start).await?;
                            // 교시: "트레이 아이콘이 컨트롤러여야 한다고"
                            #[cfg(windows)]
                            super::gstreamer::check_desktop()?;
                            let (stop, work) = Signal::open(
                                settings.diagnostics.clone(),
                                #[cfg(windows)]
                                settings.processes.clone(),
                            )
                            .await?;
                            Ok::<_, wasm_direct_core::error::Error>((
                                stop, work,
                            ))
                        }
                        .await;
                        match prepared {
                            Ok((stop, work)) => {
                                let id = start.session.clone();
                                #[cfg(windows)]
                                let capabilities = capabilities.clone();
                                let completed = commands.tx.detach();
                                let finished = id.clone();
                                let owned = stop.clone();
                                let owner = user.sub.clone();
                                let diagnostics = settings.diagnostics.clone();
                                // 교시: "wasm-direct-core task spawn + pipe2
                                // 로"
                                // The capture task reports its completed
                                // socket and encoder lifetime to this owner.
                                let capture = spawn_local(async move {
                                    capture(
                                        settings,
                                        user.sub,
                                        start,
                                        owned,
                                        reply,
                                        #[cfg(windows)]
                                        capabilities,
                                    )
                                    .await;
                                    completed
                                        .send(Command::Completed(finished))
                                        .await
                                });
                                active.insert(
                                    id,
                                    Active {
                                        owner,
                                        diagnostics,
                                        stop,
                                        work,
                                        capture,
                                        stops: Vec::new(),
                                        replies: Vec::new(),
                                    },
                                );
                            }
                            Err(error) => retiring.complete(reply, Err(error)),
                        }
                    }
                }
                #[cfg(windows)]
                Ok(Command::Capabilities(reply)) => {
                    retiring.complete(reply, Ok(capabilities.clone()));
                }
                Ok(Command::Stop(owner, id, reply)) => {
                    if let Some(current) = active.get_mut(&id) {
                        if current.owner != owner {
                            retiring.complete(
                                reply,
                                Err(ErrorKind::PermissionDenied.into()),
                            );
                            continue;
                        }
                        // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를
                        // 구성해 처리해야 한다."
                        // The capture owner retains its stop reply while this
                        // catalog accepts requests for the other captures.
                        current.replies.push(reply);
                        let stop = current.stop.clone();
                        let completed = commands.tx.detach();
                        current.stops.push(spawn_local(async move {
                            let result = stop.stop().await;
                            completed.send(Command::Stopped(id, result)).await
                        }));
                    } else {
                        retiring.complete(reply, Ok(json!({"stopped":true})));
                    }
                }
                Ok(Command::Stopped(id, result)) => {
                    if let Err(error) = result
                        && let Some(current) = active.get_mut(&id)
                    {
                        for reply in core::mem::take(&mut current.replies) {
                            retiring.complete(reply, Err(error.clone()));
                        }
                    }
                }
                Ok(Command::Count(reply)) => {
                    retiring.complete(
                        reply,
                        Ok(u32::try_from(active.len()).unwrap_or(u32::MAX)),
                    );
                }
                Ok(Command::Close(reply)) => {
                    closing = Some(reply);
                    for current in active.values() {
                        answer = answer.and(current.stop.stop().await);
                    }
                }
                Err(error) => {
                    answer = Err(error);
                    break;
                }
                Ok(Command::Completed(id)) => {
                    // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를
                    // 구성해 처리해야 한다."
                    // Capture retirement retains its own joins and replies;
                    // other sessions continue to use the submission queue.
                    if let Some(active) = active.remove(&id) {
                        retiring.push(finish(active));
                    }
                }
            }
            if closing.is_some() && active.is_empty() {
                break;
            }
        }
    }
    for current in active.values() {
        answer = answer.and(current.stop.stop().await);
    }
    for active in active.into_values() {
        retiring.push(finish(active));
    }
    answer = answer.and(retiring.close().await);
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
    stop: Signal,
    reply: Reply<Value>,
    #[cfg(windows)] mut capabilities: Capabilities,
) {
    let result = async {
        #[cfg(windows)]
        {
            capabilities.monitors = super::capture::monitors(&settings).await?;
        }
        complete(
            reply,
            Ok(json!({"session":start.session,"state":"connecting"})),
        )
        .await;
        super::run(
            &settings,
            &owner,
            &start,
            stop,
            #[cfg(windows)]
            &capabilities,
        )
        .await
    }
    .await;
    if let Err(error) = result {
        // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
        if let Some(diagnostics) = &settings.diagnostics {
            let _ = diagnostics
                .write(
                    crate::platform::DiagnosticLevel::Error,
                    format_args!("desktop session {}: {error}", start.session),
                )
                .await;
        }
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
