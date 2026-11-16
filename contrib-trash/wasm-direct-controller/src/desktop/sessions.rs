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
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
use wasm_direct_console::desktop::Capabilities;
#[cfg(target_os = "macos")]
use wasm_direct_console::desktop::Encoder;
use wasm_direct_console::{User, desktop::Start, storage};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::RawFd,
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

type Reply<T> = TypedTx<Result<T>>;
type Control = (Signal, LocalJoinHandle<Result<()>>);

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
pub struct Sessions {
    commands: TypedTx<Command, RawFd>,
}

struct Request {
    settings: Settings,
    user: User,
    start: Start,
    relay: super::http::Sessions,
}

// 교시: "해당 작업담당자 task 를 전용으로 만들어"
// One monitor feed per monitor serves the sessions recorded here.
#[cfg(target_os = "macos")]
struct Feeding {
    commands: TypedTx<super::FeedCommand, RawFd>,
    sessions: alloc::collections::BTreeSet<String>,
    work: LocalJoinHandle<Result<()>>,
}

struct Active {
    owner: String,
    diagnostics: Option<crate::platform::Diagnostics>,
    stop: Option<Signal>,
    stopping: bool,
    session: LocalJoinHandle<(Result<()>, Option<Control>)>,
    stops: Vec<LocalJoinHandle<Result<()>>>,
    replies: Vec<Reply<Value>>,
}

enum Command {
    Start(Box<Request>, Reply<Value>),
    Prepared(String, Signal),
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    Capabilities(Reply<Capabilities>),
    #[cfg(target_os = "macos")]
    Feed(String, Box<super::Feed>, u16, Reply<Encoder>),
    #[cfg(target_os = "macos")]
    Audio(Reply<String>),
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
        let diagnostics = settings.diagnostics.clone();
        cfg_select! {
            windows => {
                let capabilities = super::capture::capabilities(settings).await?;
            }
            any(target_os = "linux", target_os = "macos") => {
                let settings = settings.clone();
            }
            _ => {}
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
            cfg_select! {
                any(target_os = "linux", target_os = "macos") => {
                    // 교시: "모든 클릭 행위가 0.1초 안에 반응해야 한다고
                    // 했을텐데?"
                    // The owner discovers installed encoders once while the
                    // daemon already serves requests; sessions queue behind it.
                    // A failed discovery records its cause and the owner
                    // serves its queue with the empty catalog.
                    #[cfg(target_os = "macos")]
                    if let Err(error) = super::bypass(&settings).await
                        && let Some(diagnostics) = &diagnostics
                    {
                        let _ = diagnostics
                            .write(
                                crate::platform::DiagnosticLevel::Error,
                                format_args!(
                                    "desktop capture approval: {error}"
                                ),
                            )
                            .await;
                    }
                    let probed = super::capture::capabilities(&settings).await;
                    if let Err(error) = &probed
                        && let Some(diagnostics) = &diagnostics
                    {
                        let _ = diagnostics
                            .write(
                                crate::platform::DiagnosticLevel::Error,
                                format_args!("desktop catalog: {error}"),
                            )
                            .await;
                    }
                    let capabilities = probed.unwrap_or_default();
                }
                _ => {}
            }
            let answer = run(
                commands,
                #[cfg(any(target_os = "linux", target_os = "macos", windows))]
                capabilities,
            )
            .await;
            // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
            // The owner records the error that ends its loop.
            if let Err(error) = &answer
                && let Some(diagnostics) = &diagnostics
            {
                let _ = diagnostics
                    .write(
                        crate::platform::DiagnosticLevel::Error,
                        format_args!("desktop owner: {error}"),
                    )
                    .await;
            }
            answer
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
            any(target_os = "linux", target_os = "macos") => {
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
        relay: &super::http::Sessions,
    ) -> Result<Value> {
        let request = Box::new(Request {
            settings: settings.clone(),
            user: user.clone(),
            start,
            relay: relay.detach(),
        });
        self.request(|reply| Command::Start(request, reply)).await
    }

    pub async fn stop(&self, user: &User, id: &str) -> Result<Value> {
        self.request(|reply| Command::Stop(user.sub.clone(), id.into(), reply))
            .await
    }

    // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야
    // 한다."
    // A macOS session joins the monitor feed held by this owner.
    #[cfg(target_os = "macos")]
    pub(super) async fn feed(
        &self,
        session: &str,
        feed: super::Feed,
        port: u16,
    ) -> Result<Encoder> {
        let feed = Box::new(feed);
        self.request(|reply| Command::Feed(session.into(), feed, port, reply))
            .await
    }

    // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야
    // 한다."
    // A macOS session reads the system audio tap held by this owner.
    #[cfg(target_os = "macos")]
    pub(super) async fn audio(&self) -> Result<String> {
        self.request(Command::Audio).await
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
    let Active {
        diagnostics,
        session,
        stops,
        replies,
        ..
    } = active;
    // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
    let (mut captured, control) = match crate::task::observe(
        diagnostics.as_ref(),
        super::consts::CAPTURE_RETIREMENT,
        async { Ok(session.busy_join().await) },
    )
    .await
    {
        Ok(session) => session,
        Err(error) => (Err(error), None),
    };
    for stop in stops {
        captured = captured.and(stop.busy_join().await);
    }
    let answer = match control {
        Some((stop, work)) => {
            let closed = crate::task::observe(
                diagnostics.as_ref(),
                super::consts::CONTROL_CLOSE,
                stop.close(),
            )
            .await;
            let joined = crate::task::observe(
                diagnostics.as_ref(),
                super::consts::CONTROL_RETIREMENT,
                work.busy_join(),
            )
            .await;
            captured.and(closed).and(joined)
        }
        None => captured,
    };
    // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해
    // 처리해야 한다." Capture completion owns each stop reply; accepting
    // the stop command alone does not release the encoder or native worker.
    for reply in replies {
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

// 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
// The feed task retires its capture after its end command.
#[cfg(target_os = "macos")]
async fn end(current: Feeding) -> Result<()> {
    let sent = current.commands.send(super::FeedCommand::End).await;
    sent.and(current.work.busy_join().await)
}

// 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
// A stop awaits its control queue in its own task. A session that still
// prepares its control queue receives the stop as soon as that queue opens.
fn signal(current: &mut Active, id: String, completed: TypedTx<Command, RawFd>) {
    match &current.stop {
        Some(stop) => {
            let stop = stop.clone();
            current.stops.push(spawn_local(async move {
                let result = stop.stop().await;
                completed.send(Command::Stopped(id, result)).await
            }));
        }
        None => current.stopping = true,
    }
}

async fn run(
    commands: TypedPipe2<Command>,
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    capabilities: Capabilities,
) -> Result<()> {
    let mut active = BTreeMap::<String, Active>::new();
    #[cfg(target_os = "macos")]
    let mut feeds = BTreeMap::<String, Feeding>::new();
    #[cfg(target_os = "macos")]
    let mut tap = None::<super::macos_audio::Tap>;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let mut capabilities = capabilities;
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
                        relay,
                    } = *request;
                    if let Some(current) = active.get(&start.session) {
                        let value = if current.owner == user.sub {
                            Ok(json!({"session":start.session}))
                        } else {
                            Err(ErrorKind::PermissionDenied.into())
                        };
                        retiring.complete(reply, value);
                    } else {
                        let id = start.session.clone();
                        let owner = user.sub.clone();
                        let diagnostics = settings.diagnostics.clone();
                        // 교시: "내가 보는 화면에선 모든 기능이 정상
                        // 작동하고, 모두 즉각 반응하고, 모든 창이 즉시
                        // 띄워지고, 모든 기능이 바로 수행되고"
                        // An empty encoder catalog (a probe that ran before
                        // the desktop session came up) takes a fresh probe at
                        // the next session start; a found catalog stays.
                        #[cfg(any(target_os = "linux", target_os = "macos"))]
                        if capabilities.encoders.is_empty()
                            && let Ok(probed) =
                                super::capture::capabilities(&settings).await
                        {
                            capabilities = probed;
                        }
                        #[cfg(any(
                            target_os = "linux",
                            target_os = "macos",
                            windows
                        ))]
                        let capabilities = capabilities.clone();
                        #[cfg(target_os = "macos")]
                        let sessions = Sessions {
                            commands: commands.tx.detach(),
                        };
                        // 교시: "wasm-direct-core task spawn + pipe2 로"
                        // The session task prepares its control queue, runs
                        // the capture and reports each stage to this owner,
                        // which awaits only its submission queue.
                        let work = spawn_local(session(
                            settings,
                            user,
                            start,
                            relay,
                            reply,
                            commands.tx.detach(),
                            #[cfg(any(
                                target_os = "linux",
                                target_os = "macos",
                                windows
                            ))]
                            capabilities,
                            #[cfg(target_os = "macos")]
                            sessions,
                        ));
                        active.insert(
                            id,
                            Active {
                                owner,
                                diagnostics,
                                stop: None,
                                stopping: false,
                                session: work,
                                stops: Vec::new(),
                                replies: Vec::new(),
                            },
                        );
                    }
                }
                Ok(Command::Prepared(id, stop)) => {
                    if let Some(current) = active.get_mut(&id) {
                        current.stop = Some(stop);
                        if core::mem::take(&mut current.stopping) {
                            signal(current, id, commands.tx.detach());
                        }
                    }
                }
                #[cfg(any(target_os = "linux", target_os = "macos", windows))]
                Ok(Command::Capabilities(reply)) => {
                    retiring.complete(reply, Ok(capabilities.clone()));
                }
                #[cfg(target_os = "macos")]
                Ok(Command::Audio(reply)) => {
                    // 교시: "해당 작업담당자 task 를 전용으로 만들어"
                    // The first session creates the tap and its aggregate
                    // device; every later session reads that device.
                    let source = match &tap {
                        Some(current) => Ok(current.source()),
                        None => super::macos_audio::Tap::new().map(|current| {
                            let source = current.source();
                            tap = Some(current);
                            source
                        }),
                    };
                    retiring.complete(reply, source);
                }
                #[cfg(target_os = "macos")]
                Ok(Command::Feed(session, feed, port, reply)) => {
                    // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이
                    // 아니라 wasm-direct-core task spawn + pipe2 로"
                    // The first session of a monitor starts its feed task;
                    // every later session joins that feed queue.
                    let monitor = feed.start.options.monitor.clone();
                    if !feeds.contains_key(&monitor) {
                        match builtins::pipe::pipe2(
                            super::consts::FEED_REQUESTS,
                        )
                        .await
                        {
                            Ok(queue) => {
                                let commands = queue.tx.detach();
                                let work =
                                    spawn_local(super::feed(feed, queue));
                                feeds.insert(
                                    monitor.clone(),
                                    Feeding {
                                        commands,
                                        sessions: Default::default(),
                                        work,
                                    },
                                );
                            }
                            Err(error) => {
                                retiring.complete(reply, Err(error));
                                continue;
                            }
                        }
                    }
                    if let Some(current) = feeds.get_mut(&monitor) {
                        current.sessions.insert(session);
                        // 교시: "모든 기능이 정상 작동하고, 모두 즉각
                        // 반응하고"
                        // A feed that ended leaves the catalog and the owner
                        // keeps serving the other sessions.
                        if current
                            .commands
                            .send(super::FeedCommand::Join(port, reply))
                            .await
                            .is_err()
                            && let Some(current) = feeds.remove(&monitor)
                        {
                            retiring.push(end(current));
                        }
                    }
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
                        signal(current, id, commands.tx.detach());
                    } else {
                        retiring.complete(reply, Ok(json!({"stopped":true})));
                    }
                }
                Ok(Command::Stopped(id, result)) => {
                    if let Err(error) = result {
                        if closing.is_some() && answer.is_ok() {
                            answer = Err(error.clone());
                        }
                        if let Some(current) = active.get_mut(&id) {
                            for reply in core::mem::take(&mut current.replies) {
                                retiring.complete(reply, Err(error.clone()));
                            }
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
                    for (id, current) in active.iter_mut() {
                        signal(current, id.clone(), commands.tx.detach());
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
                    // A feed ends with the last session of its monitor.
                    #[cfg(target_os = "macos")]
                    {
                        let ended = feeds
                            .iter_mut()
                            .filter_map(|(monitor, current)| {
                                (current.sessions.remove(&id)
                                    && current.sessions.is_empty())
                                .then(|| monitor.clone())
                            })
                            .collect::<Vec<_>>();
                        for monitor in ended {
                            if let Some(current) = feeds.remove(&monitor) {
                                retiring.push(end(current));
                            }
                        }
                        // The tap ends after the reader of the last session.
                        if active.is_empty() {
                            tap = None;
                        }
                    }
                }
            }
            if closing.is_some() && active.is_empty() {
                break;
            }
        }
    }
    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
    // The owner closes its receiving endpoint before any retirement wait, so
    // every later submission completes at once with the pipe error.
    let read = commands.rx.close().await;
    for current in active.values() {
        if let Some(stop) = &current.stop {
            answer = answer.and(stop.stop().await);
        }
    }
    for active in active.into_values() {
        retiring.push(finish(active));
    }
    #[cfg(target_os = "macos")]
    for current in feeds.into_values() {
        retiring.push(end(current));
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
    let write = commands.tx.close().await;
    answer.and(read).and(write)
}

// 교시: "해당 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는
// 식으로 작업 큐를 구성해 처리해야 한다."
// The session task owns its control queue from preparation to capture end and
// returns it to the owner's retirement, which closes it after every stop.
#[allow(clippy::too_many_arguments)]
async fn session(
    settings: Settings,
    user: User,
    start: Start,
    relay: super::http::Sessions,
    reply: Reply<Value>,
    completed: TypedTx<Command, RawFd>,
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    capabilities: Capabilities,
    #[cfg(target_os = "macos")] sessions: Sessions,
) -> (Result<()>, Option<Control>) {
    let id = start.session.clone();
    let prepared = async {
        super::check(&settings, &start).await?;
        // 교시: "트레이 아이콘이 컨트롤러여야 한다고"
        #[cfg(windows)]
        super::gstreamer::check_desktop()?;
        Signal::open(
            settings.diagnostics.clone(),
            #[cfg(windows)]
            settings.processes.clone(),
        )
        .await
    }
    .await;
    let control = match prepared {
        Ok((stop, work)) => {
            match completed
                .send(Command::Prepared(id.clone(), stop.clone()))
                .await
            {
                Ok(()) => {
                    capture(
                        settings,
                        user.sub,
                        start,
                        stop.clone(),
                        relay,
                        reply,
                        #[cfg(any(
                            target_os = "linux",
                            target_os = "macos",
                            windows
                        ))]
                        capabilities,
                        #[cfg(target_os = "macos")]
                        sessions,
                    )
                    .await;
                }
                Err(error) => complete(reply, Err(error)).await,
            }
            Some((stop, work))
        }
        Err(error) => {
            complete(reply, Err(error)).await;
            None
        }
    };
    (completed.send(Command::Completed(id)).await, control)
}

async fn capture(
    settings: Settings,
    owner: String,
    start: Start,
    stop: Signal,
    relay: super::http::Sessions,
    reply: Reply<Value>,
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    mut capabilities: Capabilities,
    #[cfg(target_os = "macos")] sessions: Sessions,
) {
    let result = async {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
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
            &relay,
            #[cfg(any(target_os = "linux", target_os = "macos", windows))]
            &capabilities,
            #[cfg(target_os = "macos")]
            &sessions,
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
