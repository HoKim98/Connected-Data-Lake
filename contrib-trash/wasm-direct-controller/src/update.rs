//! Release admission pins each controller generation through its active calls.

mod consts;
mod follower;
#[cfg(windows)]
mod package;
#[cfg(windows)]
mod worker;

use crate::task::LocalJoinHandle;
use crate::{Settings, driver, engine::Generation};
use alloc::{
    boxed::Box,
    collections::{BTreeMap, VecDeque},
    string::String,
    sync::Arc,
    vec::Vec,
};
use core::{
    cell::RefCell,
    future::{Future, poll_fn},
    pin::Pin,
    task::Poll,
    time::Duration,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use wasm_direct_console::{config::Driver, io};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, error},
    fd::{AsRawFd, RawFd},
    futures::{self, FutureExt, StreamExt},
    pipe::{TypedPipe2, TypedRx, TypedTx},
    result::Result,
};

use consts::{COMMANDS, GENERATIONS, KIND, REPLIES, RETIRE_MILLISECONDS};
use follower::Follower;

type Reply<T> = TypedTx<Result<T>>;
type Preparation = Pin<Box<dyn Future<Output = Result<Prepared>>>>;
type Completion = Pin<Box<dyn Future<Output = ()>>>;
type Reception = Pin<Box<dyn Future<Output = Result<Arc<Generation>>>>>;

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
#[derive(Clone)]
pub(crate) struct Updates {
    commands: TypedTx<Command, RawFd>,
}

enum Command {
    Poll(Box<Settings>, Reply<Release>),
    Refresh(Box<Settings>, Reply<Release>),
    Acquire(Reply<Arc<Generation>>),
    Follow(TypedTx<Arc<Generation>>, Reply<()>),
    Unfollow(RawFd, Reply<()>),
    Read(Reply<Release>),
    Close(Reply<()>),
}

enum Event {
    Command(Result<Command>),
    Completed,
    Unfollowed(RawFd, Result<()>),
    Prepared(Result<Prepared>),
    Retire(Result<()>),
    Tick(Result<()>),
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Release {
    pub updated: bool,
    pub version: String,
    pub implementation_version: String,
    pub resident_version: String,
    #[cfg(windows)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resident_package_version: Option<String>,
    #[cfg(windows)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub implementation_package_version: Option<String>,
    #[cfg(windows)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub staged_package_version: Option<String>,
    #[serde(skip)]
    pub drivers: Vec<Driver>,
    // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로
    // 컨트롤러를 무중단 배포하라."
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    #[serde(skip)]
    pub successor: Option<String>,
}

struct State {
    #[cfg(windows)]
    runtime: wasm_direct_core::RuntimeBuilder,
    process: Arc<Generation>,
    retired: Vec<Arc<Generation>>,
    followers: BTreeMap<RawFd, Follower>,
    diagnostics: Option<crate::platform::Diagnostics>,
    resident: String,
    // 교시: "실제 상주 컨트롤러 기능을 교체하도록 구현한다."
    // Package preparation, native ownership and selected application code each
    // retain their own identity. Staging alone never advances active code.
    #[cfg(windows)]
    resident_package: Option<String>,
    #[cfg(windows)]
    implementation_package: Option<String>,
    #[cfg(windows)]
    package: Option<String>,
    // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로
    // 컨트롤러를 무중단 배포하라."
    // The staged resident executable that succeeds this process.
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    successor: Option<String>,
    drivers: Vec<Driver>,
    // 교시: "버전은 get.mobilex.kr 에서 공표하며, 컨트롤러는 30분 단위 주기로
    // 버전을 확인해 무중단 롤아웃을 한다." The resident interval poll reads
    // the manifest URL and the Clap-sourced cadence from these owned
    // settings.
    settings: Settings,
    work: Option<Preparation>,
    replies: Vec<Reply<Release>>,
    queued: VecDeque<(Settings, Reply<Release>)>,
}

struct Prepared {
    process: Option<Generation>,
    drivers: Vec<Driver>,
    #[cfg(windows)]
    package: Option<String>,
    #[cfg(windows)]
    download: Option<wasm_direct_core::path::PathBuf>,
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    successor: Option<String>,
}

impl Updates {
    pub(crate) async fn open(
        settings: &Settings,
        #[cfg(windows)] runtime: &wasm_direct_core::RuntimeBuilder,
    ) -> Result<(Self, LocalJoinHandle<Result<()>>)> {
        let executable = crate::platform::executable().await?;
        let current =
            wasm_direct_fs::hex(&Sha256::digest(io::read(&executable).await?));
        // 교시: "버전 차이에 따른 마이그레이션은 없다고 했다."
        // The bundled catalog identifies the resident implementation. Its
        // executable identity remains separate from the engine identity.
        let implementation = settings
            .config
            .drivers
            .iter()
            .find(|release| driver::matches(release, KIND))
            .ok_or(ErrorKind::NotFound)?
            .sha256
            .clone();
        let process = Generation::resident(implementation);
        // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로
        // 컨트롤러를 무중단 배포하라."
        // A successor resident keeps the registered package identity and
        // runs the staged package version it was started from.
        #[cfg(windows)]
        let package = crate::platform::package::Package::current()?;
        #[cfg(windows)]
        let running = package.as_ref().map(|package| package.running.clone());
        #[cfg(windows)]
        if let Some(package) = &package
            && package.running != package.full_name
            && let Err(error) = package::allow(&package.running).await
            && let Some(diagnostics) = &settings.diagnostics
        {
            let _ = diagnostics
                .write(
                    crate::platform::DiagnosticLevel::Error,
                    alloc::format!("controller firewall: {error}"),
                )
                .await;
        }
        let state = State {
            #[cfg(windows)]
            runtime: runtime.clone(),
            process: Arc::new(process),
            retired: Vec::new(),
            followers: BTreeMap::new(),
            diagnostics: settings.diagnostics.clone(),
            resident: current,
            #[cfg(windows)]
            resident_package: package.map(|package| package.full_name),
            #[cfg(windows)]
            implementation_package: running.clone(),
            #[cfg(windows)]
            package: running,
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            successor: None,
            drivers: settings.config.drivers.clone(),
            settings: settings.clone(),
            work: None,
            replies: Vec::new(),
            queued: VecDeque::new(),
        };
        let (commands, work) =
            crate::task::owner(COMMANDS, move |commands| run(state, commands))
                .await?;
        Ok((Self { commands }, work))
    }

    async fn request<T: Send + Unpin>(
        &self,
        command: impl FnOnce(Reply<T>) -> Command,
    ) -> Result<T> {
        let response = builtins::pipe::pipe2(REPLIES).await?;
        let answer = match self.commands.send(command(response.tx)).await {
            Ok(()) => crate::task::receive(&response.rx).await,
            Err(error) => Err(error),
        };
        let closed = response.rx.close().await;
        let answer = answer??;
        closed?;
        Ok(answer)
    }

    // 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기
    // 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
    // The owner answers a poll with the release its preparation lands.
    pub(crate) async fn poll(&self, settings: &Settings) -> Result<Release> {
        self.request(|reply| Command::Poll(Box::new(settings.clone()), reply))
            .await
    }

    // 교시: "설치 중에는 인터넷에 접근하는 일이 없어야 한다."
    pub(crate) async fn refresh(
        &self,
        settings: &Settings,
        drivers: Vec<Driver>,
    ) -> Result<Release> {
        let mut settings = settings.clone();
        settings.config.drivers = drivers;
        settings.config.validate()?;
        self.request(|reply| Command::Refresh(Box::new(settings), reply))
            .await
    }

    pub(crate) async fn acquire(&self) -> Result<Arc<Generation>> {
        self.request(Command::Acquire).await
    }

    // 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기
    // 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
    pub(crate) async fn follow(&self) -> Result<Generations> {
        let generations = builtins::pipe::pipe2(GENERATIONS).await?;
        let key = generations.tx.as_raw_fd();
        let result = self
            .request(|reply| Command::Follow(generations.tx, reply))
            .await;
        if let Err(error) = result {
            let _ = generations.rx.close().await;
            return Err(error);
        }
        Ok(Generations {
            owner: self.clone(),
            key,
            receive: generations.rx,
            pending: RefCell::new(None),
        })
    }

    pub(crate) async fn read(&self) -> Result<Release> {
        self.request(Command::Read).await
    }

    pub(crate) async fn close(&self) -> Result<()> {
        self.request(Command::Close).await
    }
}

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
pub(crate) struct Generations {
    owner: Updates,
    key: RawFd,
    receive: TypedRx<Arc<Generation>>,
    pending: RefCell<Option<Reception>>,
}

impl Generations {
    pub(crate) async fn next(&self) -> Result<Arc<Generation>> {
        // 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기
        // 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
        // This subscriber's owner retains the admitted native read when its
        // surrounding selection ends. Close drains that same read before EOF.
        poll_fn(|cx| {
            let mut pending = self.pending.borrow_mut();
            let receiving = pending.get_or_insert_with(|| {
                let receive = self.receive.detach();
                Box::pin(async move { receive.next().await })
            });
            match receiving.as_mut().poll(cx) {
                Poll::Ready(result) => {
                    pending.take();
                    Poll::Ready(result)
                }
                Poll::Pending => Poll::Pending,
            }
        })
        .await
    }

    pub(crate) async fn close(self) -> Result<()> {
        // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야
        // 한다." The owner can finish its admitted write while this subscriber
        // drains the receiving endpoint. Both sides finish before the receiver
        // closes.
        let removed = self
            .owner
            .request(|reply| Command::Unfollow(self.key, reply));
        let drained = async {
            while let Ok(generation) = self.next().await {
                drop(generation);
            }
        };
        let (removed, ()) = futures::join!(removed, drained);
        let closed = self.receive.close().await;
        removed.and(closed)
    }
}

async fn complete<T: Send + Unpin>(reply: Reply<T>, value: Result<T>) {
    let _ = reply.send(value).await;
    let _ = reply.close().await;
}

// 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
// Each admitted reply retains its CQ while the owner receives the next SQ
// entry. A caller's completion never serializes unrelated admission.
fn deliver<T: Send + Unpin + 'static>(
    completions: &mut crate::task::Pending<Completion>,
    reply: Reply<T>,
    value: Result<T>,
) {
    completions.push(Box::pin(complete(reply, value)));
}

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
// Retain an admitted timer until its completion, including while SQ requests
// arrive. Replacing a pending timer would cancel its native eDMA operation.
async fn retirement(active: bool) -> Result<()> {
    if active {
        crate::time::delay(Duration::from_millis(RETIRE_MILLISECONDS)).await
    } else {
        core::future::pending().await
    }
}

async fn run(mut state: State, commands: TypedPipe2<Command>) -> Result<()> {
    let mut completions = crate::task::Pending::<Completion>::new();
    let (answer, close) = {
        let command = commands.rx.next().fuse();
        // 교시: "버전은 get.mobilex.kr 에서 공표하며, 컨트롤러는 30분 단위
        // 주기로 버전을 확인해 무중단 롤아웃을 한다."
        // This resident task is the periodic driver: it waits one core-time
        // interval, then runs the same discovery rollout as a Poll command.
        let tick = crate::time::delay(state.interval()).fuse();
        let mut retiring = !state.retired.is_empty();
        let retired = retirement(retiring).fuse();
        futures::pin_mut!(command, tick, retired);
        loop {
            let event = {
                let prepared = async {
                    match state.work.as_mut() {
                        Some(work) => work.await,
                        None => core::future::pending().await,
                    }
                }
                .fuse();
                let completed = async {
                    if completions.is_empty() {
                        core::future::pending().await
                    } else {
                        completions.next().await
                    }
                }
                .fuse();
                let unfollowed = follower::next(&mut state.followers).fuse();
                futures::pin_mut!(prepared, completed, unfollowed);
                futures::select! {
                    value = command => Event::Command(value),
                    _ = completed => Event::Completed,
                    (key, value) = unfollowed => Event::Unfollowed(key, value),
                    value = prepared => Event::Prepared(value),
                    value = retired => Event::Retire(value),
                    value = tick => Event::Tick(value),
                }
            };
            match event {
                Event::Command(Ok(Command::Poll(settings, reply))) => {
                    state.replies.push(reply);
                    state.prepare(*settings, true);
                }
                Event::Command(Ok(Command::Refresh(settings, reply))) => {
                    state.queued.push_back((*settings, reply));
                    state.next();
                }
                Event::Command(Ok(Command::Acquire(reply))) => {
                    deliver(&mut completions, reply, Ok(state.process.clone()));
                }
                Event::Command(Ok(Command::Follow(sender, reply))) => {
                    state.followers.insert(
                        sender.as_raw_fd(),
                        Follower::new(sender, state.process.clone()),
                    );
                    deliver(&mut completions, reply, Ok(()));
                }
                Event::Command(Ok(Command::Unfollow(key, reply))) => {
                    match state.followers.get_mut(&key) {
                        Some(follower) => follower.close(Some(reply)),
                        None => deliver(&mut completions, reply, Ok(())),
                    }
                }
                Event::Command(Ok(Command::Read(reply))) => {
                    deliver(&mut completions, reply, Ok(state.release(false)));
                }
                Event::Command(Ok(Command::Close(reply))) => {
                    break (Ok(()), Some(reply));
                }
                Event::Command(Err(error)) => break (Err(error), None),
                Event::Completed => continue,
                Event::Unfollowed(key, result) => {
                    if let Some(follower) = state.followers.remove(&key)
                        && let Some(reply) = follower.reply
                    {
                        deliver(&mut completions, reply, result);
                    }
                    continue;
                }
                Event::Retire(result) => {
                    if let Err(error) = result {
                        break (Err(error), None);
                    }
                    state.retire(&mut completions);
                    retiring = !state.retired.is_empty();
                    retired.set(retirement(retiring).fuse());
                    continue;
                }
                Event::Prepared(prepared) => {
                    state.work.take();
                    let result = state.activate(prepared, &mut completions);
                    for reply in core::mem::take(&mut state.replies) {
                        let result = match &result {
                            Ok(release) => Ok(release.clone()),
                            Err(failure) => {
                                Err(error!(ConnectionAborted, "{failure}"))
                            }
                        };
                        deliver(&mut completions, reply, result);
                    }
                    if !retiring && !state.retired.is_empty() {
                        retiring = true;
                        retired.set(retirement(true).fuse());
                    }
                    if let Err(error) = result {
                        if let Some(diagnostics) = &state.diagnostics {
                            let _ = diagnostics
                                .write(
                                    crate::platform::DiagnosticLevel::Error,
                                    alloc::format!(
                                        "controller rollout: {error}"
                                    ),
                                )
                                .await;
                        }
                        crate::relay::trace(alloc::format!(
                            "controller rollout: {error}"
                        ));
                    }
                    state.next();
                    continue;
                }
                // 교시: "버전은 get.mobilex.kr 에서 공표하며, 컨트롤러는 30분
                // 단위 주기로 버전을 확인해 무중단 롤아웃을 한다. 이때 버전값은
                // 당연하겠지만 콘솔에 하드코딩해선 안 된다."
                Event::Tick(result) => {
                    if let Err(error) = result {
                        break (Err(error), None);
                    }
                    tick.set(crate::time::delay(state.interval()).fuse());
                    let settings = state.settings.clone();
                    state.prepare(settings, true);
                    continue;
                }
            }
            command.set(commands.rx.next().fuse());
        }
    };
    // 교시: "직접 화면과 로그를 보면서 제어하는 방식만 허용한다."
    // Every close stage of the release owner reaches the shutdown owner, so
    // the stop deadline names the release owner stage that holds the stop.
    macro_rules! closed {
        ($stage:literal) => {
            #[cfg(any(all(feature = "host", unix), windows))]
            state.settings.shutdown.reach($stage).await;
        };
    }
    closed!("release owner admitted");
    while completions.next().await.is_some() {}
    closed!("release owner replies completed");
    if let Some(work) = state.work.take() {
        if let Ok(Prepared {
            process: Some(process),
            ..
        }) = work.await
        {
            let _ = process.close().await;
        }
    }
    closed!("release owner preparation ended");
    for reply in state.replies {
        complete(reply, Err(ErrorKind::Interrupted.into())).await;
    }
    for (_, reply) in state.queued {
        complete(reply, Err(ErrorKind::Interrupted.into())).await;
    }
    for follower in state.followers.values_mut() {
        follower.close(None);
    }
    while !state.followers.is_empty() {
        let (key, result) = follower::next(&mut state.followers).await;
        if let Some(follower) = state.followers.remove(&key)
            && let Some(reply) = follower.reply
        {
            complete(reply, result).await;
        }
    }
    closed!("release owner followers closed");
    state.retired.push(state.process);
    let cleaned = async {
        while !state.retired.is_empty() {
            retire(
                &mut state.retired,
                #[cfg(windows)]
                &state.runtime,
                state.diagnostics.clone(),
                &mut completions,
            );
            while completions.next().await.is_some() {}
            if !state.retired.is_empty() {
                closed!("release owner generations retained");
                // 교시: "직접 화면과 로그를 보면서 제어하는 방식만 허용한다."
                // Each retirement round names the holders of every retained
                // engine generation.
                #[cfg(feature = "lifecycle-trace")]
                {
                    let message = alloc::format!(
                        "controller close: release owner retains {:?}\n",
                        state
                            .retired
                            .iter()
                            .map(Arc::strong_count)
                            .collect::<Vec<_>>()
                    );
                    let _ = builtins::pipe::write(
                        message.as_bytes(),
                        2,
                        message.len() as u64,
                        false,
                    )
                    .await;
                }
                crate::time::delay(Duration::from_millis(RETIRE_MILLISECONDS))
                    .await?;
            }
        }
        Ok(())
    }
    .await;
    if let Some(reply) = close {
        complete(reply, cleaned).await;
    } else {
        cleaned?;
    }
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    answer.and(read).and(write)
}

impl State {
    fn retire(&mut self, completions: &mut crate::task::Pending<Completion>) {
        retire(
            &mut self.retired,
            #[cfg(windows)]
            &self.runtime,
            self.diagnostics.clone(),
            completions,
        );
    }

    // 교시: "30초 단위로 버전을 확인하게 하는 등 빠른 무중단 롤아웃
    // 환경을 구축할 수 있다." The cadence is the Clap/env controller setting,
    // never a console constant; a degenerate zero would busy-wait, so one
    // second is the floor.
    fn interval(&self) -> Duration {
        Duration::from_secs(self.settings.update_secs.max(1))
    }

    fn next(&mut self) {
        if self.work.is_none()
            && let Some((settings, reply)) = self.queued.pop_front()
        {
            self.replies.push(reply);
            self.prepare(settings, false);
        }
    }

    fn prepare(&mut self, settings: Settings, discover: bool) {
        if self.work.is_some() {
            return;
        }
        let current = self.process.sha256.clone();
        #[cfg(windows)]
        let active = self.process.clone();
        #[cfg(windows)]
        let package = self.package.clone();
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        let resident = self.resident.clone();
        let shutdown = settings.shutdown.clone();
        // 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기
        // 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
        let preparation = move || async move {
            let settings = if discover {
                driver::refresh(&settings).await?
            } else {
                settings
            };
            // 교시: "데이터 공간에는 최대 1개까지의 dll 이 존재할 수 있고"
            // Stage the package before loading its library so updates add no
            // generation directories to the app data store.
            #[cfg(windows)]
            let (package, download) = if discover {
                package::prepare(&settings, package, &active).await?
            } else {
                (package, None)
            };
            let loaded: Result<(Option<Generation>, Option<String>)> = async {
                // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트
                // 기능으로 컨트롤러를 무중단 배포하라."
                // A changed resident executable carries its own engine; the
                // successor resident runs both.
                #[cfg(windows)]
                if discover
                    && let Some(successor) = package::resident(
                        &settings,
                        package.as_deref(),
                        &resident,
                    )
                    .await?
                {
                    return Ok((None, Some(successor)));
                }
                // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트
                // 기능으로 컨트롤러를 무중단 배포하라."
                // A changed resident executable arrives as its release row;
                // the successor resident runs it from the driver store.
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                if discover
                    && let Some(release) =
                        settings.config.drivers.iter().find(|release| {
                            driver::matches(release, consts::RESIDENT)
                        })
                    && !release.sha256.eq_ignore_ascii_case(&resident)
                {
                    let successor = driver::ensure(&settings, consts::RESIDENT)
                        .await?
                        .to_string();
                    return Ok((None, Some(successor)));
                }
                let release = settings
                    .config
                    .drivers
                    .iter()
                    .find(|release| driver::matches(release, KIND))
                    .ok_or(ErrorKind::NotFound)?;
                if release.sha256.eq_ignore_ascii_case(&current) {
                    return Ok((None, None));
                }
                let source = cfg_select! {
                    windows => {
                        package::engine(
                            package.as_deref().ok_or(ErrorKind::NotFound)?,
                            &release.sha256,
                        )
                        .await?
                    }
                    _ => if discover {
                        driver::ensure(&settings, KIND).await?
                    } else {
                        driver::bundled(&settings, KIND).await?
                    }
                    .to_string(),
                };
                Ok((
                    Some(Generation::open(&source, &release.sha256).await?),
                    None,
                ))
            }
            .await;
            #[cfg(windows)]
            if loaded.is_err()
                && let Some(directory) = &download
            {
                let _ = package::remove(directory).await;
            }
            let (process, successor) = loaded?;
            #[cfg(not(any(
                windows,
                target_os = "linux",
                target_os = "macos"
            )))]
            let _ = successor;
            Ok(Prepared {
                process,
                drivers: settings.config.drivers,
                #[cfg(windows)]
                package,
                #[cfg(windows)]
                download,
                #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
                successor,
            })
        };
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
        // 끊기지 않게 하는 것을 포함한다."
        // The preparation awaits its download and the stop watch together
        // through eDMA recv, so a stop ends it at once and the release owner
        // closes within the stop; the next resident prepares the release.
        let operation = move || async move {
            let stop = shutdown.watch().await?;
            let answer = {
                let requested = stop.wait().fuse();
                let prepared = preparation().fuse();
                futures::pin_mut!(requested, prepared);
                let answer = futures::select! {
                    stopped = requested => stopped
                        .and(Err(ErrorKind::Interrupted.into())),
                    prepared = prepared => prepared,
                };
                // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만
                // 가능하고, 예외는 없다."
                // Settle the submitted stop wait before releasing its
                // descriptor.
                if !futures::future::FusedFuture::is_terminated(&requested)
                    && stop.release().await.is_ok()
                {
                    let _ = requested.await;
                }
                answer
            };
            let unwatched = stop.close().await;
            let prepared = answer?;
            unwatched?;
            Ok(prepared)
        };
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
        // 끊기지 않게 하는 것을 포함한다."
        // Download, package staging and module loading belong to one core
        // worker. The resident release owner keeps accepting connection calls.
        cfg_select! {
            windows => {
                self.work = Some(Box::pin(worker::submit(
                    self.runtime.clone(),
                    operation,
                )));
            }
            not(windows) => {
                self.work = Some(Box::pin(crate::task::run(operation())));
            }
        }
    }

    // Selection changes after readiness; existing calls retain their owner.
    fn activate(
        &mut self,
        prepared: Result<Prepared>,
        completions: &mut crate::task::Pending<Completion>,
    ) -> Result<Release> {
        let prepared = prepared?;
        let updated = prepared.process.is_some();
        if let Some(process) = prepared.process {
            let retired =
                core::mem::replace(&mut self.process, Arc::new(process));
            self.retired.push(retired);
            #[cfg(windows)]
            {
                self.implementation_package = prepared.package.clone();
            }
            for follower in self.followers.values_mut() {
                follower.publish(self.process.clone());
            }
            crate::relay::trace(alloc::format!(
                "controller generation activated: {}",
                self.process.sha256,
            ));
        }
        self.drivers = prepared.drivers;
        #[cfg(windows)]
        {
            self.package = prepared.package;
        }
        // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로
        // 컨트롤러를 무중단 배포하라. 무중단 배포에는 마운트나 VPN, 원격
        // 접속 등 일체 연결이 끊기지 않게 하는 것을 포함한다."
        // The resident stops in its handoff form: its mounts and drivers
        // move to the successor this release names.
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        if let Some(successor) = prepared.successor
            && self.successor.is_none()
        {
            crate::relay::trace(alloc::format!(
                "controller successor: {successor}"
            ));
            #[cfg(any(windows, target_os = "linux"))]
            let program = successor.clone();
            self.successor = Some(successor);
            let shutdown = self.settings.shutdown.clone();
            completions.push(Box::pin(async move {
                // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트
                // 기능으로 컨트롤러를 무중단 배포하라."
                // The stop deadline starts this successor when the stop
                // overruns.
                #[cfg(any(windows, target_os = "linux"))]
                let _ = shutdown.succeed(program).await;
                let _ = shutdown.request().await;
            }));
        }
        // 교시: "다운로드는 여전히 임시 디렉토리에서 해야 하고, 다운로드가
        // 끝나면 임시 디렉토리는 폐기되어야 함은 원칙이다."
        // The selected generation is already active. A core worker removes
        // the download directory once Windows releases the package file.
        #[cfg(windows)]
        if let Some(directory) = prepared.download {
            let runtime = self.runtime.clone();
            let diagnostics = self.diagnostics.clone();
            completions.push(Box::pin(async move {
                let removed = worker::submit(runtime, move || async move {
                    package::remove(&directory).await
                })
                .await;
                if let Err(error) = removed
                    && let Some(diagnostics) = diagnostics
                {
                    let _ = diagnostics
                        .write(
                            crate::platform::DiagnosticLevel::Error,
                            alloc::format!("controller rollout: {error}"),
                        )
                        .await;
                }
            }));
        }
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
        // 끊기지 않게 하는 것을 포함한다."
        // A core worker removes the replaced package versions while the
        // selected generation keeps serving. The running resident's own
        // package keeps its program folder and its successor firewall rule.
        #[cfg(windows)]
        if let Some(staged) = self.package.clone() {
            let running = crate::platform::package::Package::current()
                .ok()
                .flatten()
                .map(|package| package.running);
            let keep = [
                &self.resident_package,
                &self.implementation_package,
                &running,
            ]
            .into_iter()
            .flatten()
            .cloned()
            .collect::<Vec<_>>();
            let registered = self.resident_package.clone();
            let runtime = self.runtime.clone();
            let diagnostics = self.diagnostics.clone();
            completions.push(Box::pin(async move {
                let collected = worker::submit(runtime, move || async move {
                    let keep = keep
                        .iter()
                        .map(String::as_str)
                        .chain([staged.as_str()])
                        .collect::<Vec<_>>();
                    package::collect(&staged, &keep, registered.as_deref())
                        .await
                })
                .await;
                if let Err(error) = collected
                    && let Some(diagnostics) = diagnostics
                {
                    let _ = diagnostics
                        .write(
                            crate::platform::DiagnosticLevel::Error,
                            alloc::format!("controller rollout: {error}"),
                        )
                        .await;
                }
            }));
        }
        self.retire(completions);
        Ok(self.release(updated))
    }

    fn release(&self, updated: bool) -> Release {
        Release {
            updated,
            version: self.process.sha256.clone(),
            implementation_version: self.process.sha256.clone(),
            resident_version: self.resident.clone(),
            #[cfg(windows)]
            resident_package_version: self.resident_package.clone(),
            #[cfg(windows)]
            implementation_package_version: self.implementation_package.clone(),
            #[cfg(windows)]
            staged_package_version: self.package.clone(),
            drivers: self.drivers.clone(),
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            successor: self.successor.clone(),
        }
    }
}

fn retire(
    generations: &mut Vec<Arc<Generation>>,
    #[cfg(windows)] runtime: &wasm_direct_core::RuntimeBuilder,
    diagnostics: Option<crate::platform::Diagnostics>,
    completions: &mut crate::task::Pending<Completion>,
) {
    let mut index = 0;
    while index < generations.len() {
        if Arc::strong_count(&generations[index]) == 1 {
            let generation = generations.swap_remove(index);
            match Arc::try_unwrap(generation) {
                Ok(process) => {
                    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등
                    // 일체 연결이 끊기지 않게 하는 것을 포함한다."
                    // The last retained call has finished. Native module
                    // teardown runs on a core worker, like module loading.
                    #[cfg(windows)]
                    let runtime = runtime.clone();
                    let diagnostics = diagnostics.clone();
                    completions.push(Box::pin(async move {
                        let closed = cfg_select! {
                            windows => {
                                worker::submit(runtime, move || process.close())
                                    .await
                            }
                            _ => process.close().await,
                        };
                        if let Err(error) = closed {
                            if let Some(diagnostics) = diagnostics {
                                let _ = diagnostics
                                    .write(
                                        crate::platform::DiagnosticLevel::Error,
                                        alloc::format!(
                                            "controller retirement: {error}"
                                        ),
                                    )
                                    .await;
                            }
                        }
                    }));
                }
                Err(generation) => generations.push(generation),
            }
        } else {
            index += 1;
        }
    }
}
