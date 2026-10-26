//! A desktop worker owns capture, input and clipboard in one Windows session.
//! Its parent authenticates the native process before sending configuration;
//! a closed parent connection releases the existing desktop work.
mod task;
mod windows;

use super::consts::{
    WATCH_TICK_MS, WORKER_BINDING_FIELDS, WORKER_RECORD_BYTES,
    WORKER_RECORD_HEADER, WORKER_SECRET_BYTES, WORKER_START_TIMEOUT_SECONDS,
};
use crate::{Settings, tool::Job};
use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::{net::SocketAddr, time::Duration};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use wasm_direct_console::{Config, control, desktop::Start};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    fd::{AsRawFd, OwnedFd, RawFd},
    futures::{self, FutureExt, future::FusedFuture},
    pipe::TypedTx,
    result::Result,
};

struct Binding {
    address: SocketAddr,
    secret: String,
    parent: u32,
    session: u32,
}

impl Binding {
    fn parse(value: &str) -> Result<Self> {
        let fields = value.split('/').collect::<Vec<_>>();
        if fields.len() != WORKER_BINDING_FIELDS
            || fields[1].len() != WORKER_SECRET_BYTES * 2
            || !fields[1].bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            bail!(InvalidInput, "invalid desktop worker binding");
        }
        let address: SocketAddr =
            fields[0].parse().map_err(|_| ErrorKind::InvalidInput)?;
        let parent = fields[2]
            .parse::<u32>()
            .map_err(|_| ErrorKind::InvalidInput)?;
        let session = fields[3]
            .parse::<u32>()
            .map_err(|_| ErrorKind::InvalidInput)?;
        if address.ip() != core::net::Ipv4Addr::LOCALHOST
            || address.port() == 0
            || parent == 0
            || session == 0
            || session > i32::MAX as u32
        {
            bail!(
                PermissionDenied,
                "desktop worker requires a local user session"
            );
        }
        Ok(Self {
            address,
            secret: fields[1].into(),
            parent,
            session,
        })
    }

    fn encode(&self) -> String {
        format!(
            "{}/{}/{}/{}",
            self.address, self.secret, self.parent, self.session
        )
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "operation", rename_all = "camelCase", deny_unknown_fields)]
enum Request {
    Capabilities,
    Stream { owner: String, start: Start },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Bootstrap {
    secret: String,
    config: Config,
    subsystems: crate::Subsystems,
    environment: crate::platform::Environment,
    state: String,
    root: String,
    share_roots: Vec<String>,
    rescan_secs: u64,
    diagnostics: SocketAddr,
    logging: crate::platform::DiagnosticOptions,
    request: Request,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Hello {
    secret: String,
    identity: windows::Identity,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    value: Option<Value>,
    error: Option<String>,
}

// The same core send/receive operations as the capture stream. A bounded
// length prefix preserves one control record across partial completions.
async fn send<T: Serialize>(fd: RawFd, value: &T) -> Result<()> {
    let payload = serde_json::to_vec(value)?;
    if payload.len() > WORKER_RECORD_BYTES {
        bail!(InvalidInput, "desktop worker record exceeds its limit");
    }
    let mut bytes = (payload.len() as u32).to_le_bytes().to_vec();
    bytes.extend(payload);
    let mut offset = 0;
    while offset < bytes.len() {
        let count = builtins::socket::send(
            &bytes[offset..],
            fd,
            (bytes.len() - offset) as u64,
            false,
        )
        .await? as usize;
        if count == 0 {
            return Err(ErrorKind::WriteZero.into());
        }
        offset += count;
    }
    Ok(())
}

async fn bytes(fd: RawFd, count: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(count);
    while bytes.len() < count {
        let remaining = count - bytes.len();
        if builtins::socket::recv(fd, &mut bytes, remaining as u64, false)
            .await?
            == 0
        {
            return Err(ErrorKind::UnexpectedEof.into());
        }
    }
    Ok(bytes)
}

async fn receive<T: DeserializeOwned>(fd: RawFd) -> Result<T> {
    let header = bytes(fd, WORKER_RECORD_HEADER).await?;
    let count = u32::from_le_bytes(
        header.try_into().map_err(|_| ErrorKind::InvalidData)?,
    ) as usize;
    if count == 0 || count > WORKER_RECORD_BYTES {
        bail!(InvalidData, "invalid desktop worker record length");
    }
    Ok(serde_json::from_slice(&bytes(fd, count).await?)?)
}

fn shutdown(fd: RawFd) {
    // 교시: "모든 기능이 바로 수행되고"
    // Keep the socket and its submitted buffers until cancellation completes.
    crate::http::shutdown(fd);
}

async fn handshake<T: DeserializeOwned>(fd: RawFd) -> Result<T> {
    let receive = receive(fd).fuse();
    let timeout =
        crate::time::sleep(Duration::from_secs(WORKER_START_TIMEOUT_SECONDS))
            .fuse();
    futures::pin_mut!(receive, timeout);
    futures::select! {
        result = receive => result,
        result = timeout => {
            shutdown(fd);
            let _ = receive.await;
            result?;
            Err(ErrorKind::TimedOut.into())
        },
    }
}

async fn accept(listener: &OwnedFd, address: SocketAddr) -> Result<OwnedFd> {
    let accept = builtins::socket::accept(listener.as_raw_fd()).fuse();
    let timeout =
        crate::time::sleep(Duration::from_secs(WORKER_START_TIMEOUT_SECONDS))
            .fuse();
    futures::pin_mut!(accept, timeout);
    futures::select! {
        result = accept => result,
        result = timeout => {
            // A local empty connection completes the submitted accept.
            if let Ok(wake) = builtins::socket::connect_tcp(address).await {
                let _ = wake.close().await;
            }
            if let Ok(socket) = accept.await { let _ = socket.close().await; }
            result?;
            Err(ErrorKind::TimedOut.into())
        },
    }
}

pub(super) async fn target(settings: &Settings) -> Result<Option<u32>> {
    if super::gstreamer::check_desktop().is_ok() {
        return Ok(None);
    }
    let executable = crate::platform::executable().await?;
    let result = settings
        .tools()
        .run(
            Job::new(&executable, &["desktop-session"]),
            Duration::from_secs(WORKER_START_TIMEOUT_SECONDS),
        )
        .await;
    if !result.ok() {
        bail!(
            PermissionDenied,
            "the Windows desktop session could not be selected"
        );
    }
    Ok(serde_json::from_str(&result.stdout)?)
}

/// WTS and account lookup run in a separate eDMA-owned process. They cannot
/// hold the resident filesystem, reporting or desktop event loop.
pub async fn locate() -> Result<()> {
    let mut bytes = serde_json::to_vec(&windows::target()?)?;
    bytes.push(b'\n');
    let mut offset = 0;
    while offset < bytes.len() {
        let count = builtins::pipe::write(
            &bytes[offset..],
            1,
            (bytes.len() - offset) as u64,
            false,
        )
        .await? as usize;
        if count == 0 {
            return Err(ErrorKind::WriteZero.into());
        }
        offset += count;
    }
    Ok(())
}

/// Called only by the eDMA-owned, windowless launch process. Task Scheduler's
/// COM calls do not run on the resident controller's event loop.
pub async fn launch(value: &str) -> Result<()> {
    let binding = Binding::parse(value)?;
    let executable = crate::platform::executable().await?;
    task::launch(&binding, &executable)
}

async fn remote(
    settings: &Settings,
    session: u32,
    request: Request,
    stop: super::control::Signal,
    mut launched: Option<(String, TypedTx<Result<Value>>)>,
    executable: &str,
) -> Result<Value> {
    // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야
    // 한다."
    let prepared = async {
        let current = windows::current()?;
        let mut random = [0; WORKER_SECRET_BYTES];
        builtins::clock::fill_random(&mut random).await?;
        let (listener, port) = super::listener().await?;
        let binding = Binding {
            address: SocketAddr::from(([127, 0, 0, 1], port)),
            secret: control::digest(&random),
            parent: current.process,
            session,
        };
        Ok::<_, wasm_direct_core::error::Error>((current, listener, binding))
    }
    .await;
    let (current, listener, binding) = match prepared {
        Ok(prepared) => prepared,
        Err(error) => {
            if let Some((_, reply)) = launched.take() {
                super::sessions::complete(reply, Err((*error.kind()).into()))
                    .await;
            }
            return Err(error);
        }
    };
    let result = async {
        let started = settings.tools().run(
            Job::new(executable, &["desktop-launch", "--binding", &binding.encode()]),
            Duration::from_secs(WORKER_START_TIMEOUT_SECONDS),
        ).await;
        if !started.ok() {
            bail!(PermissionDenied, "desktop worker launch failed: {}", started.reason());
        }
        let connection = accept(&listener, binding.address).await?;
        let fd = connection.as_raw_fd();
        let result = async {
            let hello: Hello = handshake(fd).await?;
            control::verify_credential(&hello.secret, &control::digest(binding.secret.as_bytes()))?;
            let identity = windows::process(hello.identity.process)?;
            if identity.process == current.process || identity.session != session
                || identity.owner != current.owner
                || hello.identity.session != identity.session
                || hello.identity.owner != identity.owner
            {
                bail!(PermissionDenied, "desktop worker identity does not match its session");
            }
            send(fd, &Bootstrap {
                secret: binding.secret.clone(),
                config: settings.config.clone(),
                subsystems: settings.subsystems.clone(),
                environment: settings.environment.clone(),
                state: settings.state.to_string_lossy().into_owned(),
                root: settings.filesystem.root().into(),
                share_roots: settings.share_roots.iter().map(|root| root.to_string_lossy().into_owned()).collect(),
                rescan_secs: settings.rescan_secs,
                diagnostics: settings.listen,
                logging: settings.logging.clone(),
                request,
            }).await?;
            if let Some((id, launched)) = launched.take() {
                super::sessions::complete(launched, Ok(json!({"session":id,"state":"connecting"}))).await;
            }
            let ended = builtins::pipe::pipe2::<bool>(super::consts::REPLY_MESSAGES).await?;
            let reply = {
            let result = receive::<Reply>(fd).fuse();
            // Match stream's existing shutdown check interval.
            let watch = async {
                let closed = ended.rx.next().fuse();
                futures::pin_mut!(closed);
                loop {
                    if super::stopping(settings, &stop).await? {
                        return send(fd, &json!({"stop":true})).await;
                    }
                    let delay = builtins::time::sleep(Duration::from_millis(WATCH_TICK_MS)).fuse();
                    futures::pin_mut!(delay);
                    futures::select! {
                        closed = closed => { closed?; return Ok(()); },
                        tick = delay => tick?,
                    }
                }
            }.fuse();
            futures::pin_mut!(result, watch);
            futures::select! {
                value = result => { let _ = ended.tx.send(true).await; let _ = watch.await; value },
                watched = watch => {
                    if watched.is_err() { shutdown(fd); }
                    let reply = result.await;
                    watched?;
                    reply
                },
            }
            };
            let read = ended.rx.close().await;
            let write = ended.tx.close().await;
            let reply = reply?;
            read?;
            write?;
            match (reply.value, reply.error) {
                (Some(value), None) => Ok(value),
                (None, Some(error)) => bail!(Other, "desktop worker: {error}"),
                _ => bail!(InvalidData, "invalid desktop worker completion"),
            }
        }.await;
        shutdown(fd);
        let closed = connection.close().await;
        let value = result?;
        closed?;
        Ok(value)
    }.await;
    if let (Some((_, launched)), Err(error)) = (launched.take(), &result) {
        super::sessions::complete(launched, Err((*error.kind()).into())).await;
    }
    let closed = listener.close().await;
    let value = result?;
    closed?;
    Ok(value)
}

pub(super) async fn capabilities(
    settings: &Settings,
    session: u32,
) -> Result<Value> {
    let executable = crate::platform::executable().await?;
    let (stop, work) = super::control::Signal::open().await?;
    let value = remote(
        settings,
        session,
        Request::Capabilities,
        stop.clone(),
        None,
        &executable,
    )
    .await;
    let closed = stop.close().await;
    let joined = work.await;
    let value = value?;
    closed?;
    joined?;
    Ok(value)
}

pub(super) async fn run(
    settings: &Settings,
    session: u32,
    owner: &str,
    start: &Start,
    stop: super::control::Signal,
    launched: TypedTx<Result<Value>>,
) -> Result<()> {
    let executable = match crate::platform::executable().await {
        Ok(executable) => executable,
        Err(error) => {
            super::sessions::complete(launched, Err((*error.kind()).into()))
                .await;
            return Err(error);
        }
    };
    remote(
        settings,
        session,
        Request::Stream {
            owner: owner.into(),
            start: start.clone(),
        },
        stop,
        Some((start.session.clone(), launched)),
        &executable,
    )
    .await?;
    Ok(())
}

// 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬 컨트롤러와
// HTTP 프로토콜 상에서 통신하는 것을 원칙으로 한다."
async fn stream(
    settings: Settings,
    owner: &str,
    start: &Start,
    stop: super::control::Signal,
) -> Result<Value> {
    super::validate(&settings, start).await?;
    super::run(&settings, owner, start, stop).await?;
    Ok(json!({"session":start.session,"state":"closed"}))
}

/// Worker entry. The binding is single-use, local and bound to a native SID
/// and session. No desktop, configuration or user record comes from a URL.
pub async fn worker(value: &str) -> Result<()> {
    let binding = Binding::parse(value)?;
    let identity = windows::current()?;
    let parent = windows::process(binding.parent)?;
    if identity.process == parent.process
        || identity.owner != parent.owner
        || identity.session != binding.session
    {
        bail!(
            PermissionDenied,
            "desktop worker parent or session rejected"
        );
    }
    // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야
    // 한다." The worker owns this stop queue until its child work has joined.
    let (signal, signal_work) = crate::shutdown::Signal::open().await?;
    let result = connected(binding, identity, signal.clone()).await;
    let closed = signal.close().await;
    let joined = signal_work.await;
    result.and(closed).and(joined)
}

async fn connected(
    binding: Binding,
    identity: windows::Identity,
    signal: crate::shutdown::Signal,
) -> Result<()> {
    let connection = builtins::socket::connect_tcp(binding.address).await?;
    let fd = connection.as_raw_fd();
    let result = async {
        send(
            fd,
            &Hello {
                secret: binding.secret.clone(),
                identity,
            },
        )
        .await?;
        let bootstrap: Bootstrap = handshake(fd).await?;
        control::verify_credential(
            &bootstrap.secret,
            &control::digest(binding.secret.as_bytes()),
        )?;
        let mut settings = Settings {
            config_path: crate::platform::native_path(
                &std::path::Path::new(&bootstrap.state).join(crate::consts::CONFIG)
            )?,
            preferences: None,
            diagnostics: Some(crate::platform::Diagnostics::remote(
                bootstrap.diagnostics,
            )),
            logging: bootstrap.logging,
            clipboard: None,
            file_roots: None,
            config: bootstrap.config,
            subsystems: bootstrap.subsystems,
            environment: bootstrap.environment,
            state: bootstrap.state.into(),
            listen: binding.address,
            filesystem: wasm_direct_fs::Filesystem::new(bootstrap.root.leak()),
            share_roots: bootstrap
                .share_roots
                .into_iter()
                .map(Into::into)
                .collect(),
            rescan_secs: bootstrap.rescan_secs,
            update_secs: crate::consts::UPDATE_SECONDS,
            shutdown: signal,
        };
        settings.validate()?;
        let roots_work = if settings.subsystems.filesystem()
            || settings.subsystems.desktop()
        {
            let (roots, work) = crate::files::Roots::open().await?;
            settings.file_roots = Some(roots);
            Some(work)
        } else {
            None
        };
        let (clipboard, clipboard_work) =
            crate::clipboard::Owner::open().await?;
        settings.clipboard = Some(clipboard);
        let (stop, stop_work) = super::control::Signal::open().await?;
        let work = async {
            match bootstrap.request {
                Request::Capabilities => {
                    super::gstreamer::check_desktop()?;
                    Ok(serde_json::to_value(
                        super::capture::capabilities(&settings).await?,
                    )?)
                }
                Request::Stream { owner, start } => {
                    stream(settings.clone(), &owner, &start, stop.clone()).await
                }
            }
        }
        .fuse();
        let control = receive::<Value>(fd).fuse();
        futures::pin_mut!(work, control);
        let result = futures::select! {
            result = work => result,
            control = control => {
                stop.stop().await?;
                settings.shutdown.request().await?;
                let result = work.await;
                match control {
                    Ok(value) if value == json!({"stop":true}) => result,
                    _ => Err(ErrorKind::ConnectionAborted.into()),
                }
            },
        };
        if let (Some(diagnostics), Err(error)) =
            (&settings.diagnostics, &result)
        {
            let _ = diagnostics
                .write(crate::platform::DiagnosticLevel::Error, error)
                .await;
        }
        let reply = match result {
            Ok(value) => Reply {
                value: Some(value),
                error: None,
            },
            Err(error) => Reply {
                value: None,
                error: Some(error.to_string()),
            },
        };
        let sent = send(fd, &reply).await;
        shutdown(fd);
        if !control.is_terminated() {
            let _ = control.await;
        }
        let stopped = stop.close().await;
        let stopped = stopped.and(stop_work.await);
        let clipboard_closed = settings
            .clipboard
            .as_ref()
            .ok_or(ErrorKind::NotFound)?
            .close()
            .await;
        let clipboard_closed = clipboard_closed.and(clipboard_work.await);
        let roots_closed = if let (Some(roots), Some(work)) =
            (&settings.file_roots, roots_work)
        {
            let closed = roots.close().await;
            closed.and(work.await)
        } else {
            Ok(())
        };
        sent.and(stopped).and(clipboard_closed).and(roots_closed)
    }
    .await;
    shutdown(fd);
    let closed = connection.close().await;
    result.and(closed)
}
