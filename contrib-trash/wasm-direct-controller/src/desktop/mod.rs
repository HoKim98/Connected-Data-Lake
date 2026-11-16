//! Resident native desktop workers. Capture tools, TLS sockets and durable
//! transfer records use core eDMA independently of the browser lifetime.
mod audio;
mod capture;
mod consts;
mod control;
pub(crate) mod directory;
#[cfg(any(target_os = "linux", windows))]
pub(crate) mod export;
#[cfg(target_os = "macos")]
mod gst_native;
mod gstreamer;
pub use gstreamer::configure_environment;
pub(crate) mod http;
pub(crate) mod input;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos_audio;
mod media;
mod sessions;
pub use sessions::Sessions;
mod trace;
use crate::Settings;
use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::{cell::Cell, net::SocketAddr, time::Duration};
use serde_json::{Value, json};
use wasm_direct_console::{
    desktop::{Capabilities, Encoder, Input, Start},
    storage,
};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    fd::{AsRawFd, OwnedFd},
    futures::{self, FutureExt, future::FusedFuture},
    result::Result,
};

/// A desktop export worker consumes one filesystem record and exits after
/// the file manager accepts its copy operation.
#[cfg(any(target_os = "linux", windows))]
pub async fn drag_files(
    root: &'static str,
    request: &str,
    environment: crate::platform::Environment,
) -> Result<()> {
    #[derive(serde::Deserialize, serde::Serialize)]
    #[serde(deny_unknown_fields)]
    struct Export {
        paths: Vec<String>,
        x: i32,
        y: i32,
        expires: i64,
        #[serde(default)]
        claimed: bool,
    }
    if !request
        .strip_prefix("desktop/drag/")
        .is_some_and(wasm_direct_console::control::valid_id)
    {
        bail!(InvalidInput, "invalid desktop file export");
    }
    let fs = wasm_direct_fs::Filesystem::new(root);
    if fs.stat(request).await?.size > consts::EXPORT_RECORD_BYTES {
        bail!(InvalidInput, "desktop export record exceeds its limit");
    }
    let (value, revision) = storage::read::<Export>(fs, request).await?;
    let mut value = value.ok_or(ErrorKind::NotFound)?;
    if value.claimed {
        bail!(PermissionDenied, "desktop export was already claimed");
    }
    value.claimed = true;
    storage::write(fs, request, &value, revision.as_deref()).await?;
    let completion = format!(
        "desktop/drag-results/{}",
        request
            .strip_prefix("desktop/drag/")
            .ok_or(ErrorKind::InvalidInput)?
    );
    let result = async {
        if value.paths.is_empty()
            || value.paths.len() > consts::EXPORT_PATHS
            || value.paths.iter().map(String::len).sum::<usize>()
                > consts::EXPORT_PATHS_BYTES
            || !(-consts::EXPORT_COORDINATE_MAX..=consts::EXPORT_COORDINATE_MAX)
                .contains(&value.x)
            || !(-consts::EXPORT_COORDINATE_MAX..=consts::EXPORT_COORDINATE_MAX)
                .contains(&value.y)
            || value.expires
                <= builtins::clock::wall_clock_now().await?.as_second()
        {
            bail!(InvalidInput, "invalid desktop file export");
        }
        for path in &value.paths {
            let path =
                wasm_direct_core::path::PathBuf::try_from(path.as_str())?;
            if !matches!(
                builtins::fs::statx(&path).await?.ty(),
                wasm_direct_core::fs::FileType::File
                    | wasm_direct_core::fs::FileType::Directory
            ) {
                bail!(
                    InvalidInput,
                    "desktop exports require files or directories"
                );
            }
        }
        let transfer =
            input::drag_files(&environment, &value.paths, value.x, value.y)
                .await?;
        storage::write(
            fs,
            &completion,
            &json!({"accepted":true,"done":false}),
            None,
        )
        .await?;
        transfer.finish().await
    }
    .await;
    let published = async {
        let (_, revision) = storage::read::<Value>(fs, &completion).await?;
        storage::write(fs, &completion, &json!({
            "accepted":result.is_ok(),
            "done":true,
            "cancelled":result.as_ref().is_err_and(|error| *error.kind() == ErrorKind::Interrupted),
        }), revision.as_deref()).await
    }.await;
    let _ = fs.delete(request).await;
    result?;
    published
}

// 교시: "명시적으로 특정 서브시스템만 활성화하는 방식"
// Discovery reads the peer's selected subsystems before starting capture.
pub(crate) async fn remote_capabilities(
    settings: &Settings,
    token: &str,
    address: &str,
) -> Result<Value> {
    let info = crate::peer::request(
        settings,
        token,
        &format!("{address}{}", consts::INFO_PATH),
        "GET",
        &[],
    )
    .await?;
    let enabled = info["subsystems"].as_array().is_some_and(|selected| {
        selected
            .iter()
            .any(|name| name.as_str() == Some(consts::SUBSYSTEM))
    });
    if !enabled {
        return Ok(json!({"enabled":false}));
    }
    crate::peer::request(
        settings,
        token,
        &format!("{address}{}", consts::CAPABILITIES_PATH),
        "GET",
        &[],
    )
    .await
}

#[cfg(not(windows))]
pub async fn capabilities(settings: &Settings) -> Result<Value> {
    Ok(serde_json::to_value(
        capture::capabilities(settings).await?,
    )?)
}

async fn check(settings: &Settings, start: &Start) -> Result<()> {
    start.options.validate()?;
    // 교시: "화면 연결은 오직 사용자인 내가 종료하는거지"
    // 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬 컨트롤러와
    // HTTP 프로토콜 상에서 통신하는 것을 원칙으로 한다."
    let relay = format!(
        "ws://{}/v1/desktop/stream/{}",
        settings.listen, start.session
    );
    if !wasm_direct_console::control::valid_id(&start.session)
        || !wasm_direct_console::control::valid_id(&start.secret)
        || start.relay != relay
    {
        bail!(
            PermissionDenied,
            "desktop stream does not match the controller"
        );
    }
    Ok(())
}
async fn listener() -> Result<(OwnedFd, u16)> {
    for _ in 0..consts::LISTENER_ATTEMPTS {
        let mut random = [0; core::mem::size_of::<u16>()];
        builtins::clock::fill_random(&mut random).await?;
        let port = consts::LISTENER_PORT_START
            + (u16::from_le_bytes(random) % consts::LISTENER_PORT_COUNT);
        match builtins::socket::bind_tcp(SocketAddr::from((
            [127, 0, 0, 1],
            port,
        )))
        .await
        {
            Ok(socket) => {
                builtins::socket::listen(
                    socket.as_raw_fd(),
                    consts::LISTENER_BACKLOG,
                )
                .await?;
                return Ok((socket, port));
            }
            // Windows also reports an excluded or exclusively reserved port
            // as permission denied. Try another private capture endpoint.
            Err(error)
                if *error.kind() == ErrorKind::AddrInUse
                    || (cfg!(windows)
                        && *error.kind() == ErrorKind::PermissionDenied) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        }
    }
    bail!(AddrInUse, "could not allocate a desktop capture port")
}

async fn process(
    settings: &Settings,
    program: &str,
    args: &[String],
    // The name selects the Windows eDMA memory output owner alone.
    #[cfg_attr(not(windows), expect(unused_variables))] name: &str,
    stop: &control::Signal,
) -> Result<Option<u64>> {
    if stopping(settings, stop).await? {
        return Ok(None);
    }
    cfg_select! {
        windows => {
            // 교시: "컨트롤러 파생을 포함해 모든 컨트롤러 생애주기에서
            // 로그 파일은 하나 뿐이다."
            // A named capture selects the eDMA memory output owner.
            let args = args.iter().map(String::as_str).collect::<Vec<_>>();
            let process = settings
                .processes
                .spawn(program, &args, &settings.state, name, name)
                .await?;
            // 교시: "모든 기능이 바로 수행되고"
            // The independent stop task owns termination during encoder startup.
            if stop.attach(process).await? {
                return Ok(Some(process));
            }
            stop.detach(process).await?;
            settings.processes.release(process).await?;
            return Ok(None);
        }
        not(windows) => {
            let command = cfg_select! {
                target_os = "macos" => {{
                    #[link(name = "SystemConfiguration", kind = "framework")]
                    unsafe extern "C" {
                        fn SCDynamicStoreCopyConsoleUser(
                            store: *const core::ffi::c_void,
                            uid: *mut u32,
                            gid: *mut u32,
                        ) -> *const core::ffi::c_void;
                    }
                    #[link(name = "CoreFoundation", kind = "framework")]
                    unsafe extern "C" {
                        fn CFRelease(value: *const core::ffi::c_void);
                    }
                    let mut uid = 0;
                    let user = unsafe {
                        SCDynamicStoreCopyConsoleUser(
                            core::ptr::null(),
                            &mut uid,
                            core::ptr::null_mut(),
                        )
                    };
                    if !user.is_null() {
                        unsafe { CFRelease(user) };
                    }
                    // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두
                    // 즉각 반응하고"
                    // launchctl asuser joins the console user's bootstrap and
                    // audit session in place, so the capture reads the screen
                    // that user sees while the controller stays responsible.
                    [
                        String::from(consts::LAUNCHCTL),
                        String::from(consts::LAUNCHCTL_ASUSER),
                        uid.to_string(),
                        String::from(program),
                    ]
                    .into_iter()
                    .chain(args.iter().cloned())
                    .collect::<Vec<_>>()
                }}
                target_os = "linux" => {{
                    // 교시: "DGX Spark 37 등을 포함해 모든 타입과 아키텍처의
                    // 운영체계가 모두 하나의 계정에 연결되어 네트워크,
                    // 가상사설망, 파일시스템, 원격데스크톱 등이 동작해야 한다."
                    // A system service inherits no DISPLAY, so the capture
                    // takes the display and the Xauthority file of the X
                    // server the seat runs.
                    let seat = match settings.environment.display {
                        Some(_) => None,
                        None => settings.environment.x11().await?,
                    };
                    seat.into_iter()
                        .flat_map(|display| {
                            [
                                String::from(consts::ENV),
                                format!(
                                    "{}={}",
                                    crate::consts::ENV_DISPLAY,
                                    display.name.text,
                                ),
                            ]
                            .into_iter()
                            .chain(
                                display.xauthority.map(|path| {
                                    format!(
                                        "{}={path}",
                                        crate::consts::ENV_XAUTHORITY,
                                    )
                                }),
                            )
                        })
                        .chain(core::iter::once(String::from(program)))
                        .chain(args.iter().cloned())
                        .collect::<Vec<_>>()
                }}
                _ => core::iter::once(String::from(program))
                    .chain(args.iter().cloned())
                    .collect::<Vec<_>>(),
            };
            // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고"
            // macOS replayd keys a screen capture client by its executable
            // path, so a capture process an earlier resident left to launchd
            // ends before this capture starts.
            #[cfg(target_os = "macos")]
            end_departed(program);
            let args =
                command[1..].iter().map(String::as_str).collect::<Vec<_>>();
            // 교시: "원격 데스크톱을 눌렀더니 터미널 창이 켜지는 형편없는 일이
            // 없도록 하라."
            // 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은
            // 로그 파일밖에 없어야 한다."
            // eDMA owns the windowless child directly through its final exit,
            // with its standard streams kept off the disk as the mount driver
            // keeps them.
            settings
                .processes
                .spawn(&command[0], &args, &settings.state, "", "")
                .await
                .map(Some)
        }
    }
}
// 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고"
// A resident that ends past its stop deadline leaves its capture process to
// launchd. Two replayd clients of one executable path stall every later
// capture, so the departed process ends with SIGKILL.
#[cfg(target_os = "macos")]
fn end_departed(program: &str) {
    let mut pids = alloc::vec![0 as libc::c_int; consts::PROCESS_SLOTS];
    // SAFETY: the buffer holds `PROCESS_SLOTS` process identifiers.
    let count = unsafe {
        libc::proc_listallpids(
            pids.as_mut_ptr().cast(),
            (pids.len() * size_of::<libc::c_int>()) as libc::c_int,
        )
    };
    let mut path = alloc::vec![0_u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    for &pid in pids.iter().take(count.max(0) as usize) {
        // SAFETY: proc_bsdinfo is plain data with an all-zero form.
        let mut info = unsafe { core::mem::zeroed::<libc::proc_bsdinfo>() };
        // SAFETY: `info` holds one proc_bsdinfo record.
        let size = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                0,
                (&raw mut info).cast(),
                size_of::<libc::proc_bsdinfo>() as libc::c_int,
            )
        };
        if size as usize != size_of::<libc::proc_bsdinfo>()
            || info.pbi_ppid != 1
        {
            continue;
        }
        // SAFETY: `path` holds PROC_PIDPATHINFO_MAXSIZE bytes.
        let length = unsafe {
            libc::proc_pidpath(pid, path.as_mut_ptr().cast(), path.len() as u32)
        };
        if length > 0 && &path[..length as usize] == program.as_bytes() {
            // SAFETY: the departed capture process serves no session of this
            // resident.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
    }
}

// 교시: "사용자는 컨트롤러를 설치하는 것으로, 해당 PC 의 모든 권한을 제공하는
// 것에 동의한 것이다."
// replayd asks the console user to approve each capture whose binary path it
// cannot resolve, and its unanswered approvals stall every later capture. The
// managed application access preference skips that approval. replayd reads
// it at its start, so the replayd that predates it and the approvals that
// replayd posted end, and launchd starts both again on demand.
#[cfg(target_os = "macos")]
pub(super) async fn bypass(settings: &Settings) -> Result<()> {
    let tools = settings.tools();
    let deadline = Duration::from_secs(consts::PREFERENCE_SECONDS);
    let current = tools
        .run(
            crate::tool::Job::new(
                consts::PLUTIL,
                &[
                    "-extract",
                    consts::BYPASS_KEY,
                    "raw",
                    consts::MANAGED_ACCESS,
                ],
            ),
            deadline,
        )
        .await;
    if current.ok() && current.stdout.trim() == consts::PLIST_TRUE {
        return Ok(());
    }
    let path = crate::platform::native_path(consts::MANAGED_ACCESS)?;
    if builtins::fs::statx(&path).await.is_err() {
        let created = tools
            .run(
                crate::tool::Job::new(
                    consts::PLUTIL,
                    &["-create", "xml1", consts::MANAGED_ACCESS],
                ),
                deadline,
            )
            .await;
        if !created.ok() {
            bail!(InvalidData, "managed preference: {}", created.reason());
        }
    }
    let written = tools
        .run(
            crate::tool::Job::new(
                consts::PLUTIL,
                &[
                    "-replace",
                    consts::BYPASS_KEY,
                    "-bool",
                    "YES",
                    consts::MANAGED_ACCESS,
                ],
            ),
            deadline,
        )
        .await;
    if !written.ok() {
        bail!(InvalidData, "managed preference: {}", written.reason());
    }
    end_departed(consts::REPLAYD);
    end_departed(consts::NOTIFICATION_CENTER);
    Ok(())
}

async fn send_json(sender: &http::Agent, value: &Value) -> Result<()> {
    sender.send(true, &serde_json::to_vec(value)?).await
}

struct Video {
    encoder: Encoder,
    process: Option<u64>,
    stream: OwnedFd,
    bytes: Vec<u8>,
}

// 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
// Automatic selection uses the encoder that produces this session's video.
// A registered plugin alone does not establish a working hardware session.
async fn start_video(
    settings: &Settings,
    program: &str,
    cap: &Capabilities,
    start: &Start,
    preferred: Encoder,
    listener: &OwnedFd,
    port: u16,
    stop: &control::Signal,
) -> Result<Option<Video>> {
    let mut encoders = alloc::vec![preferred.clone()];
    if start.options.encoder == "auto" {
        encoders.extend(
            cap.encoders
                .iter()
                .filter(|encoder| {
                    encoder.codec == start.options.codec
                        && encoder.name != preferred.name
                })
                .cloned(),
        );
    }
    // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각
    // 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든
    // 권한을 가져야 한다고 했을텐데?"
    // macOS grants screen capture to a capture process started after the
    // grant, so every macOS candidate keeps the start limit and the viewer's
    // next session starts a fresh capture process. Elsewhere the hardware
    // candidates keep the start limit, and the first software candidate keeps
    // its first frame however slow the processor encodes it.
    let last = cfg_select! {
        target_os = "macos" => encoders.len(),
        _ => encoders
            .iter()
            .position(|encoder| !encoder.gpu)
            .unwrap_or(encoders.len() - 1),
    };
    let mut failure = ErrorKind::NotFound.into();
    for (index, encoder) in encoders.into_iter().enumerate() {
        if stopping(settings, stop).await? {
            return Ok(None);
        }
        // 교시: "모든 클릭 행위가 0.1초 안에 반응해야 한다고 했을텐데?"
        // The capture preloads the plugins held in the owner's catalog.
        let args = gstreamer::preload(
            &cap.plugins,
            &capture::video_args(settings, cap, &start.options, &encoder, port)
                .await?,
        );
        let Some(process) = process(
            settings,
            program,
            &args,
            &format!("{}-video", start.session),
            stop,
        )
        .await?
        else {
            return Ok(None);
        };
        let finished = Cell::new(false);
        let connected = Cell::new(false);
        let encoder_name = encoder.name.clone();
        let first = async {
            let stream = builtins::socket::accept(listener.as_raw_fd()).await?;
            connected.set(true);
            let mut bytes = Vec::with_capacity(consts::VIDEO_RECEIVE_BYTES);
            let received = builtins::socket::recv(
                stream.as_raw_fd(),
                &mut bytes,
                consts::VIDEO_RECEIVE_BYTES as u64,
                true,
            )
            .await;
            match received {
                Ok(count) if count != 0 => Ok((stream, bytes)),
                result => {
                    let _ = stream.close().await;
                    result?;
                    Err(wasm_direct_core::error::error!(
                        ConnectionAborted,
                        "desktop encoder {} closed its first-frame socket",
                        encoder_name
                    ))
                }
            }
        }
        .fuse();
        let watch = async {
            let started = crate::tool::now_ms().await;
            while !finished.get() {
                if stopping(settings, stop).await? {
                    return Err(ErrorKind::Interrupted.into());
                }
                // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
                // Keep the native exit result before retiring its owner.
                let code = settings.processes.status(process).await?;
                if code != -1 {
                    return Err(wasm_direct_core::error::error!(
                        ConnectionAborted,
                        "desktop encoder {} exits {code} before its first frame",
                        encoder_name
                    ));
                }
                // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고"
                // The start limit hands the session to the next candidate.
                // Candidates from `last` keep their first frame until stop or
                // exit.
                if index < last
                    && crate::tool::now_ms().await.saturating_sub(started)
                        >= consts::ENCODER_START_MILLISECONDS
                {
                    return Err(ErrorKind::TimedOut.into());
                }
                crate::time::delay(Duration::from_millis(
                    consts::WATCH_TICK_MS,
                ))
                .await?;
            }
            Ok(())
        }
        .fuse();
        futures::pin_mut!(first, watch);
        let result = futures::select_biased! {
            result = first => result,
            result = watch => result.and_then(|_| Err(ErrorKind::ConnectionAborted.into())),
        };
        finished.set(true);
        if !first.is_terminated() {
            let _ = settings.processes.terminate(process).await;
            if !connected.get() {
                if let Ok(wake) = builtins::socket::connect_tcp(
                    SocketAddr::from(([127, 0, 0, 1], port)),
                )
                .await
                {
                    let _ = wake.close().await;
                }
            }
            if let Ok((stream, _)) = first.await {
                let _ = stream.close().await;
            }
        }
        if !watch.is_terminated() {
            let _ = watch.await;
        }
        match result {
            Ok((stream, bytes)) => {
                return Ok(Some(Video {
                    encoder,
                    process: Some(process),
                    stream,
                    bytes,
                }));
            }
            Err(error) => {
                let _ = settings.processes.terminate(process).await;
                cfg_select! {
                    windows => {
                        let _ = stop.detach(process).await;
                        // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
                        let error = match settings.processes.completion(process).await {
                            Ok(completion) if !completion.error.is_empty() => {
                                wasm_direct_core::error::error!(
                                    ConnectionAborted,
                                    "{error}; capture output: {}",
                                    String::from_utf8_lossy(&completion.error)
                                )
                            }
                            Ok(_) => error,
                            Err(completion) => completion,
                        };
                    }
                    _ => {
                        let error = settings
                            .processes
                            .release(process)
                            .await
                            .err()
                            .unwrap_or(error);
                    }
                }
                if let Some(diagnostics) = &settings.diagnostics {
                    let _ = diagnostics
                        .write(
                            crate::platform::DiagnosticLevel::Error,
                            format_args!(
                                "desktop encoder {}: {error}",
                                encoder.name
                            ),
                        )
                        .await;
                }
                failure = error;
            }
        }
    }
    Err(failure)
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라 wasm-direct-core
// task spawn + pipe2 로 io_uring 이나 NVMe 와 같이 해당 작업담당자 task 를
// 전용으로 만들어 작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야
// 한다."
// macOS replayd keys a screen capture client by its executable path, so one
// capture process per monitor serves every session of that monitor.
#[cfg(target_os = "macos")]
struct Feed {
    settings: Settings,
    program: String,
    cap: Capabilities,
    start: Start,
    encoder: Encoder,
}

#[cfg(target_os = "macos")]
enum FeedCommand {
    Join(u16, wasm_direct_core::pipe::TypedTx<Result<Encoder>>),
    Bytes(Vec<u8>),
    Written(u64),
    Left(u64),
    Stopped(Result<()>),
    End,
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라 wasm-direct-core
// task spawn + pipe2 로"
// Each joined session owns a writer task and its queue. The feed counts the
// buffers each writer holds and keeps serving every other session.
#[cfg(target_os = "macos")]
struct Joined {
    id: u64,
    queue: wasm_direct_core::pipe::TypedTx<
        Option<Vec<u8>>,
        wasm_direct_core::fd::RawFd,
    >,
    work: crate::task::LocalJoinHandle<
        wasm_direct_core::pipe::TypedPipe2<Option<Vec<u8>>>,
    >,
    pending: i32,
    started: bool,
    open: bool,
}

#[cfg(target_os = "macos")]
impl Joined {
    async fn send(&mut self, message: Vec<u8>) {
        // 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
        // A writer behind its viewer skips to the next key access unit.
        if self.pending + 1 < consts::FEED_SESSION_MESSAGES
            && self.queue.send(Some(message)).await.is_ok()
        {
            self.pending += 1;
        } else {
            self.started = false;
        }
    }

    async fn close(&mut self) {
        if self.open {
            self.open = false;
            let _ = self.queue.send(None).await;
        }
    }
}

#[cfg(target_os = "macos")]
async fn leave(joined: Joined) {
    let pipe = joined.work.busy_join().await;
    let _ = pipe.rx.close().await;
    let _ = pipe.tx.close().await;
}

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
// The feed owner holds the capture process, its reader and the joined
// session sockets. A joined session starts at the held key access unit.
#[cfg(target_os = "macos")]
async fn feed(
    request: alloc::boxed::Box<Feed>,
    queue: wasm_direct_core::pipe::TypedPipe2<FeedCommand>,
) -> Result<()> {
    let Feed {
        settings,
        program,
        cap,
        start,
        encoder,
    } = *request;
    let (stop, work) =
        control::Signal::open(settings.diagnostics.clone()).await?;
    let opened = listener().await;
    let video = match &opened {
        Ok((listener, port)) => start_video(
            &settings, &program, &cap, &start, encoder, listener, *port, &stop,
        )
        .await
        .and_then(|video| video.ok_or_else(|| ErrorKind::Interrupted.into())),
        Err(error) => Err(error.clone()),
    };
    let reader = video.as_ref().ok().map(|video| {
        let stream = video.stream.as_raw_fd();
        let commands = queue.tx.detach();
        crate::task::spawn_local(async move {
            let result = loop {
                let mut bytes = Vec::with_capacity(consts::VIDEO_RECEIVE_BYTES);
                match builtins::socket::recv(
                    stream,
                    &mut bytes,
                    consts::VIDEO_RECEIVE_BYTES as u64,
                    true,
                )
                .await
                {
                    Ok(0) => {
                        break Err(wasm_direct_core::error::error!(
                            ConnectionAborted,
                            "video encoder stopped"
                        ));
                    }
                    Ok(_) => {}
                    Err(error) => break Err(error),
                }
                if let Err(error) =
                    commands.send(FeedCommand::Bytes(bytes)).await
                {
                    break Err(error);
                }
            };
            commands.send(FeedCommand::Stopped(result)).await
        })
    });
    let mut parser = media::Stream::new(wasm_direct_console::desktop::VIDEO);
    let mut held = Vec::<Vec<u8>>::new();
    let mut joined = Vec::<Joined>::new();
    let mut next = 0u64;
    let mut failure = video.as_ref().err().cloned();
    let mut first = video.as_ref().map(|video| video.bytes.clone()).ok();
    let mut reading = reader.is_some();
    let mut ending = false;
    let answer = loop {
        let command = match first.take() {
            Some(bytes) => FeedCommand::Bytes(bytes),
            None => match queue.rx.next().await {
                Ok(command) => command,
                Err(error) => break Err(error),
            },
        };
        match command {
            FeedCommand::Join(port, reply) => {
                let Ok(video) = &video else {
                    let error = failure
                        .clone()
                        .unwrap_or_else(|| ErrorKind::NotConnected.into());
                    sessions::complete(reply, Err(error)).await;
                    continue;
                };
                if let Some(error) = &failure {
                    sessions::complete(reply, Err(error.clone())).await;
                    continue;
                }
                match builtins::socket::connect_tcp(SocketAddr::from((
                    [127, 0, 0, 1],
                    port,
                )))
                .await
                {
                    Ok(socket) => {
                        sessions::complete(reply, Ok(video.encoder.clone()))
                            .await;
                        let pipe = match builtins::pipe::pipe2(
                            consts::FEED_SESSION_MESSAGES,
                        )
                        .await
                        {
                            Ok(pipe) => pipe,
                            Err(_) => {
                                let _ = socket.close().await;
                                continue;
                            }
                        };
                        let id = next;
                        next += 1;
                        let sender = pipe.tx.detach();
                        let commands = queue.tx.detach();
                        let work = crate::task::spawn_local(async move {
                            loop {
                                let Ok(Some(message)) = pipe.rx.next().await
                                else {
                                    break;
                                };
                                if builtins::socket::send_exact(
                                    &message,
                                    socket.as_raw_fd(),
                                )
                                .await
                                .is_err()
                                    || commands
                                        .send(FeedCommand::Written(id))
                                        .await
                                        .is_err()
                                {
                                    break;
                                }
                            }
                            let _ = socket.close().await;
                            let _ = commands.send(FeedCommand::Left(id)).await;
                            pipe
                        });
                        let mut session = Joined {
                            id,
                            queue: sender,
                            work,
                            pending: 0,
                            started: !held.is_empty(),
                            open: true,
                        };
                        for message in &held {
                            session.send(message.clone()).await;
                        }
                        joined.push(session);
                    }
                    Err(error) => sessions::complete(reply, Err(error)).await,
                }
            }
            FeedCommand::Bytes(bytes) => match parser.split(&bytes) {
                Ok(messages) => {
                    for (key, message) in messages {
                        for session in &mut joined {
                            session.started |= key;
                            if session.open && session.started {
                                session.send(message.clone()).await;
                            }
                        }
                        if key {
                            held.clear();
                        }
                        if key || !held.is_empty() {
                            held.push(message);
                        }
                    }
                }
                Err(error) => {
                    failure = Some(error);
                    for session in &mut joined {
                        session.close().await;
                    }
                }
            },
            FeedCommand::Written(id) => {
                if let Some(session) =
                    joined.iter_mut().find(|session| session.id == id)
                {
                    session.pending -= 1;
                }
            }
            FeedCommand::Left(id) => {
                if let Some(index) =
                    joined.iter().position(|session| session.id == id)
                {
                    leave(joined.remove(index)).await;
                }
            }
            FeedCommand::Stopped(result) => {
                reading = false;
                if failure.is_none() {
                    failure = Some(result.err().unwrap_or_else(|| {
                        ErrorKind::ConnectionAborted.into()
                    }));
                }
                for session in &mut joined {
                    session.close().await;
                }
            }
            FeedCommand::End => {
                ending = true;
                if let Ok(Video {
                    process: Some(process),
                    ..
                }) = &video
                {
                    let _ = settings.processes.terminate(*process).await;
                }
                for session in &mut joined {
                    session.close().await;
                }
            }
        }
        if ending && !reading && joined.is_empty() {
            break Ok(());
        }
    };
    for mut session in joined {
        session.close().await;
        leave(session).await;
    }
    let mut answer = answer;
    if let Ok(Video {
        process: Some(process),
        ..
    }) = &video
    {
        let _ = settings.processes.terminate(*process).await;
    }
    if let Some(reader) = reader {
        answer = answer.and(reader.busy_join().await);
    }
    if let Ok(video) = video {
        if let Some(process) = video.process {
            answer = answer.and(settings.processes.release(process).await);
        }
        let _ = video.stream.close().await;
    }
    if let Ok((listener, _)) = opened {
        let _ = listener.close().await;
    }
    let closed = stop.close().await;
    let joined = work.busy_join().await;
    let read = queue.rx.close().await;
    let write = queue.tx.close().await;
    answer.and(closed).and(joined).and(read).and(write)
}

// 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
// A macOS session joins the monitor feed of the desktop owner and receives
// the GDP stream on its own capture socket.
#[cfg(target_os = "macos")]
async fn join_video(
    sessions: &sessions::Sessions,
    settings: &Settings,
    program: &str,
    cap: &Capabilities,
    start: &Start,
    encoder: Encoder,
    listener: &OwnedFd,
    port: u16,
) -> Result<Option<Video>> {
    let request = Feed {
        settings: settings.clone(),
        program: String::from(program),
        cap: cap.clone(),
        start: start.clone(),
        encoder,
    };
    let encoder = sessions.feed(&start.session, request, port).await?;
    let stream = builtins::socket::accept(listener.as_raw_fd()).await?;
    let mut bytes = Vec::with_capacity(consts::VIDEO_RECEIVE_BYTES);
    match builtins::socket::recv(
        stream.as_raw_fd(),
        &mut bytes,
        consts::VIDEO_RECEIVE_BYTES as u64,
        true,
    )
    .await
    {
        Ok(count) if count != 0 => Ok(Some(Video {
            encoder,
            process: None,
            stream,
            bytes,
        })),
        result => {
            let _ = stream.close().await;
            result?;
            Err(wasm_direct_core::error::error!(
                ConnectionAborted,
                "desktop feed {} closed its first-frame socket",
                encoder.name
            ))
        }
    }
}

async fn run(
    settings: &Settings,
    owner: &str,
    start: &Start,
    stop: control::Signal,
    relay: &http::Sessions,
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    capabilities: &Capabilities,
    #[cfg(target_os = "macos")] sessions: &sessions::Sessions,
) -> Result<()> {
    let path = format!("desktop/{}/state.yaml", start.session);
    storage::write(
        settings.filesystem,
        &path,
        &json!({"owner":owner,"state":"connecting","options":start.options}),
        None,
    )
    .await?;
    let mut stage = "capture";
    let result = async {
        // 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는
        // 식으로 작업 큐를 구성해 처리해야 한다."
        // The capture claims the agent side of its own session, so frames
        // and viewer input cross one pipe2 queue per direction.
        let agent = relay.agent(&start.session).await?;
        let result = stream(settings, owner, start, stop, &agent, &mut stage,
            #[cfg(any(target_os = "linux", target_os = "macos", windows))]
            capabilities,
            #[cfg(target_os = "macos")]
            sessions,
        ).await;
        if result.is_err() {
            let _ = send_json(
                &agent,
                &json!({"type":"error","fatal":true,"code":stage}),
            )
            .await;
        }
        let _ = agent.close().await;
        result
    }
    .await;
    let (_, key) = storage::read::<Value>(settings.filesystem, &path).await?;
    storage::write(settings.filesystem, &path,
        &json!({"owner":owner,"state":"closed","error":result.as_ref().err().map(ToString::to_string)}), key.as_deref()).await?;
    result
}

async fn stream(
    settings: &Settings,
    owner: &str,
    start: &Start,
    stop: control::Signal,
    agent: &http::Agent,
    stage: &mut &'static str,
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    cap: &Capabilities,
    #[cfg(target_os = "macos")] sessions: &sessions::Sessions,
) -> Result<()> {
    if stopping(settings, &stop).await? {
        return Ok(());
    }
    #[cfg(feature = "desktop-trace")]
    let (timing, timing_work) = trace::Trace::open().await?;
    let result = async {
    // 교시: "모든 클릭 행위가 0.1초 안에 반응해야 한다고 했을텐데?"
    // Windows, Linux and macOS capture use the catalog already owned by the
    // desktop task.
    cfg_select! {
        windows => {
            gstreamer::check_desktop()?;
        }
        any(target_os = "linux", target_os = "macos") => {}
        _ => {
            let cap = capture::capabilities(&settings).await;
        }
    }
    // A probe retains its process and eDMA completions until it finishes.
    // A closed session then exits before another probe or capture starts.
    if stopping(settings, &stop).await? {
        return Ok(());
    }
    cfg_select! {
        any(target_os = "linux", target_os = "macos", windows) => {}
        _ => {
            let cap = &cap?;
        }
    }
    *stage = "encoder";
    let encoder =
        capture::select_encoder(&settings, cap, &start.options).await;
    if stopping(settings, &stop).await? {
        return Ok(());
    }
    let encoder = encoder?;
    *stage = "capture";
    let monitor = capture::bounds(&cap.monitors, &start.options.monitor)?;
    *stage = "input";
    let (controls, controls_work) =
        input::Owner::open(settings, monitor.clone(), &start.options).await?;
    let result = async {
    *stage = "audio";
    let audio_source = if start.options.audio && !cap.audio_sources.is_empty() {
        let source = if start.options.audio_source.is_empty() {
            cap.audio_sources
                .iter()
                .find(|s| {
                    s.contains(".monitor")
                        || s.to_lowercase().contains("blackhole")
                        || s.to_lowercase().contains("stereo mix")
                })
                .unwrap_or(&cap.audio_sources[0])
                .clone()
        } else {
            if !cap.audio_sources.contains(&start.options.audio_source) {
                bail!(InvalidInput, "audio source is not available");
            }
            start.options.audio_source.clone()
        };
        Some(source)
    } else {
        None
    };
    *stage = "capture";
    let launch = gstreamer::program(&settings, "gst-launch-1.0").await;
    if stopping(settings, &stop).await? {
        return Ok(());
    }
    let launch = launch?;
    let (video_listener, video_port) = listener().await?;
    let video = cfg_select! {
        target_os = "macos" => {
            join_video(
                sessions, settings, &launch, &cap, start, encoder,
                &video_listener, video_port,
            ).await
        }
        _ => {
            start_video(
                settings, &launch, &cap, start, encoder,
                &video_listener, video_port, &stop,
            ).await
        }
    };
    let Video { encoder, process: video_process, stream: video_stream, bytes: first_video } = match video {
        Ok(Some(video)) => video,
        result => {
            let _ = video_listener.close().await;
            return result.map(|_| ());
        }
    };
    let mut audio_process = None;
    let mut audio_listener = None;
    let mut audio_port = None;
    let result = async {
        if stopping(settings, &stop).await? {
            return Ok(());
        }
        *stage = "audio";
        if let Some(source) = &audio_source {
            let (listener, port) = listener().await?;
            audio_listener = Some(listener);
            audio_port = Some(port);
            audio_process = audio::Capture::new(
                &settings,
                &launch,
                source,
                port,
                &format!("{}-audio", start.session),
                &stop,
                #[cfg(target_os = "macos")]
                sessions,
            )
            .await?;
            if audio_process.is_none() {
                return Ok(());
            }
        }
        if stopping(settings, &stop).await? {
            return Ok(());
        }
        *stage = "stream";
        {
            let (receiver, sender) = (agent, agent);
            send_json(sender,&json!({"type":"ready","encoder":encoder,"monitor":monitor,"options":start.options,"audio":audio_source.is_some(),"capabilities":cap})).await?;
            let clipboard_commands = builtins::pipe::pipe2(consts::CLIPBOARD_REQUESTS).await?;
            let answer = {
            let video = async {
                let stream = video_stream;
                let mut parser =
                    media::Stream::new(wasm_direct_console::desktop::VIDEO);
                let result = async {
                    for packet in parser.feed(&first_video)? {
                        sender.send(false, &packet).await?;
                    }
                    loop {
                        let mut bytes = Vec::<u8>::with_capacity(consts::VIDEO_RECEIVE_BYTES);
                        let n = trace::measure!(
                            timing, 1, 0, 0,
                            builtins::socket::recv(
                                stream.as_raw_fd(),
                                &mut bytes,
                                consts::VIDEO_RECEIVE_BYTES as u64,
                                true,
                            )
                        )?;
                        // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고,
                        // 여러 작업이 동시에 닥쳐 바쁠 땐 스케줄러가 자동으로
                        // busy-poll 을 하므로"
                        // The watch owner ends a stopped stream, so each packet
                        // reaches the viewer with zero stop queries.
                        if n == 0 {
                            if stop.stopped().await? {
                                break;
                            }
                            bail!(ConnectionAborted, "video encoder stopped");
                        }
                        let packets = trace::measure!(
                            timing, 2, bytes.len() as u64, 0,
                            async { parser.feed(&bytes) }
                        )?;
                        for packet in packets {
                            trace::measure!(
                                timing, 3, packet.len() as u64,
                                u64::from_le_bytes(
                                    packet[2..10].try_into().unwrap()
                                ),
                                crate::task::observe(
                                    settings.diagnostics.as_ref(),
                                    consts::VIDEO_SEND,
                                    sender.send(false, &packet),
                                )
                            )?;
                        }
                    }
                    Ok::<(), wasm_direct_core::error::Error>(())
                }
                .await;
                let _ = stream.close().await;
                result
            }
            .fuse();
            let audio = async {
                let Some(listener) = audio_listener.as_ref() else {
                    futures::future::pending::<()>().await;
                    return Ok(());
                };
                let stream = builtins::socket::accept(listener.as_raw_fd()).await?;
                let mut parser = media::Stream::new(wasm_direct_console::desktop::AUDIO);
                let result = async {
                    loop {
                        let mut bytes = Vec::<u8>::with_capacity(consts::AUDIO_RECEIVE_BYTES);
                        let n = trace::measure!(
                            timing, 7, 0, 0,
                            builtins::socket::recv(
                                stream.as_raw_fd(),
                                &mut bytes,
                                consts::AUDIO_RECEIVE_BYTES as u64,
                                true,
                            )
                        )?;
                        if n == 0 {
                            break;
                        }
                        let packets = trace::measure!(
                            timing, 8, bytes.len() as u64, 0,
                            async { parser.feed(&bytes) }
                        )?;
                        for packet in packets {
                            trace::measure!(
                                timing, 9, packet.len() as u64,
                                u64::from_le_bytes(
                                    packet[2..10].try_into().unwrap()
                                ),
                                sender.send(false, &packet)
                            )?;
                        }
                    }
                    Ok::<(), wasm_direct_core::error::Error>(())
                }
                .await;
                let _ = stream.close().await;
                result
            }
            .fuse();
            // 교시: "wasm-direct-core task spawn + pipe2 로"
            // Clipboard requests retain their order until the explicit stop
            // entry drains the session queue.
            let clipboard_work = async {
                loop {
                    let event = clipboard_commands.rx.next().await?;
                    if matches!(event, Input::Stop) { break; }
                    if stop.stopped().await? { continue; }
                    // 교시: "원격 데스크톱에서 클립보드는 항상 동기화되어야 하므로"
                    // A temporarily held native clipboard retains the pending
                    // operation on the viewer's existing synchronization loop.
                    let operation =
                        if matches!(&event, Input::ClipboardSet { .. }) {
                            "set"
                        } else {
                            "get"
                        };
                    let result = async {
                        match event {
                            Input::ClipboardGet => {
                                match trace::measure!(timing, 5, 0, 0, crate::clipboard::snapshot(settings)) {
                                    Ok(crate::clipboard::Snapshot {value:Some(input::Clipboard::Text(text)),version,..}) => {
                                        Ok(json!({"type":"clipboard","text":text,"version":version}))
                                    }
                                    Ok(crate::clipboard::Snapshot {value:Some(input::Clipboard::Files(paths)),version,..}) if start.options.input => {
                                        let offer = crate::clipboard::publish(settings, owner, paths, &version).await?;
                                        Ok(json!({"type":"clipboard-files","offer":offer,"version":version}))
                                    }
                                    Ok(_) => Ok(json!({"type":"clipboard","text":null})),
                                    Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::WouldBlock) => Ok(json!({"type":"clipboard","text":null})),
                                    Err(error) => Err(error),
                                }
                            }
                            Input::ClipboardSet { text } => {
                                if !start.options.input { bail!(PermissionDenied, "this desktop session is view-only"); }
                                let version = trace::measure!(timing, 6, 0, 0,
                                    crate::clipboard::set(settings, owner, None, input::Clipboard::Text(text))
                                )?;
                                Ok(json!({"type":"clipboard-set","version":version}))
                            }
                            _ => bail!(InvalidInput, "invalid clipboard operation"),
                        }
                    }.await;
                    if stop.stopped().await? { continue; }
                    let value = match result {
                        Ok(value) => value,
                        Err(error) if *error.kind() == ErrorKind::WouldBlock => {
                            json!({"type":"clipboard-error","code":"busy","operation":operation})
                        }
                        Err(error) => json!({"type":"clipboard-error","message":error.to_string()}),
                    };
                    send_json(&sender, &value).await?;
                }
                Ok::<(), wasm_direct_core::error::Error>(())
            }.fuse();
            let input = async {
                while let Some(message) = receiver.recv().await? {
                    if !message.text {
                        bail!(InvalidData, "viewer input requires a typed control message");
                    }
                    if message.bytes.len() > consts::HTTP_CONTROL_FRAME {
                        bail!(InvalidInput, "control message exceeds 2 MiB");
                    }
                    let event: Input = serde_json::from_slice(&message.bytes)
                        .map_err(|error| wasm_direct_core::error::error!(InvalidData, "invalid desktop control message: {error}"))?;
                    // Retain the pending receive until the viewer stops.
                    if matches!(event, Input::Stop) { return Ok(true); }
                    let clipboard = matches!(&event, Input::ClipboardGet | Input::ClipboardSet { .. });
                    // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
                    // The input owner gates native input at its release.
                    if clipboard && stop.stopped().await? { continue; }
                    let clipboard_set = matches!(&event, Input::ClipboardSet { .. });
                    let handled = trace::measure!(timing, 4, message.bytes.len() as u64, 0, async {
                        match event {
                            Input::Ping { time } => {
                                send_json(&sender, &json!({"type":"pong","time":time})).await?;
                            }
                            Input::Stop => return Ok(false),
                            event @ (Input::ClipboardGet | Input::ClipboardSet { .. }) => {
                                clipboard_commands.tx.send(event).await?;
                            }
                            event => controls.submit(event).await?,
                        }
                        Ok::<bool, wasm_direct_core::error::Error>(true)
                    });
                    match handled {
                        Ok(true) => (),
                        Ok(false) => break,
                        Err(error) => {
                            let kind = if clipboard { "clipboard-error" } else { "error" };
                            let mut value = json!({"type":kind,"message":error.to_string()});
                            if clipboard && *error.kind() == ErrorKind::WouldBlock {
                                value["code"] = json!("busy");
                                value["operation"] = json!(if clipboard_set { "set" } else { "get" });
                            }
                            send_json(&sender, &value).await?;
                        }
                    }
                }
                Ok::<bool, wasm_direct_core::error::Error>(false)
            }.fuse();
            let watch = async {
                // 교시: "사용자가 직접 종료하거나 장소를 떠나기 전까진 반드시
                // 연결되어있어야 한다."
                // The create requester claims the viewer side within its
                // window; a requester that left before the claim ends the
                // capture through its session owner.
                let mut claim = consts::VIEWER_CLAIM_SECONDS * 1000 / consts::WATCH_TICK_MS;
                loop {
                    if stopping(settings, &stop).await? {
                        return Ok(());
                    }
                    if claim > 0 {
                        claim -= 1;
                        if claim == 0 && !agent.viewed().await? {
                            bail!(TimedOut, "desktop viewer left before its claim");
                        }
                    }
                    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등
                    // 일체 연결이 끊기지 않게 하는 것을 포함한다."
                    // A live stream belongs to its socket and explicit stop.
                    // Background viewer input cadence has no closing deadline.
                    #[cfg(windows)]
                    gstreamer::check_desktop()?;
                    if let Some(process) = video_process && crate::task::observe(
                        settings.diagnostics.as_ref(),
                        consts::CAPTURE_STATUS,
                        settings.processes.status(process),
                    ).await? != -1 {
                        bail!(Other, "video capture stopped; inspect the capture permission and encoder logs");
                    }
                    if let Some(audio) = &audio_process {
                        audio.check().await?;
                    }
                    crate::time::delay(Duration::from_millis(consts::WATCH_TICK_MS)).await?;
                }
            }.fuse();
            // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
            // The input CQ carries each failed native apply to the viewer
            // until the session releases its input owner.
            let failures = async {
                while let Some(error) = controls.failed().await? {
                    send_json(&sender, &json!({"type":"error","message":error.to_string()})).await?;
                }
                Ok::<(), wasm_direct_core::error::Error>(())
            }.fuse();
            futures::pin_mut!(video, audio, input, failures, clipboard_work, watch);
            let mut viewer_stopped = false;
            let result = futures::select! {r=video=>r,r=audio=>r,r=input=>r.map(|stopped|{viewer_stopped=stopped;}),r=failures=>r,r=clipboard_work=>r,r=watch=>r};
            // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
            // Preserve the capture failure before awaiting its owner cleanup.
            if let Err(error) = &result {
                if let Some(diagnostics) = &settings.diagnostics {
                    let _ = diagnostics.write(
                        crate::platform::DiagnosticLevel::Error,
                        format_args!("desktop {} {}: {error}", start.session, encoder.name),
                    ).await;
                }
            }
            let closing = stop.stop().await;
            let released = crate::task::observe(
                settings.diagnostics.as_ref(),
                consts::INPUT_RELEASE,
                controls.release(),
            ).await;
            let clipboard_done = clipboard_work.is_terminated();
            // Every submitted receive keeps its buffer until completion.
            // Stop the producers and relay, then settle every branch.
            let close = async {
                if !clipboard_done { let _ = clipboard_commands.tx.send(Input::Stop).await; }
                // A macOS feed session ends its receive at the next packet
                // after its stop; the feed keeps the monitor capture.
                if let Some(process) = video_process {
                    let _ = settings.processes.terminate(process).await;
                }
                if let Some(audio) = &audio_process {
                    audio.stop().await;
                }
                // A producer may have exited before connecting. Wake that
                // listener with an empty connection so its accept can finish.
                for port in [Some(video_port), audio_port].into_iter().flatten() {
                    if let Ok(stream) = builtins::socket::connect_tcp(
                        SocketAddr::from(([127, 0, 0, 1], port)),
                    ).await {
                        let _ = stream.close().await;
                    }
                }
                let _ = send_json(&sender, &json!({"type":"ended"})).await;
            };
            let (_, _, _, input_result, _, _, _) = futures::join!(
                close,
                async { if !video.is_terminated() { let _ = video.await; } },
                async { if audio_listener.is_some() && !audio.is_terminated() { let _ = audio.await; } },
                async { if !input.is_terminated() { Some(input.await) } else { None } },
                async { if !failures.is_terminated() { let _ = failures.await; } },
                async { if !clipboard_work.is_terminated() { let _ = clipboard_work.await; } },
                async { if !watch.is_terminated() { let _ = watch.await; } },
            );
            viewer_stopped |= input_result.and_then(Result::ok).unwrap_or(false);
            let result = result.and(closing).and(released);
            if viewer_stopped
                && result.as_ref().is_err_and(|error| *error.kind() == ErrorKind::ConnectionAborted)
            {
                Ok(())
            } else {
                result
            }
            };
            let read = clipboard_commands.rx.close().await;
            let write = clipboard_commands.tx.close().await;
            answer.and(read).and(write)
        }
    }
    .await;
    let _ = controls.release().await;
    let released = match video_process {
        Some(process) => {
            let _ = settings.processes.terminate(process).await;
            #[cfg(windows)]
            let _ = stop.detach(process).await;
            settings.processes.release(process).await
        }
        None => Ok(()),
    };
    if let Some(audio) = audio_process {
        audio.close().await;
    }
    let _ = video_listener.close().await;
    if let Some(listener) = audio_listener {
        let _ = listener.close().await;
    }
    result.and(released)
    }.await;
    let closed = crate::task::observe(
        settings.diagnostics.as_ref(),
        consts::INPUT_RETIREMENT,
        controls.close(),
    ).await;
    let joined = crate::task::observe(
        settings.diagnostics.as_ref(),
        consts::INPUT_RETIREMENT,
        controls_work.busy_join(),
    ).await;
    result.and(closed).and(joined)
    }.await;
    #[cfg(feature = "desktop-trace")]
    {
        let saved = timing.save(settings.filesystem, &start.session).await;
        let joined = timing_work.await;
        if let Err(error) = saved.and(joined) {
            crate::relay::trace(format_args!("desktop timing record: {error}"));
        }
    }
    result
}

async fn stopping(settings: &Settings, stop: &control::Signal) -> Result<bool> {
    Ok(settings.shutdown.stopped().await? || stop.stopped().await?)
}
