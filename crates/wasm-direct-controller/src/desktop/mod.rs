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

async fn validate(settings: &Settings, start: &Start) -> Result<()> {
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
    name: &str,
    stop: &control::Signal,
) -> Result<Option<u64>> {
    let args = gstreamer::arguments(program, args).await?;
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
                .spawn(
                    program,
                    &args,
                    &settings.state.to_string_lossy(),
                    name,
                    name,
                )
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
            builtins::fs::mkdir(
                &crate::platform::native_path(&settings.state.join("proc"))?,
                0o700,
                true,
            )
            .await?;
            let out = settings
                .state
                .join("proc")
                .join(format!("desktop-{name}.out"));
            let err = out.with_extension("err");
            let args = args.iter().map(String::as_str).collect::<Vec<_>>();
            // 교시: "원격 데스크톱을 눌렀더니 터미널 창이 켜지는 형편없는 일이
            // 없도록 하라."
            // eDMA owns the windowless child directly through its final exit.
            settings
                .processes
                .spawn(
                    program,
                    &args,
                    &settings.state.to_string_lossy(),
                    &out.to_string_lossy(),
                    &err.to_string_lossy(),
                )
                .await
                .map(Some)
        }
    }
}
async fn send_json(
    sender: &wasm_direct_tls::websocket::Sender<'_>,
    value: &Value,
) -> Result<()> {
    sender.send(true, &serde_json::to_vec(value)?).await
}

struct Video {
    encoder: Encoder,
    process: u64,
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
    let mut failure = ErrorKind::NotFound.into();
    for encoder in encoders {
        if stopping(settings, stop).await? {
            return Ok(None);
        }
        let args =
            capture::video_args(settings, cap, &start.options, &encoder, port)
                .await?;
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
                if crate::tool::now_ms().await.saturating_sub(started)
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
                    process,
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
async fn run(
    settings: &Settings,
    owner: &str,
    start: &Start,
    stop: control::Signal,
    #[cfg(windows)] capabilities: &Capabilities,
) -> Result<()> {
    let path = format!("desktop/{}/state.yaml", start.session);
    storage::write(
        settings.filesystem,
        &path,
        &json!({"owner":owner,"state":"connecting","options":start.options}),
        None,
    )
    .await?;
    let mut socket =
        wasm_direct_tls::websocket::Client::connect(&start.relay).await?;
    #[cfg(windows)]
    let transport = socket.take_socket().ok_or(ErrorKind::NotConnected)?;
    #[cfg(windows)]
    stop.socket(Some(transport.as_raw_fd())).await?;
    #[cfg(windows)]
    let closing = stop.clone();
    let mut stage = "capture";
    let result = async {
        {
            let (mut receiver, sender) = socket.split();
            send_json(
                &sender,
                &json!({"role":"agent","session":start.session,"secret":start.secret}),
            )
            .await?;
            let first = receiver
                .recv_limit(consts::HTTP_HANDSHAKE_FRAME)
                .await?
                .ok_or(ErrorKind::UnexpectedEof)?;
            let acknowledgement: Value = serde_json::from_slice(&first.bytes)?;
            // The owner can close a request before this peer authenticates.
            // A confirmed closure must not start capture or record a failure.
            if first.text && acknowledgement["type"] == "ended" {
                return Ok(());
            }
            if !first.text
                || acknowledgement["type"] != "connected"
                || acknowledgement["role"] != "agent"
            {
                bail!(
                    PermissionDenied,
                    "the desktop relay did not authenticate this device"
                );
            }
        }
        let result = stream(settings, owner, start, stop, &mut socket, &mut stage,
            #[cfg(windows)]
            capabilities,
        ).await;
        if result.is_err() {
            let (_, sender) = socket.split();
            let _ = send_json(
                &sender,
                &json!({"type":"error","fatal":true,"code":stage}),
            )
            .await;
        }
        result
    }
    .await;
    // Authentication and capture share the same owned socket cleanup.
    let _ = socket.close().await;
    #[cfg(windows)]
    {
        closing.socket(None).await?;
        transport.close().await?;
    }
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
    socket: &mut wasm_direct_tls::websocket::Client,
    stage: &mut &'static str,
    #[cfg(windows)] cap: &Capabilities,
) -> Result<()> {
    if stopping(settings, &stop).await? {
        return Ok(());
    }
    #[cfg(feature = "desktop-trace")]
    let (timing, timing_work) = trace::Trace::open().await?;
    let result = async {
    // 교시: "모든 클릭 행위가 0.1초 안에 반응해야 한다고 했을텐데?"
    // Windows capture uses the catalog already owned by the desktop task.
    cfg_select! {
        windows => {
            gstreamer::check_desktop()?;
        }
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
        windows => {}
        _ => {
            let cap = cap?;
        }
    }
    *stage = "encoder";
    let encoder =
        capture::select_encoder(&settings, &cap, &start.options).await;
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
    let video = start_video(
        settings, &launch, &cap, start, encoder,
        &video_listener, video_port, &stop,
    ).await;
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
            let (mut receiver, sender) = socket.split();
            send_json(&sender,&json!({"type":"ready","encoder":encoder,"monitor":monitor,"options":start.options,"audio":audio_source.is_some(),"capabilities":cap})).await?;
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
                        if stop.stopped().await? {
                            break;
                        }
                        if n == 0 {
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
                        if n == 0 || stop.stopped().await? {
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
                    if stop.stopped().await? { continue; }
                    let clipboard = matches!(&event, Input::ClipboardGet | Input::ClipboardSet { .. });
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
                            event => controls.apply(event).await?,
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
                loop {
                    if stopping(settings, &stop).await? {
                        return Ok(());
                    }
                    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등
                    // 일체 연결이 끊기지 않게 하는 것을 포함한다."
                    // A live stream belongs to its socket and explicit stop.
                    // Background viewer input cadence has no closing deadline.
                    #[cfg(windows)]
                    gstreamer::check_desktop()?;
                    if crate::task::observe(
                        settings.diagnostics.as_ref(),
                        consts::CAPTURE_STATUS,
                        settings.processes.status(video_process),
                    ).await? != -1 {
                        bail!(Other, "video capture stopped; inspect the capture permission and encoder logs");
                    }
                    if let Some(audio) = &audio_process {
                        audio.check().await?;
                    }
                    crate::time::delay(Duration::from_millis(consts::WATCH_TICK_MS)).await?;
                }
            }.fuse();
            futures::pin_mut!(video, audio, input, clipboard_work, watch);
            let mut viewer_stopped = false;
            let result = futures::select! {r=video=>r,r=audio=>r,r=input=>r.map(|stopped|{viewer_stopped=stopped;}),r=clipboard_work=>r,r=watch=>r};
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
                let _ = settings.processes.terminate(video_process).await;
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
            let (_, _, _, input_result, _, _) = futures::join!(
                close,
                async { if !video.is_terminated() { let _ = video.await; } },
                async { if audio_listener.is_some() && !audio.is_terminated() { let _ = audio.await; } },
                async { if !input.is_terminated() { Some(input.await) } else { None } },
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
    let _ = settings.processes.terminate(video_process).await;
    #[cfg(windows)]
    let _ = stop.detach(video_process).await;
    let released = settings.processes.release(video_process).await;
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
