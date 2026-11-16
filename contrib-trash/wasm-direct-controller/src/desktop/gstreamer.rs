//! Native GStreamer pipelines; process and stream ownership stay in core eDMA.
use super::consts::DISCOVERY_TIMEOUT_SECONDS;
use super::{
    capture,
    consts::{
        GST_ENVIRONMENT, GST_PRELOAD_BYTES, GST_PRELOAD_COUNT, H264_CAPS,
    },
};
use crate::tool::Job;
use crate::{Settings, driver};
use alloc::{
    collections::BTreeSet,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::time::Duration;
use wasm_direct_console::desktop::{Capabilities, Encoder, Monitor, Options};
use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};

#[cfg(windows)]
fn desktop_accessible() -> bool {
    use windows_sys::Win32::System::{
        StationsAndDesktops::{
            CloseDesktop, DESKTOP_READOBJECTS, GetThreadDesktop,
            GetUserObjectInformationW, OpenInputDesktop, UOI_IO,
        },
        Threading::GetCurrentThreadId,
    };
    // SAFETY: the thread desktop is borrowed. The input flag belongs to this
    // call; only the owned handle from OpenInputDesktop is closed here.
    unsafe {
        let thread = GetThreadDesktop(GetCurrentThreadId());
        let mut input = 0i32;
        if thread.is_null()
            || GetUserObjectInformationW(
                thread,
                UOI_IO,
                (&mut input as *mut i32).cast(),
                core::mem::size_of_val(&input) as u32,
                core::ptr::null_mut(),
            ) == 0
            || input == 0
        {
            return false;
        }
        let desktop = OpenInputDesktop(0, 0, DESKTOP_READOBJECTS);
        if desktop.is_null() {
            return false;
        }
        CloseDesktop(desktop);
    }
    true
}

#[cfg(windows)]
pub(super) fn check_desktop() -> Result<()> {
    if !desktop_accessible() {
        bail!(
            PermissionDenied,
            "the Windows input desktop is not accessible"
        );
    }
    Ok(())
}

/// Apply process policy before starting runtime threads or native libraries.
pub fn configure_environment() -> Result<()> {
    for (name, value) in GST_ENVIRONMENT {
        cfg_select! {
            windows => {
                use windows_sys::Win32::System::Environment::SetEnvironmentVariableW;
                let name =
                    name.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
                let value =
                    value.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
                // SAFETY: both terminated buffers remain live during the call.
                if unsafe {
                    SetEnvironmentVariableW(name.as_ptr(), value.as_ptr())
                } == 0
                {
                    return Err(wasm_direct_core::error::Error::last_os_error());
                }
            }
            unix => {
                let name = alloc::ffi::CString::new(name)
                    .map_err(|_| ErrorKind::InvalidInput)?;
                let value = alloc::ffi::CString::new(value)
                    .map_err(|_| ErrorKind::InvalidInput)?;
                // SAFETY: startup calls this before runtime threads are
                // created.
                if unsafe { libc::setenv(name.as_ptr(), value.as_ptr(), 1) }
                    != 0
                {
                    return Err(wasm_direct_core::error::Error::last_os_error());
                }
            }
        }
    }
    Ok(())
}

pub(super) async fn plugins(program: &str) -> Result<Vec<String>> {
    use polylogy_probe::sysfs::{self, EntryKind};
    let program = program.replace('\\', "/");
    let directory = program
        .rsplit_once('/')
        .map(|(directory, _)| directory)
        .ok_or(ErrorKind::InvalidInput)?;
    let mut directories = vec![
        format!("{directory}/../lib/gstreamer-1.0"),
        format!("{directory}/../lib64/gstreamer-1.0"),
    ];
    cfg_select! {
        target_os = "linux" => {
            directories
                .insert(0, String::from("/opt/wasm-direct/lib/gstreamer-1.0"));
            directories.extend([
                String::from("/usr/lib/gstreamer-1.0"),
                String::from("/usr/lib64/gstreamer-1.0"),
            ]);
            for entry in sysfs::list("/usr/lib").await? {
                if entry.kind == EntryKind::Directory
                    && (entry.name.ends_with("-linux-gnu")
                        || entry.name.ends_with("-linux-gnueabihf"))
                {
                    directories
                        .push(format!("/usr/lib/{}/gstreamer-1.0", entry.name));
                }
            }
        }
        target_os = "macos" => {
            directories.push(String::from("/Library/Frameworks/GStreamer.framework/Versions/1.0/lib/gstreamer-1.0"));
        }
        _ => {}
    }
    let mut names = BTreeSet::new();
    let mut plugins = Vec::new();
    for directory in directories {
        let Ok(entries) = sysfs::list(&directory).await else {
            continue;
        };
        for entry in entries {
            // 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
            // Capture loads its own media facilities. Unrelated installed
            // plugins do not participate in desktop startup.
            #[cfg(any(windows, target_os = "macos"))]
            if !cfg_select! {
                windows => super::consts::WINDOWS_PLUGINS,
                _ => super::consts::MACOS_PLUGINS,
            }
            .contains(&entry.name.as_str())
            {
                continue;
            }
            if !matches!(entry.kind, EntryKind::File | EntryKind::Link)
                || !(entry.name.ends_with(".so")
                    || entry.name.ends_with(".dll")
                    || entry.name.ends_with(".dylib"))
                || !(entry.name.starts_with("libgst")
                    || entry.name.starts_with("gst"))
                || !names.insert(entry.name.clone())
            {
                continue;
            }
            let path = format!("{directory}/{}", entry.name);
            if path.contains(',') {
                bail!(InvalidInput, "GStreamer plugin path contains a comma");
            }
            plugins.push(path);
        }
    }
    if plugins.is_empty() {
        bail!(NotFound, "GStreamer runtime contains no native plugins");
    }
    Ok(plugins)
}

pub(super) async fn arguments(
    program: &str,
    args: &[String],
) -> Result<Vec<String>> {
    Ok(preload(&plugins(program).await?, args))
}

// 교시: "모든 클릭 행위가 0.1초 안에 반응해야 한다고 했을텐데?"
// The plugin list comes from the desktop owner's catalog.
pub(super) fn preload(plugins: &[String], args: &[String]) -> Vec<String> {
    // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
    let mut arguments = Vec::new();
    let mut group = Vec::new();
    let mut bytes = 0;
    for plugin in plugins {
        #[cfg(windows)]
        if args.iter().any(|arg| arg == "-q") {
            let selected = super::consts::WINDOWS_ENCODER_PLUGINS
                .iter()
                .find(|(name, _)| plugin.ends_with(name));
            if let Some((_, prefix)) = selected {
                if !args.iter().any(|arg| arg.starts_with(prefix)) {
                    continue;
                }
            }
        }
        if !group.is_empty()
            && (group.len() == GST_PRELOAD_COUNT
                || bytes + plugin.len() > GST_PRELOAD_BYTES)
        {
            arguments.push(format!("--gst-plugin-load={}", group.join(",")));
            group.clear();
            bytes = 0;
        }
        bytes += plugin.len() + 1;
        group.push(plugin.as_str());
    }
    if !group.is_empty() {
        arguments.push(format!("--gst-plugin-load={}", group.join(",")));
    }
    arguments.extend_from_slice(args);
    arguments
}

fn job(program: &str, plugins: &[String], args: &[String]) -> Job {
    let args = preload(plugins, args);
    Job::new(
        program,
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    )
}

pub async fn program(settings: &Settings, name: &str) -> Result<String> {
    if let Ok(path) = driver::program(settings, name).await {
        return Ok(path);
    }
    let mut directories = vec![
        String::from("/Library/Frameworks/GStreamer.framework/Commands"),
        String::from(
            "/Library/Frameworks/GStreamer.framework/Versions/1.0/bin",
        ),
    ];
    #[cfg(windows)]
    {
        let arch = cfg_select! {
            target_arch = "aarch64" => "arm64",
            _ => crate::platform::ARCH,
        };
        // 교시: "모든 환경변수와 CLI 인자는 Clap 을 통해서 받아야만 한다."
        for (root, relative) in
            [(&settings.environment.program_files, "gstreamer/1.0")]
        {
            if let Some(root) = root {
                directories
                    .push(format!("{root}/{relative}/msvc_{}/bin", arch));
            }
        }
        for root in [
            &settings.environment.gstreamer_root,
            &settings.environment.gstreamer_root_x86,
        ]
        .into_iter()
        .flatten()
        {
            directories.push(format!("{root}/bin"));
        }
        directories.push(format!("C:/gstreamer/1.0/msvc_{}/bin", arch));
    }
    let mut tools = settings.tools();
    tools.dirs.append(&mut directories);
    tools
        .resolve(name)
        .await
        .ok_or_else(|| ErrorKind::NotFound.into())
}

pub async fn capabilities(settings: &Settings) -> Result<Capabilities> {
    let monitors = capture::monitors(settings).await?;
    // 교시: "모든 클릭 행위가 0.1초 안에 반응해야 한다고 했을텐데?"
    // One listing serves the probe and every capture of this catalog.
    let plugins = plugins(&program(settings, "gst-launch-1.0").await?).await?;
    // 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며,
    // OS 의존성이 극도로 높은 경우 외엔 예외는 없다." Element discovery runs
    // in its own eDMA child, so plugin initialization stays off the runtime.
    let available = {
        let inspect = program(settings, "gst-inspect-1.0").await?;
        let listing = settings
            .tools()
            .run(
                job(&inspect, &plugins, &[]),
                Duration::from_secs(DISCOVERY_TIMEOUT_SECONDS),
            )
            .await;
        if !listing.ok() {
            // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
            if let Some(diagnostics) = &settings.diagnostics {
                diagnostics
                    .write(
                        crate::platform::DiagnosticLevel::Error,
                        format!("GStreamer discovery: {}", listing.reason()),
                    )
                    .await?;
            }
            bail!(
                Other,
                "cannot query GStreamer elements: {}",
                listing.reason()
            );
        }
        listing
            .stdout
            .lines()
            .filter_map(|line| line.split(':').nth(1))
            .map(|name| name.trim().to_string())
            .collect::<Vec<_>>()
    };
    let available = available.iter().map(String::as_str).collect::<Vec<_>>();
    let mut encoders = Vec::new();
    for (codec, names) in [
        (
            "h264",
            &[
                "nvd3d11h264enc",
                "nvh264enc",
                "qsvh264enc",
                "amfh264enc",
                "vtenc_h264_hw",
                "vah264enc",
                "x264enc",
                "openh264enc",
            ][..],
        ),
        ("vp9", &["qsvvp9enc", "vavp9enc", "vp9enc"][..]),
        (
            "av1",
            &[
                "nvd3d11av1enc",
                "nvav1enc",
                "qsvav1enc",
                "amfav1enc",
                "vaav1enc",
                "av1enc",
            ][..],
        ),
    ] {
        for &name in names {
            if available.contains(&name) {
                encoders.push(Encoder {
                    name: name.into(),
                    codec: codec.into(),
                    gpu: !matches!(
                        name,
                        "x264enc" | "openh264enc" | "vp9enc" | "av1enc"
                    ),
                });
            }
        }
    }
    let audio_sources = cfg_select! {
        target_os = "linux" => super::linux::audio_sources().await?,
        windows => {
            if available.contains(&"wasapi2src") {
                // 교시: "모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고"
                // WASAPI loopback produces buffers when sound is playing.
                // Discover the installed source without waiting for audio
                // frames.
                vec![
                    String::from("system-audio"),
                    String::from("system-loopback"),
                ]
            } else {
                Vec::new()
            }
        }
        target_os = "macos" => {
            if available.contains(&"osxaudiosrc")
                && super::macos_audio::available()
            {
                vec![String::from("system-audio")]
            } else {
                Vec::new()
            }
        }
        _ => Vec::new(),
    };
    // 교시: "권한 제어나 접근 제한 기능이 존재하면 안 된다."
    // Capture runs in the active desktop worker. Its parent's desktop is
    // not a condition for presenting the available displays and encoders.
    Ok(Capabilities {
        monitors,
        encoders,
        audio_sources,
        relative_pointer: true,
        clipboard_files: true,
        plugins,
        ..Capabilities::default()
    })
}

fn encoder_args(options: &Options, encoder: &Encoder) -> Vec<String> {
    let name = encoder.name.as_str();
    let gop = options.fps.div_ceil(2);
    let mut args = vec![name.into()];
    if name.starts_with("nv") {
        let h264 = encoder.codec == "h264";
        args.extend([
            format!("bitrate={}", options.bitrate_kbps),
            format!("gop-size={gop}"),
            if h264 { "preset=p4" } else { "preset=p1" }.into(),
            if h264 {
                "tune=low-latency"
            } else {
                "tune=ultra-low-latency"
            }
            .into(),
            "rc-mode=cbr".into(),
            "rc-lookahead=0".into(),
            "zerolatency=true".into(),
            format!(
                "vbv-buffer-size={}",
                if h264 {
                    // An IDR must describe the whole desktop. A two-frame
                    // bit budget visibly loses detail every half second.
                    // This is rate-control capacity, not a frame queue;
                    // lookahead and picture reordering remain disabled.
                    options.bitrate_kbps.div_ceil(3)
                } else {
                    options.bitrate_kbps.div_ceil(options.fps).saturating_mul(2)
                }
            ),
        ]);
        if h264 {
            args.push("multi-pass=two-pass-quarter".into());
        }
    } else if name == "x264enc" {
        args.extend([
            format!("bitrate={}", options.bitrate_kbps),
            format!("key-int-max={gop}"),
            "speed-preset=ultrafast".into(),
            "tune=zerolatency".into(),
            "bframes=0".into(),
            "rc-lookahead=0".into(),
            "byte-stream=true".into(),
            "aud=true".into(),
            format!("vbv-buf-capacity={}", 2000u32.div_ceil(options.fps)),
        ]);
    } else if name == "vp9enc" {
        args.extend([
            format!(
                "target-bitrate={}",
                options.bitrate_kbps.saturating_mul(1000)
            ),
            format!("keyframe-max-dist={gop}"),
            "deadline=1".into(),
            "cpu-used=8".into(),
            "lag-in-frames=0".into(),
        ]);
    } else if name == "av1enc" {
        args.extend([
            format!("target-bitrate={}", options.bitrate_kbps),
            format!("keyframe-max-dist={gop}"),
            "usage-profile=realtime".into(),
            "cpu-used=10".into(),
            "lag-in-frames=0".into(),
        ]);
    } else if name.starts_with("vtenc_") {
        args.extend([
            format!("bitrate={}", options.bitrate_kbps),
            format!("max-keyframe-interval={gop}"),
            "realtime=true".into(),
            "allow-frame-reordering=false".into(),
        ]);
    } else if name == "openh264enc" {
        args.extend([
            format!("bitrate={}", options.bitrate_kbps.saturating_mul(1000)),
            format!("gop-size={gop}"),
            "complexity=low".into(),
        ]);
    } else if name.starts_with("qsv") {
        args.extend([
            format!("bitrate={}", options.bitrate_kbps),
            format!("gop-size={gop}"),
            "low-latency=true".into(),
        ]);
    } else if name.starts_with("amf") {
        args.extend([
            format!("bitrate={}", options.bitrate_kbps),
            format!("gop-size={gop}"),
            "usage=ultra-low-latency".into(),
        ]);
    } else {
        args.extend([
            format!("bitrate={}", options.bitrate_kbps),
            format!("key-int-max={gop}"),
        ]);
    }
    args
}

#[cfg(windows)]
fn display_encoder(monitor: &Monitor) -> Result<Option<&'static str>> {
    use windows_sys::Win32::{
        Foundation::RECT,
        Graphics::Gdi::{
            DISPLAY_DEVICEW, EnumDisplayDevicesW, GetMonitorInfoW,
            MONITOR_DEFAULTTONULL, MONITORINFO, MONITORINFOEXW,
            MonitorFromRect,
        },
    };
    let rectangle = RECT {
        left: monitor.x,
        top: monitor.y,
        right: monitor.x.saturating_add(monitor.width as i32),
        bottom: monitor.y.saturating_add(monitor.height as i32),
    };
    let handle = unsafe { MonitorFromRect(&rectangle, MONITOR_DEFAULTTONULL) };
    let mut info = MONITORINFOEXW::default();
    info.monitorInfo.cbSize = core::mem::size_of::<MONITORINFOEXW>() as u32;
    if handle.is_null()
        || unsafe {
            GetMonitorInfoW(handle, (&raw mut info).cast::<MONITORINFO>())
        } == 0
    {
        return Err(wasm_direct_core::error::Error::last_os_error());
    }
    // 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
    // The capture texture belongs to the selected display adapter. Select
    // its encoder rather than a factory on a different graphics adapter.
    let mut index = 0;
    loop {
        let mut adapter = DISPLAY_DEVICEW::default();
        adapter.cb = core::mem::size_of::<DISPLAY_DEVICEW>() as u32;
        if unsafe {
            EnumDisplayDevicesW(core::ptr::null(), index, &mut adapter, 0)
        } == 0
        {
            return Ok(None);
        }
        if adapter.DeviceName == info.szDevice {
            let identity = String::from_utf16_lossy(&adapter.DeviceID);
            return Ok(super::consts::DISPLAY_ENCODERS.iter().find_map(
                |(vendor, encoder)| {
                    identity.contains(vendor).then_some(*encoder)
                },
            ));
        }
        index += 1;
    }
}

pub async fn select_encoder(
    _settings: &Settings,
    cap: &Capabilities,
    options: &Options,
) -> Result<Encoder> {
    // 교시: "모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고"
    #[cfg(windows)]
    if options.encoder == "auto" {
        let monitor = cap
            .monitors
            .iter()
            .find(|monitor| monitor.id == options.monitor)
            .or_else(|| cap.monitors.iter().find(|monitor| monitor.primary))
            .ok_or(ErrorKind::NotFound)?;
        if let Some(prefix) = display_encoder(monitor)? {
            if let Some(encoder) = cap.encoders.iter().find(|encoder| {
                encoder.codec == options.codec
                    && encoder.name.starts_with(prefix)
            }) {
                return Ok(encoder.clone());
            }
        }
    }
    cap.encoders
        .iter()
        .find(|encoder| {
            encoder.codec == options.codec
                && (options.encoder == "auto"
                    || options.encoder == encoder.name)
        })
        .cloned()
        .ok_or_else(|| ErrorKind::NotFound.into())
}

/// Fit desktop coordinates once. All monitors use this same transform,
/// including negative origins, portrait layouts and different backing scales.
pub(crate) fn compositor(
    monitors: &[Monitor],
    options: &Options,
    gpu: bool,
) -> Result<Vec<String>> {
    let area = capture::bounds(monitors, "all")?;
    let scale = (f64::from(options.width) / f64::from(area.width))
        .min(f64::from(options.height) / f64::from(area.height));
    let left = (f64::from(options.width) - f64::from(area.width) * scale) / 2.0;
    let top =
        (f64::from(options.height) - f64::from(area.height) * scale) / 2.0;
    let mut args = vec![
        if gpu { "d3d11compositor" } else { "compositor" }.into(),
        "name=canvas".into(),
        "background=black".into(),
        "latency=0".into(),
    ];
    for (index, monitor) in monitors.iter().enumerate() {
        let x = (left + f64::from(monitor.x - area.x) * scale).round() as u32;
        let y = (top + f64::from(monitor.y - area.y) * scale).round() as u32;
        let right = (left
            + (f64::from(monitor.x - area.x) + f64::from(monitor.width))
                * scale)
            .round() as u32;
        let bottom = (top
            + (f64::from(monitor.y - area.y) + f64::from(monitor.height))
                * scale)
            .round() as u32;
        args.extend([
            format!("sink_{index}::xpos={x}"),
            format!("sink_{index}::ypos={y}"),
            format!("sink_{index}::width={}", right.saturating_sub(x).max(1)),
            format!("sink_{index}::height={}", bottom.saturating_sub(y).max(1)),
        ]);
    }
    args.extend(["!".into(), format!("video/x-raw{},format={},width={},height={},framerate={}/1,pixel-aspect-ratio=1/1", if gpu { "(memory:D3D11Memory)" } else { "" }, if gpu { "NV12" } else { "I420" }, options.width, options.height, options.fps)]);
    Ok(args)
}

async fn source(
    _settings: &Settings,
    monitor: &Monitor,
    options: &Options,
    gpu: bool,
) -> Result<Vec<String>> {
    let mut args = cfg_select! {
        windows => {{
            use windows_sys::Win32::{
                Foundation::RECT,
                Graphics::Gdi::{MONITOR_DEFAULTTONULL, MonitorFromRect},
            };
            check_desktop()?;
            let rect = RECT {
                left: monitor.x,
                top: monitor.y,
                right: monitor.x.saturating_add(monitor.width as i32),
                bottom: monitor.y.saturating_add(monitor.height as i32),
            };
            // SAFETY: the rectangle comes from the active monitor enumeration.
            let handle =
                unsafe { MonitorFromRect(&rect, MONITOR_DEFAULTTONULL) };
            if handle.is_null() {
                bail!(NotFound, "selected monitor is no longer connected");
            }
            // 교시: "모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고"
            // The selected monitor feeds the actual encoder directly.
            vec![
                "d3d11screencapturesrc".into(),
                format!("monitor-handle={}", handle as usize),
                "capture-api=dxgi".into(),
                "show-cursor=true".into(),
            ]
        }}
        target_os = "macos" => {{
            #[link(name = "CoreGraphics", kind = "framework")]
            unsafe extern "C" {
                fn CGRequestScreenCaptureAccess() -> bool;
            }
            // 교시: "사용자는 컨트롤러를 설치하는 것으로, 해당 PC 의 모든
            // 권한을 제공하는 것에 동의한 것이다." The request lists the
            // controller in the Screen Recording pane.
            unsafe { CGRequestScreenCaptureAccess() };
            vec![
                "avfvideosrc".into(),
                "capture-screen=true".into(),
                "capture-screen-cursor=true".into(),
                format!("device-index={}", monitor.id),
            ]
        }}
        _ => vec![
            "ximagesrc".into(),
            "use-damage=false".into(),
            "show-pointer=true".into(),
            format!("startx={}", monitor.x),
            format!("starty={}", monitor.y),
            format!(
                "endx={}",
                i64::from(monitor.x) + i64::from(monitor.width) - 1
            ),
            format!(
                "endy={}",
                i64::from(monitor.y) + i64::from(monitor.height) - 1
            ),
        ],
    };
    args.extend([
        "!".into(),
        format!(
            "video/x-raw{},framerate={}/1",
            if gpu { "(memory:D3D11Memory)" } else { "" },
            options.fps
        ),
    ]);
    Ok(args)
}

fn transport(port: u16) -> Vec<String> {
    vec![
        "!".into(),
        "gdppay".into(),
        "!".into(),
        "tcpclientsink".into(),
        "host=127.0.0.1".into(),
        format!("port={port}"),
        "sync=false".into(),
        "async=false".into(),
    ]
}

pub async fn video_args(
    _settings: &Settings,
    cap: &Capabilities,
    options: &Options,
    encoder: &Encoder,
    port: u16,
) -> Result<Vec<String>> {
    let monitors = cap
        .monitors
        .iter()
        .filter(|monitor| {
            options.monitor == "all" || monitor.id == options.monitor
        })
        .cloned()
        .collect::<Vec<_>>();
    let gpu = cfg!(windows);
    let mut args = vec!["-q".into()];
    if monitors.len() == 1 {
        args.extend(source(_settings, &monitors[0], options, gpu).await?);
        args.extend(["!".into(), if gpu { "d3d11convert" } else { "videoconvertscale" }.into(), "add-borders=true".into(), "!".into(), format!("video/x-raw{},format={},width={},height={},pixel-aspect-ratio=1/1", if gpu { "(memory:D3D11Memory)" } else { "" }, if gpu { "NV12" } else { "I420" }, options.width, options.height)]);
    } else {
        args.extend(compositor(&monitors, options, gpu)?);
    }
    if gpu
        && !encoder.name.starts_with("nvd3d11")
        && !encoder.name.starts_with("qsv")
        && !encoder.name.starts_with("amf")
    {
        args.extend(
            ["!", "d3d11download", "!", "videoconvert"].map(String::from),
        );
    } else if !gpu {
        args.extend(["!", "videoconvert"].map(String::from));
    }
    args.push("!".into());
    args.extend(encoder_args(options, encoder));
    if options.codec == "h264" {
        args.extend(
            ["!", "h264parse", "config-interval=-1", "!", H264_CAPS]
                .map(String::from),
        );
    } else if options.codec == "av1" {
        args.extend(
            [
                "!",
                "av1parse",
                "!",
                "video/x-av1,stream-format=obu-stream,alignment=tu",
            ]
            .map(String::from),
        );
    }
    args.extend(transport(port));
    if monitors.len() > 1 {
        for (index, monitor) in monitors.iter().enumerate() {
            args.extend(source(_settings, monitor, options, gpu).await?);
            args.extend([
                "!".into(),
                "queue".into(),
                "max-size-buffers=1".into(),
                "max-size-bytes=0".into(),
                "max-size-time=0".into(),
                "leaky=downstream".into(),
                "!".into(),
                format!("canvas.sink_{index}"),
            ]);
        }
    }
    Ok(args)
}

#[cfg(windows)]
fn system_audio_source() -> Vec<String> {
    // The Windows process loopback tap precedes speaker volume/mute. Exclude
    // the controller's own capture processes without changing the endpoint.
    let pid =
        unsafe { windows_sys::Win32::System::Threading::GetCurrentProcessId() };
    vec![
        "wasapi2src".into(),
        "loopback=true".into(),
        "loopback-mode=exclude-process-tree".into(),
        format!("loopback-target-pid={pid}"),
        "low-latency=true".into(),
    ]
}

pub fn audio_args(source: &str, port: u16) -> Vec<String> {
    let mut args = vec!["-q".into()];
    cfg_select! {
        windows => {
            if source == "system-audio" {
                args.extend(system_audio_source());
            } else {
                args.extend(
                    ["wasapi2src", "loopback=true", "low-latency=true"]
                        .map(String::from),
                );
            }
        }
        target_os = "macos" => {
            // The private aggregate is created and read inside the same
            // process.
            let device = source
                .strip_prefix("coreaudio:")
                .and_then(|value| value.parse::<u32>().ok())
                .expect("owned CoreAudio capture device");
            args.extend([
                "osxaudiosrc".into(),
                format!("device={device}"),
                "buffer-time=20000".into(),
                "latency-time=10000".into(),
            ]);
        }
        _ => {
            // Keep unread samples across several capture callbacks. The 10 ms
            // read period controls delivery; ring capacity must not lose audio.
            args.extend([
                "pulsesrc".into(),
                format!("device={source}"),
                "buffer-time=60000".into(),
                "latency-time=10000".into(),
            ]);
        }
    }
    args.extend(
        [
            "!",
            "audioconvert",
            "!",
            "audioresample",
            "!",
            "audio/x-raw,rate=48000,channels=2",
            "!",
            "opusenc",
            "audio-type=restricted-lowdelay",
            "frame-size=10",
            "bitrate=128000",
        ]
        .map(String::from),
    );
    args.extend(transport(port));
    args
}
