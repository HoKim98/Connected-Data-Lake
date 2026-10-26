//! Native GStreamer pipelines; process and stream ownership stay in core eDMA.
use super::{
    capture,
    consts::{
        CAPTURE_PROBE_TIMEOUT_SECONDS, DISCOVERY_TIMEOUT_SECONDS,
        ENCODER_PROBE_TIMEOUT_SECONDS, GST_ENVIRONMENT, GST_PRELOAD_BYTES,
        GST_PRELOAD_COUNT, H264_CAPS, SOURCE_PROBE_TIMEOUT_SECONDS,
    },
};
use crate::{Settings, driver, tool::Job};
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
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::Environment::SetEnvironmentVariableW;
            let name = name.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
            let value = value.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
            // SAFETY: both terminated buffers remain live during the call.
            if unsafe { SetEnvironmentVariableW(name.as_ptr(), value.as_ptr()) }
                == 0
            {
                return Err(wasm_direct_core::error::Error::last_os_error());
            }
        }
        #[cfg(unix)]
        {
            let name = alloc::ffi::CString::new(name)
                .map_err(|_| ErrorKind::InvalidInput)?;
            let value = alloc::ffi::CString::new(value)
                .map_err(|_| ErrorKind::InvalidInput)?;
            // SAFETY: startup calls this before runtime threads are created.
            if unsafe { libc::setenv(name.as_ptr(), value.as_ptr(), 1) } != 0 {
                return Err(wasm_direct_core::error::Error::last_os_error());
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
    #[cfg(target_os = "linux")]
    {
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
    #[cfg(target_os = "macos")]
    directories.push(String::from("/Library/Frameworks/GStreamer.framework/Versions/1.0/lib/gstreamer-1.0"));
    let mut names = BTreeSet::new();
    let mut plugins = Vec::new();
    for directory in directories {
        let Ok(entries) = sysfs::list(&directory).await else {
            continue;
        };
        for entry in entries {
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
    let mut arguments = Vec::new();
    let mut group = Vec::new();
    let mut bytes = 0;
    for plugin in plugins(program).await? {
        if !group.is_empty()
            && (group.len() == GST_PRELOAD_COUNT
                || bytes + plugin.len() > GST_PRELOAD_BYTES)
        {
            arguments.push(format!("--gst-plugin-load={}", group.join(",")));
            group.clear();
            bytes = 0;
        }
        bytes += plugin.len() + 1;
        group.push(plugin);
    }
    if !group.is_empty() {
        arguments.push(format!("--gst-plugin-load={}", group.join(",")));
    }
    arguments.extend_from_slice(args);
    Ok(arguments)
}

async fn job(program: &str, args: &[String]) -> Result<Job> {
    let args = arguments(program, args).await?;
    Ok(Job::new(
        program,
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    ))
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
        let arch = if cfg!(target_arch = "aarch64") {
            "arm64"
        } else {
            crate::platform::ARCH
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
    let inspect = program(settings, "gst-inspect-1.0").await?;
    let listing = settings
        .tools()
        .run(
            job(&inspect, &[]).await?,
            Duration::from_secs(DISCOVERY_TIMEOUT_SECONDS),
        )
        .await;
    if !listing.ok() {
        bail!(
            Other,
            "cannot query GStreamer elements: {}",
            listing.reason()
        );
    }
    let available = listing
        .stdout
        .lines()
        .filter_map(|line| line.split(':').nth(1))
        .map(str::trim)
        .collect::<Vec<_>>();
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
    let audio_sources = if cfg!(windows) {
        if available.contains(&"wasapi2src") {
            let mut sources = Vec::new();
            #[cfg(windows)]
            if let Ok(launch) = program(settings, "gst-launch-1.0").await {
                let mut args = vec![String::from("-q")];
                args.extend(system_audio_source());
                args.extend(
                    ["num-buffers=2", "!", "fakesink"].map(String::from),
                );
                if settings
                    .tools()
                    .run(
                        job(&launch, &args).await?,
                        Duration::from_secs(SOURCE_PROBE_TIMEOUT_SECONDS),
                    )
                    .await
                    .ok()
                {
                    sources.push(String::from("system-audio"));
                }
            }
            sources.push(String::from("system-loopback"));
            sources
        } else {
            Vec::new()
        }
    } else if cfg!(target_os = "macos") {
        #[cfg(target_os = "macos")]
        {
            if available.contains(&"osxaudiosrc")
                && super::macos_audio::available()
            {
                vec![String::from("system-audio")]
            } else {
                Vec::new()
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            Vec::new()
        }
    } else {
        let exit = settings
            .tools()
            .run(
                Job::new("pactl", &["list", "short", "sources"]),
                Duration::from_secs(SOURCE_PROBE_TIMEOUT_SECONDS),
            )
            .await;
        exit.stdout
            .lines()
            .filter_map(|line| line.split_whitespace().nth(1))
            .map(str::to_string)
            .collect()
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

pub async fn select_encoder(
    settings: &Settings,
    cap: &Capabilities,
    options: &Options,
) -> Result<Encoder> {
    let launch = program(settings, "gst-launch-1.0").await?;
    for encoder in cap.encoders.iter().filter(|e| {
        e.codec == options.codec
            && (options.encoder == "auto" || options.encoder == e.name)
    }) {
        let mut args = [
            "-q",
            "videotestsrc",
            "num-buffers=2",
            "!",
            "video/x-raw,format=NV12,width=320,height=240,framerate=30/1",
            "!",
            "videoconvert",
            "!",
        ]
        .map(String::from)
        .to_vec();
        args.extend(encoder_args(options, encoder));
        args.extend(["!", "fakesink", "sync=false"].map(String::from));
        let exit = settings
            .tools()
            .run(
                job(&launch, &args).await?,
                Duration::from_secs(ENCODER_PROBE_TIMEOUT_SECONDS),
            )
            .await;
        if exit.ok() {
            return Ok(encoder.clone());
        }
        if options.encoder != "auto" {
            bail!(
                Other,
                "selected GStreamer encoder cannot initialize: {}",
                exit.reason()
            );
        }
    }
    bail!(NotFound, "no usable {} encoder is available", options.codec)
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
    #[cfg(windows)]
    let mut args = {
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
        let handle = unsafe { MonitorFromRect(&rect, MONITOR_DEFAULTTONULL) };
        if handle.is_null() {
            bail!(NotFound, "selected monitor is no longer connected");
        }
        let launch = program(_settings, "gst-launch-1.0").await?;
        let mut selected = None;
        for api in ["dxgi", "wgc", "gdi"] {
            let mut candidate = if api == "gdi" {
                vec![
                    "gdiscreencapsrc".into(),
                    format!("monitor={}", monitor.id),
                    "cursor=true".into(),
                ]
            } else {
                vec![
                    "d3d11screencapturesrc".into(),
                    format!("monitor-handle={}", handle as usize),
                    format!("capture-api={api}"),
                    "show-cursor=true".into(),
                ]
            };
            let mut probe = vec![String::from("-q")];
            probe.extend(candidate.iter().cloned());
            probe.extend(
                ["num-buffers=2", "!", "fakesink", "sync=false"]
                    .map(String::from),
            );
            if _settings
                .tools()
                .run(
                    job(&launch, &probe).await?,
                    Duration::from_secs(CAPTURE_PROBE_TIMEOUT_SECONDS),
                )
                .await
                .ok()
            {
                // Some virtual displays expose GDI without a DXGI/WGC
                // capture surface. Keep conversion and encoding on the GPU.
                if api == "gdi" && gpu {
                    candidate.extend(
                        [
                            "!",
                            "videoconvert",
                            "!",
                            "video/x-raw,format=BGRA",
                            "!",
                            "d3d11upload",
                        ]
                        .map(String::from),
                    );
                }
                selected = Some(candidate);
                break;
            }
        }
        selected.ok_or_else(|| ErrorKind::NotFound)?
    };
    #[cfg(target_os = "macos")]
    let mut args = vec![
        "avfvideosrc".into(),
        "capture-screen=true".into(),
        "capture-screen-cursor=true".into(),
        format!("device-index={}", monitor.id),
    ];
    #[cfg(not(any(windows, target_os = "macos")))]
    let mut args = vec![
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
    ];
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
    if cfg!(windows) {
        #[cfg(windows)]
        if source == "system-audio" {
            args.extend(system_audio_source());
        } else {
            args.extend(
                ["wasapi2src", "loopback=true", "low-latency=true"]
                    .map(String::from),
            );
        }
    } else if cfg!(target_os = "macos") {
        // The private aggregate is created and read inside the same process.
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
    } else {
        // Keep unread samples across several capture callbacks. The 10 ms
        // read period controls delivery; ring capacity must not lose audio.
        args.extend([
            "pulsesrc".into(),
            format!("device={source}"),
            "buffer-time=60000".into(),
            "latency-time=10000".into(),
        ]);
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
