//! Desktop task queues and native capture settings.

// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다.
// 서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
pub(super) const EXPORT_REQUESTS: i32 = 64;
#[cfg(target_os = "macos")]
pub(super) const FEED_REQUESTS: i32 = 64;
#[cfg(target_os = "macos")]
pub(super) const FEED_SESSION_MESSAGES: i32 = 64;
pub(super) const HTTP_REQUESTS: i32 = 64;
pub(super) const SESSION_REQUESTS: i32 = 64;
pub(super) const CONTROL_REQUESTS: i32 = 8;
pub(super) const CONTROL_SUBMISSION: &str = "desktop control submission";
pub(super) const CONTROL_COMPLETION: &str = "desktop control completion";
pub(super) const CONTROL_RETIREMENT: &str = "desktop control retirement";
pub(super) const CONTROL_CLOSE: &str = "desktop control close";
pub(super) const CAPTURE_RETIREMENT: &str = "desktop capture retirement";
pub(super) const CAPTURE_STATUS: &str = "desktop capture process state";
pub(super) const VIDEO_SEND: &str = "desktop video send";
pub(super) const INPUT_RELEASE: &str = "desktop input release";
pub(super) const INPUT_RETIREMENT: &str = "desktop input retirement";
pub(super) const INPUT_REQUESTS: i32 = 64;
#[cfg(target_os = "linux")]
pub(super) const DESKTOP_INPUTS: &str = "data-pond-desktop";
#[cfg(target_os = "macos")]
pub(super) const LAUNCHCTL: &str = "/bin/launchctl";
#[cfg(target_os = "macos")]
pub(super) const LAUNCHCTL_ASUSER: &str = "asuser";
#[cfg(target_os = "macos")]
pub(super) const PROCESS_SLOTS: usize = 8192;
// 교시: "사용자는 컨트롤러를 설치하는 것으로, 해당 PC 의 모든 권한을 제공하는
// 것에 동의한 것이다." The managed application access preference that skips
// the replayd capture approval, and the processes that read and show it.
#[cfg(target_os = "macos")]
pub(super) const MANAGED_ACCESS: &str =
    "/Library/Managed Preferences/com.apple.applicationaccess.plist";
#[cfg(target_os = "macos")]
pub(super) const BYPASS_KEY: &str = "forceBypassScreenCaptureAlert";
#[cfg(target_os = "macos")]
pub(super) const PLIST_TRUE: &str = "true";
#[cfg(target_os = "macos")]
pub(super) const PLUTIL: &str = "/usr/bin/plutil";
#[cfg(target_os = "macos")]
pub(super) const PREFERENCE_SECONDS: u64 = 10;
#[cfg(target_os = "macos")]
pub(super) const REPLAYD: &str = "/usr/libexec/replayd";
#[cfg(target_os = "macos")]
pub(super) const NOTIFICATION_CENTER: &str = "/System/Library/CoreServices/UserNotificationCenter.app/Contents/MacOS/UserNotificationCenter";
#[cfg(target_os = "linux")]
pub(super) const ENV: &str = "/usr/bin/env";
#[cfg(target_os = "linux")]
pub(super) const ENV_CURRENT_DESKTOP: &str = "XDG_CURRENT_DESKTOP";
pub(super) const CLIPBOARD_REQUESTS: i32 = 8;
pub(super) const WATCH_TICK_MS: u64 = 100;
// 교시: "사용자가 직접 종료하거나 장소를 떠나기 전까진 반드시 연결되어있어야
// 한다." A create requester claims its viewer side within this window; a
// requester that left before the claim ends its capture.
pub(super) const VIEWER_CLAIM_SECONDS: u64 = 120;
// 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고" A viewer reports each
// video access unit it decoded, and the stream owner keeps at most this much
// video ahead of that report, so input answers pass a short stream queue.
pub(super) const VIEWER_AHEAD_US: u64 = 500_000;
// A stream owner holding video resumes at the next key access unit once its
// viewer stands within this much video.
pub(super) const VIEWER_RESUME_US: u64 = 100_000;
pub(super) const REPLY_MESSAGES: i32 = 1;
pub(super) const INFO_PATH: &str = "/v1/info";
pub(super) const CAPABILITIES_PATH: &str = "/v1/desktop";
pub(super) const SUBSYSTEM: &str = "desktop";
#[cfg(feature = "desktop-trace")]
pub(super) const TRACE_REQUESTS: i32 = 64;
#[cfg(feature = "desktop-trace")]
pub(super) const TRACE_RECORDS: usize = 32_768;
pub(super) const HTTP_HANDSHAKE_FRAME: usize = 32 << 10;
pub(super) const HTTP_CONTROL_FRAME: usize = 2 << 20;
pub(super) const MEDIA_HEADER: usize = 62;
pub(super) const MEDIA_DELTA_UNIT: u16 = 1 << 13;
pub(super) const VIDEO_RECEIVE_BYTES: usize = 1 << 20;
pub(super) const AUDIO_RECEIVE_BYTES: usize = 64 << 10;
pub(super) const SESSION_SECRET_BYTES: usize = 32;
pub(super) const INPUT_RELATIVE_LIMIT: u32 = 32767;
pub(super) const INPUT_BUTTON_MAX: u8 = 4;
pub(super) const INPUT_TEXT_BYTES: usize = 64 << 10;
pub(super) const INPUT_SCROLL_LIMIT: u32 = 1000;
pub(super) const EXPORT_LOCATION_BYTES: usize = 1024;
// 교시: "서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
#[cfg(target_os = "linux")]
pub(super) const EXPORT_HEX: &[u8; 16] = b"0123456789ABCDEF";
pub(super) const EXPORT_PATHS: usize = 256;
pub(super) const EXPORT_PATH_BYTES: usize = 16384;
pub(super) const EXPORT_PATHS_BYTES: usize = 1 << 20;
pub(super) const EXPORT_RECORD_BYTES: u64 = 2 << 20;
pub(super) const EXPORT_COORDINATE_MAX: i32 = 65535;
pub(super) const EXPORT_HANDOFF_SECONDS: i64 = 15;
pub(super) const EXPORT_LIFETIME_SECONDS: i64 = 30;
pub(super) const EXPORT_POLL_MS: u64 = 25;
pub(super) const PROJECTION_RENEW_SECONDS: i64 = 60;
pub(super) const PROJECTION_LIFETIME_SECONDS: i64 = 3600;
pub(super) const PROJECTION_QUEUES: u16 = 4;
pub(super) const PROJECTION_DEPTH: u16 = 16;
pub(super) const PROJECTION_BYTES: u32 = 8 << 20;
pub(super) const LISTENER_ATTEMPTS: usize = 32;
pub(super) const LISTENER_PORT_START: u16 = 49152;
pub(super) const LISTENER_PORT_COUNT: u16 = 16384;
pub(super) const LISTENER_BACKLOG: i32 = 4;
// 교시: "모든 기능, 분기, 예외 처리는 항상 '작동이 되어야 하는 상황'을
// 원칙으로 하며" A freshly installed package loads its GStreamer plugins
// for the first time within this discovery.
pub(super) const DISCOVERY_TIMEOUT_SECONDS: u64 = 120;
pub(super) const SOURCE_PROBE_TIMEOUT_SECONDS: u64 = 5;

#[cfg(windows)]
pub(super) const WORKER_BINDING_FIELDS: usize = 4;
#[cfg(windows)]
pub(super) const WORKER_SECRET_BYTES: usize = 32;
#[cfg(windows)]
pub(super) const WORKER_RECORD_BYTES: usize = 1 << 20;
#[cfg(windows)]
pub(super) const WORKER_RECORD_HEADER: usize = core::mem::size_of::<u32>();
#[cfg(windows)]
pub(super) const WORKER_START_TIMEOUT_SECONDS: u64 = 20;
#[cfg(windows)]
pub(super) const WORKER_TOKEN_BYTES: u32 = 65536;
#[cfg(windows)]
pub(super) const WORKER_ACCOUNT_UNITS: u32 = 65536;
#[cfg(windows)]
pub(super) const WORKER_DOMAIN_UNITS: u32 = 32768;

pub(super) const GST_ENVIRONMENT: [(&str, &str); 5] = [
    ("GST_REGISTRY_DISABLE", "yes"),
    ("GST_REGISTRY_UPDATE", "no"),
    ("GST_REGISTRY_FORK", "no"),
    ("GST_DEBUG_NO_COLOR", "1"),
    ("ORC_CODE", "backup"),
];
pub(super) const GST_PRELOAD_COUNT: usize = 15;
pub(super) const GST_PRELOAD_BYTES: usize = 8 * 1024;
// 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
pub(super) const ENCODER_START_MILLISECONDS: u64 = 5_000;
// 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
#[cfg(target_os = "macos")]
pub(super) const MACOS_PLUGINS: [&str; 17] = [
    "libgstapplemedia.dylib",
    "libgstaudioconvert.dylib",
    "libgstaudioparsers.dylib",
    "libgstaudioresample.dylib",
    "libgstcompositor.dylib",
    "libgstcoreelements.dylib",
    "libgstgdp.dylib",
    "libgstopenh264.dylib",
    "libgstopus.dylib",
    "libgstosxaudio.dylib",
    "libgsttcp.dylib",
    "libgsttypefindfunctions.dylib",
    "libgstvideoconvertscale.dylib",
    "libgstvideoparsersbad.dylib",
    "libgstvolume.dylib",
    "libgstvpx.dylib",
    "libgstx264.dylib",
];
// 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
#[cfg(windows)]
pub(super) const WINDOWS_PLUGINS: [&str; 21] = [
    "gstaom.dll",
    "gstamfcodec.dll",
    "gstaudioconvert.dll",
    "gstaudioparsers.dll",
    "gstaudioresample.dll",
    "gstcoreelements.dll",
    "gstd3d11.dll",
    "gstgdp.dll",
    "gstnvcodec.dll",
    "gstopenh264.dll",
    "gstopus.dll",
    "gstqsv.dll",
    "gsttcp.dll",
    "gsttypefindfunctions.dll",
    "gstvideoconvertscale.dll",
    "gstvideoparsersbad.dll",
    "gstvolume.dll",
    "gstvpx.dll",
    "gstwasapi.dll",
    "gstwasapi2.dll",
    "gstx264.dll",
];
#[cfg(windows)]
pub(super) const WINDOWS_ENCODER_PLUGINS: [(&str, &str); 7] = [
    ("gstaom.dll", "av1enc"),
    ("gstamfcodec.dll", "amf"),
    ("gstnvcodec.dll", "nv"),
    ("gstopenh264.dll", "openh264"),
    ("gstqsv.dll", "qsv"),
    ("gstvpx.dll", "vp9enc"),
    ("gstx264.dll", "x264"),
];
#[cfg(windows)]
pub(super) const DISPLAY_ENCODERS: [(&str, &str); 3] = [
    ("VEN_8086", "qsv"),
    ("VEN_10DE", "nvd3d11"),
    ("VEN_1002", "amf"),
];
pub(super) const PRIVATE_DIRECTORY_MODE: u32 = 0o700;

// Capture negotiates progressive eight-bit I420/NV12 from its first caps.
pub(super) const H264_CAPS: &str = concat!(
    "video/x-h264,stream-format=byte-stream,alignment=au,",
    "coded-picture-structure=frame,chroma-format=4:2:0,",
    "bit-depth-luma=(uint)8,bit-depth-chroma=(uint)8",
);
