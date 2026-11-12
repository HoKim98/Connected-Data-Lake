// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub const OS: &str = cfg_select! {
    target_os = "windows" => "windows",
    target_os = "macos" => "macos",
    _ => "linux",
};

pub const ARCH: &str = cfg_select! {
    target_arch = "x86_64" => "x86_64",
    target_arch = "aarch64" => "aarch64",
    target_arch = "x86" => "x86",
    target_arch = "arm" => "arm",
    _ => "unknown",
};

#[cfg(unix)]
pub(super) const OWNER_PERMISSIONS: u32 = 0o700;
#[cfg(unix)]
pub(super) const OWNER_MODE: libc::mode_t = 0o700;
#[cfg(target_os = "linux")]
pub(super) const MACHINE_UUID_PATH: &str = "/sys/class/dmi/id/product_uuid";
// 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라."
#[cfg(target_os = "linux")]
pub(super) const CONTAINER_IDENTITY_PATH: &str = "/run/.containerenv";
#[cfg(target_os = "linux")]
pub(super) const CONTAINER_IDENTITY_FIELD: &str = "id=\"";
#[cfg(target_os = "linux")]
pub(super) const CONTAINER_IDENTITY_KIND: &str = "container";
#[cfg(unix)]
pub(super) const PERMISSION_BITS: u32 = 0o777;
#[cfg(windows)]
pub(super) const URL_OPENER: &str = "explorer";
// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
#[cfg(windows)]
pub(super) const PROCESS_RUNNING: i32 = -1;
#[cfg(windows)]
pub(super) const OPEN_POLL_MILLISECONDS: u64 = 20;
#[cfg(any(windows, target_os = "linux"))]
pub(super) const ACTIVATION_POLL_MILLISECONDS: u64 = 20;
#[cfg(target_os = "macos")]
pub(super) const DISPATCH_QUEUE_PRIORITY_DEFAULT: isize = 0;
#[cfg(target_os = "macos")]
pub(super) const URL_OPENER: &str = "/usr/bin/open";
#[cfg(not(any(windows, target_os = "macos")))]
pub(super) const URL_OPENER: &str = "xdg-open";
#[cfg(windows)]
pub(super) const WINSOCK_VERSION: u16 = 0x0202;
#[cfg(windows)]
pub(super) const STANDARD_STREAMS: [u32; 2] = [
    windows_sys::Win32::System::Console::STD_OUTPUT_HANDLE,
    windows_sys::Win32::System::Console::STD_ERROR_HANDLE,
];
#[cfg(windows)]
pub(super) const NULL_DEVICE: &str = "NUL";
// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
#[cfg(any(
    feature = "lifecycle",
    all(target_os = "linux", feature = "desktop")
))]
pub(super) const ICON_SIZE: usize = 64;
#[cfg(any(
    feature = "lifecycle",
    all(target_os = "linux", feature = "desktop")
))]
pub(super) const PIXEL_CHANNELS: usize = 4;
#[cfg(any(
    feature = "lifecycle",
    all(target_os = "linux", feature = "desktop")
))]
pub(super) const POND_WIDTH: usize = 110;
#[cfg(any(
    feature = "lifecycle",
    all(target_os = "linux", feature = "desktop")
))]
pub(super) const POND_HEIGHT: usize = 83;
#[cfg(any(
    feature = "lifecycle",
    all(target_os = "linux", feature = "desktop")
))]
pub(super) const POND_SAMPLES: usize = 4;
#[cfg(any(
    feature = "lifecycle",
    all(target_os = "linux", feature = "desktop")
))]
pub(super) const POND_PIXELS: &[u8; POND_WIDTH * POND_HEIGHT * PIXEL_CHANNELS] =
    include_bytes!("../../assets/data-pond.rgba");
