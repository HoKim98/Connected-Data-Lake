// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub const OS: &str = if cfg!(target_os = "windows") {
    "windows"
} else if cfg!(target_os = "macos") {
    "macos"
} else {
    "linux"
};

pub const ARCH: &str = if cfg!(target_arch = "x86_64") {
    "x86_64"
} else if cfg!(target_arch = "aarch64") {
    "aarch64"
} else if cfg!(target_arch = "x86") {
    "x86"
} else if cfg!(target_arch = "arm") {
    "arm"
} else {
    "unknown"
};

#[cfg(unix)]
pub(super) const OWNER_PERMISSIONS: u32 = 0o700;
#[cfg(unix)]
pub(super) const OWNER_PERMISSIONS_ARGUMENT: &str = "700";
#[cfg(unix)]
pub(super) const PERMISSION_BITS: u32 = 0o777;
#[cfg(unix)]
pub(super) const PERMISSIONS_TIMEOUT_MILLISECONDS: u32 = 30_000;
#[cfg(windows)]
pub(super) const URL_OPENER: &str = "explorer";
// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
#[cfg(windows)]
pub(super) const PROCESS_RUNNING: i32 = -1;
#[cfg(windows)]
pub(super) const OPEN_POLL_MILLISECONDS: u64 = 20;
#[cfg(windows)]
pub(super) const ACTIVATION_POLL_MILLISECONDS: u64 = 20;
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
#[cfg(feature = "lifecycle")]
pub(super) const ICON_SIZE: usize = 64;
#[cfg(feature = "lifecycle")]
pub(super) const PIXEL_CHANNELS: usize = 4;
#[cfg(feature = "lifecycle")]
pub(super) const POND_WIDTH: usize = 110;
#[cfg(feature = "lifecycle")]
pub(super) const POND_HEIGHT: usize = 83;
#[cfg(feature = "lifecycle")]
pub(super) const POND_SAMPLES: usize = 4;
#[cfg(feature = "lifecycle")]
pub(super) const POND_PIXELS: &[u8; POND_WIDTH * POND_HEIGHT * PIXEL_CHANNELS] =
    include_bytes!("../../assets/data-pond.rgba");
