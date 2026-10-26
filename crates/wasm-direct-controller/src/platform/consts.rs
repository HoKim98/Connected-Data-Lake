// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
#[cfg(unix)]
pub(super) const OWNER_PERMISSIONS: u32 = 0o700;
#[cfg(unix)]
pub(super) const OWNER_PERMISSIONS_ARGUMENT: &str = "700";
#[cfg(unix)]
pub(super) const PERMISSION_BITS: u32 = 0o777;
#[cfg(unix)]
pub(super) const PERMISSIONS_TIMEOUT_MILLISECONDS: u32 = 30_000;
#[cfg(windows)]
pub(super) const URL_OPENER: &str = "rundll32";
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
#[cfg(all(windows, feature = "lifecycle"))]
pub(super) const TRAY: u32 =
    windows_sys::Win32::UI::WindowsAndMessaging::WM_APP + 1;
#[cfg(all(windows, feature = "lifecycle"))]
pub(super) const TRAY_CLASS: &str = "WasmDirectControllerTray";
#[cfg(all(windows, feature = "lifecycle"))]
pub(super) const TRAY_TOOLTIP: &str = "wasm-direct controller";
#[cfg(all(windows, feature = "lifecycle"))]
pub(super) const TRAY_OPEN: usize = 1;
#[cfg(all(windows, feature = "lifecycle"))]
pub(super) const TRAY_EXIT: usize = 2;
#[cfg(all(windows, feature = "lifecycle"))]
pub(super) const TRAY_MENU: [(usize, &str); 2] = [
    (TRAY_OPEN, "Open dashboard"),
    (TRAY_EXIT, "Exit controller"),
];
#[cfg(all(windows, feature = "lifecycle"))]
pub(super) const ICON_VERSION: u32 = 0x00030000;
#[cfg(all(windows, feature = "lifecycle"))]
pub(super) const ICON_PIXELS: i32 = 32;
#[cfg(all(windows, feature = "lifecycle"))]
pub(super) const TRAY_POLL_MILLISECONDS: u64 = 50;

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
