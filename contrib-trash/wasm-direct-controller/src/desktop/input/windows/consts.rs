//! Windows desktop input and Shell transfer constants.
use windows_sys::core::GUID;

// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(super) const DATA: GUID =
    GUID::from_u128(0x0000010e_0000_0000_c000_000000000046);
pub(super) const ASYNC: GUID =
    GUID::from_u128(0x3d8b0590_f691_11d2_8ea9_006097df5bd4);
pub(super) const TRANSFER_POLL_MS: u64 = 8;
pub(super) const TRANSFER_MESSAGES: usize = 256;
pub(super) const CLIPBOARD_TEXT_FORMAT: u32 = 13;
pub(super) const CLIPBOARD_FILES_FORMAT: u32 = 15;
pub(super) const CLIPBOARD_TEXT_BYTES: usize = 2 << 20;
pub(super) const CLIPBOARD_UTF8_BYTES: usize = 1 << 20;
pub(super) const CLIPBOARD_FILES_MAX: u32 = 256;
pub(super) const CLIPBOARD_PATH_UNITS: u32 = 32768;
pub(super) const CLIPBOARD_PATHS_BYTES: usize = 1 << 20;
pub(super) const GESTURE_CLASS: &str = "WasmDirectFileGesture";
pub(super) const GESTURE_MESSAGES: usize = 1024;
pub(super) const GESTURE_RELEASE_MS: u32 = 5000;
pub(super) const GESTURE_MOUSE: u16 = 2;
pub(super) const GESTURE_KEYBOARD: u16 = 6;
pub(super) const GESTURE_USAGE_PAGE: u16 = 1;
pub(super) const GESTURE_BUTTON_DOWN: u16 = 0x155;
pub(super) const GESTURE_WAKE: u32 =
    windows_sys::Win32::UI::WindowsAndMessaging::WM_APP + 1;
pub(super) const GESTURE_REPLIES: i32 = 1;
pub(super) const GESTURE_WORKERS: usize = 1;
pub(super) const WHEEL_DELTA: i32 = 120;
pub(super) const CLIPBOARD_CLASS: &str = "STATIC\0";
pub(super) const FUNCTION_KEYS: u16 = 24;
pub(super) const POINTER_POSITION_MAX: i32 = 65535;
