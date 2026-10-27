//! Same-process controller command entry point.

// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(super) const ENTRY: &[u8] = b"wasm_direct_controller_command\0";
#[cfg(windows)]
pub(super) const PACKAGE: &[u8] = b"wasm_direct_controller_package\0";
#[cfg(windows)]
pub(super) const PROCESS: &[u8] = b"wasm_direct_controller_process\0";
#[cfg(windows)]
pub(super) const TRAY_DISPATCH: &[u8] =
    b"wasm_direct_controller_tray_dispatch\0";
#[cfg(windows)]
pub(super) const TRAY_OPEN: &[u8] = b"wasm_direct_controller_tray_open\0";
#[cfg(windows)]
pub(super) const TRAY_MENU: &[u8] = b"wasm_direct_controller_tray_menu\0";
