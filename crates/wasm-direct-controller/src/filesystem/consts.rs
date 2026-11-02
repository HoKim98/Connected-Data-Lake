// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다.
// 서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
pub(super) const REQUEST_DEPTH: i32 = 64;
pub(super) const REPLY_DEPTH: i32 = 1;
pub(super) const DEFAULT_QUEUES: u64 = 4;
pub(super) const DEFAULT_DEPTH: u64 = 16;
pub(super) const DEFAULT_BYTES: u64 = 8 << 20;
pub(super) const MAX_QUEUES: u16 = 64;
pub(super) const MAX_LOCATION: usize = 1024;
pub(super) const SECRET_BYTES: usize = 32;
pub(super) const HANDSHAKE_BYTES: usize = 32768;
pub(super) const HANDSHAKE_SECONDS: u64 = 10;
pub(super) const ATTACH_SECONDS: i64 = 30;
pub(super) const SESSION_EXPIRES: i64 = i64::MAX;
#[cfg(all(windows, feature = "lifecycle"))]
pub(super) const ROOTS: &str = "roots";
// 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
pub(super) const BLOCK_BUFFER: usize = wasm_direct_fs_websocket::wire::MAX_DATA;
#[cfg(windows)]
pub(super) const FILE_PRIVILEGES: [windows_sys::core::PCWSTR; 2] = [
    windows_sys::Win32::Security::SE_BACKUP_NAME,
    windows_sys::Win32::Security::SE_RESTORE_NAME,
];
