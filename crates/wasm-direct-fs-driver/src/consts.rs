// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(crate) const INLINE_BYTES: usize = 4096;
pub(crate) const WRITE_PART: usize = 1 << 20;
// 교시: "여기서 성능이란 대역폭과 지연시간을 의미한다."
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) const BACKGROUND: usize = 32;
// 교시: "당연히 브라우저에서 '마운트'를 누르고 읽기/쓰기가 잘 작동되는지
// 검증해야 하며"
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) const MODE_BITS: u32 = 0o7777;
#[cfg(target_os = "linux")]
pub(crate) const FUSE_DEVICE: &str = "/dev/fuse";
#[cfg(target_os = "linux")]
pub(crate) const FUSE_SOURCE: &str = "wasm-direct-fs";
#[cfg(target_os = "linux")]
pub(crate) const FUSE_TYPE: &str = "fuse.wasm-direct-fs";
#[cfg(windows)]
pub(crate) const STDERR: i32 = 2;
#[cfg(not(windows))]
pub(crate) const ERROR_FILE: &str = "driver.error";

// 교시: "모든 환경변수와 CLI 인자는 Clap 을 통해서 받아야만 한다."
pub(crate) const ENV_ROOT: &str = "WASM_DIRECT_FS_ROOT";
pub(crate) const ENV_MOUNTPOINT: &str = "WASM_DIRECT_FS_MOUNTPOINT";
pub(crate) const ENV_UNMOUNT: &str = "WASM_DIRECT_FS_UNMOUNT";
pub(crate) const ENV_READ_ONLY: &str = "WASM_DIRECT_FS_READ_ONLY";
pub(crate) const ENV_CONTROL: &str = "WASM_DIRECT_FS_CONTROL";
pub(crate) const ENV_OWNER: &str = "WASM_DIRECT_FS_OWNER";
pub(crate) const OWNER_INTERVAL: core::time::Duration =
    core::time::Duration::from_millis(100);
// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다."
#[cfg(windows)]
pub(crate) const LIFETIME_DEPTH: i32 = 128;
pub(crate) const ENV_REMOTE_CONFIG: &str = "WASM_DIRECT_FS_REMOTE_CONFIG";
#[cfg(target_os = "linux")]
pub(crate) const ENV_CONTROLLER: &str = "WASM_DIRECT_CONTROLLER_LISTEN";
#[cfg(target_os = "linux")]
pub(crate) const DIAGNOSTIC_PATH: &str = "/v1/diagnostics";
#[cfg(target_os = "linux")]
pub(crate) const HEADER_HOST: &str = "Host";
#[cfg(target_os = "linux")]
pub(crate) const HEADER_CONTENT_TYPE: &str = "Content-Type";
#[cfg(target_os = "linux")]
pub(crate) const CONTENT_TYPE: &str = "application/json";
