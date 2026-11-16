// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub const CONFIGURATION: &str = "https://console.mobilex.kr/api/config";
pub const CONTROLLER_ORIGINS: &str = "controllerOrigins";
pub const GET: &str = "GET";
pub const INFO: &str = "/v1/info";
pub const OK: u16 = 200;
#[cfg(windows)]
pub const WINGET: &str = "https://get.mobilex.kr/downloads/wasm-direct-installer-windows-11-x86_64.winget";
#[cfg(windows)]
pub const INSTALLER_TYPE: &str = "exe";
#[cfg(windows)]
pub const ARCHITECTURE: &str = "x64";
#[cfg(windows)]
pub const DOWNLOAD: &str = "wasm-direct-installer-windows-11-x86_64.exe";
pub const DIRECTORY_PREFIX: &str = "data-pond-";
pub const RANDOM_BYTES: usize = 16;
pub const DIRECTORY_MODE: u32 = 0o700;
#[cfg(windows)]
pub const PACKAGE_BYTES: usize = 1024 * 1024 * 1024;
#[cfg(windows)]
pub const PATH_UNITS: usize = 32768;
// 교시: "curl | bash 의 1줄짜리 설치 스크립트를 보여야 한다. 모든 주요 OS 를
// 지원해야 한다."
#[cfg(unix)]
pub const INSTALLER: &str = "https://get.mobilex.kr";
#[cfg(unix)]
pub const DOWNLOAD: &str = "install.sh";
#[cfg(unix)]
pub const TEMPORARY: &str = "/tmp";
#[cfg(unix)]
pub const ELEVATION: &str = cfg_select! {
    target_os = "macos" => "/usr/bin/security",
    _ => "/usr/bin/pkexec",
};
#[cfg(target_os = "macos")]
pub const EXECUTE: &str = "execute-with-privileges";
#[cfg(target_os = "macos")]
pub const DESCRIPTOR: &str = "/dev/fd/";
#[cfg(target_os = "macos")]
pub const OUTPUT_BYTES: u64 = 65_536;
#[cfg(target_os = "macos")]
pub const PIPE_BYTES: i32 = 65_536;
#[cfg(unix)]
pub const SHELL: &str = "/bin/sh";
#[cfg(unix)]
pub const RUNNING: i32 = -1;
#[cfg(unix)]
pub const POLL: core::time::Duration = core::time::Duration::from_millis(100);
