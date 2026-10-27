// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub const FOOTER_BYTES: usize = 32;
pub const LENGTH_BYTES: usize = 16;
pub const MAGIC: &[u8] = b"DataPondPackage!";
pub const TEMP_ENV: &str = "TEMP";
pub const SYSTEM_ROOT_ENV: &str = "SystemRoot";
pub const TEMP_PREFIX: &str = "data-pond-install-";
pub const PACKAGE: &str = "controller.msix";
pub const TEMP_MODE: u32 = 0o700;
pub const RANDOM_BYTES: usize = 16;
pub const TOKEN_DIGITS: usize = RANDOM_BYTES * 2;
pub const PATH_UNITS: usize = 32768;
pub const TRAY_CLASS: windows_sys::core::PCWSTR =
    windows_sys::core::w!("DataPond.NotificationArea");
pub const EXECUTABLE: &str = "wasm-direct-controller.exe";
// 교시: "사용자 입장에선 패키지 설치 혹은 설치 스크립트 외엔 다른
// 설치 과정이 일절 없어야 한다."
pub const DRIVERS: [&str; 2] = ["winfsp.msi", "winspd.msi"];
pub const MSI_EXECUTABLE: &str = "System32/msiexec.exe";
pub const MSI_INSTALL: &str = "/i";
pub const MSI_QUIET: &str = "/qn";
pub const MSI_NO_RESTART: &str = "/norestart";
pub const MSI_FEATURES: &str = "ADDLOCAL=F.Main,F.User";
pub const PROCESS_WAIT_MS: u32 = 120_000;
pub const REBOOT_REQUIRED: i32 = 3010;
pub const ARGUMENTS: [&str; 3] = [
    "--subsystem",
    "lifecycle,inventory,filesystem,desktop,vpn,relay",
    "daemon",
];
