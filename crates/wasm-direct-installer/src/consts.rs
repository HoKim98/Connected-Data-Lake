// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub const FOOTER_BYTES: usize = 32;
pub const LENGTH_BYTES: usize = 16;
pub const MAGIC: &[u8] = b"DataPondPackage!";
pub const TEMP_ENV: &str = "TEMP";
pub const SYSTEM_ROOT_ENV: &str = "SystemRoot";
pub const TASKKILL: &str = "System32/taskkill.exe";
pub const TASKLIST: &str = "System32/tasklist.exe";
pub const TASKLIST_ARGUMENTS: [&str; 5] = [
    "/FI",
    "IMAGENAME eq wasm-direct-controller.exe",
    "/FO",
    "CSV",
    "/NH",
];
pub const RECOVERY_CONCURRENCY: usize = 1;
pub const PROCESS_NAME_FIELD: usize = 1;
pub const PROCESS_ID_FIELD: usize = 3;
pub const RECOVERY_POLL_MILLISECONDS: u64 = 250;
pub const RECOVERY_POLLS: usize = 8;
pub const RECOVERY_PROCESS_WAIT_MILLISECONDS: u32 = 10000;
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
// 교시: "그 어떤 경우에도 내 화면에 터미널 창 따위를 띄우는 일이 없어야
// 한다."
// Windows Installer receives the package and properties without a command
// line, so its usage window never reaches the desktop.
pub const MSI_PROPERTIES: &str = "ADDLOCAL=F.Main,F.User REBOOT=ReallySuppress";
pub const REBOOT_REQUIRED: u32 = 3010;
pub const ARGUMENTS: [&str; 3] = [
    "--subsystem",
    // 교시: "써드파티 계정 관리 시스템을 도입하고 기본으로 한다."
    "accounts,lifecycle,inventory,filesystem,desktop,vpn,relay,routing",
    "daemon",
];
