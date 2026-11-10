// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub const FOOTER_BYTES: usize = 32;
pub const LENGTH_BYTES: usize = 16;
pub const MAGIC: &[u8] = b"DataPondPackage!";
pub const TEMP_ENV: &str = "TEMP";
pub const TEMP_PREFIX: &str = "data-pond-install-";
pub const PACKAGE: &str = "controller.msix";
pub const TEMP_MODE: u32 = 0o700;
pub const RANDOM_BYTES: usize = 16;
pub const TOKEN_DIGITS: usize = RANDOM_BYTES * 2;
pub const PATH_UNITS: usize = 32768;
pub const TRAY_CLASS: windows_sys::core::PCWSTR =
    windows_sys::core::w!("DataPond.NotificationArea");
// 교시: "사용자 입장에선 패키지 설치 혹은 설치 스크립트 외엔 다른
// 설치 과정이 일절 없어야 한다."
// 교시: "운영체제의 경우, x86_64, aarch64(Mac M1+ 포함) 의 두 주요
// 아키텍처를 반드시 지원한다." The block-device runtime ships with the
// x86_64 package.
#[cfg(all(not(feature = "controller-inactive"), not(target_arch = "aarch64")))]
pub const DRIVERS: [&str; 2] = ["winfsp.msi", "winspd.msi"];
#[cfg(all(not(feature = "controller-inactive"), target_arch = "aarch64"))]
pub const DRIVERS: [&str; 1] = ["winfsp.msi"];
// 교시: "아무런 서브시스템 feature 도 활성화하지 않으면, 컨트롤러는
// 아무것도 하지 않고 무한히 대기만 하는 상태가 된다."
#[cfg(feature = "controller-inactive")]
pub const DRIVERS: [&str; 0] = [];
// 교시: "그 어떤 경우에도 내 화면에 터미널 창 따위를 띄우는 일이 없어야
// 한다."
// Windows Installer receives the package and properties without a command
// line, so its usage window never reaches the desktop.
pub const MSI_PROPERTIES: &str = "ADDLOCAL=F.Main,F.User REBOOT=ReallySuppress";
pub const REBOOT_REQUIRED: u32 = 3010;
// 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는
// 트레이 아이콘을 가져야 한다." The elevated logon start runs the resident
// with these arguments.
#[cfg(not(feature = "controller-inactive"))]
pub const TASK_ARGUMENTS: &str =
    "--subsystem accounts,lifecycle,inventory,filesystem,desktop,vpn,relay,routing daemon";
// 교시: "아무런 서브시스템 feature 도 활성화하지 않으면, 컨트롤러는
// 아무것도 하지 않고 무한히 대기만 하는 상태가 된다."
#[cfg(feature = "controller-inactive")]
pub const TASK_ARGUMENTS: &str = "";
