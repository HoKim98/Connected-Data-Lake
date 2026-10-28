// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다.
// 서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
pub(super) const MESSAGES: usize = 128;
pub(super) const SYSTEM_PATH_UNITS: usize = 32768;
pub(super) const URL_PROGRAM: &str = "rundll32.exe";
pub(super) const URL_ARGUMENT: &str = "url.dll,FileProtocolHandler";
pub(super) const PROCESS_RUNNING: i32 = -1;
pub(super) const POLL_MILLISECONDS: u64 = 50;
// 교시: "트레이 메뉴는 \"Open\" (콘솔 열기), \"About\", \"Stop\" 을
// 순서대로 두어야 한다. About 창 등 트레이 일체를 영어로 작성한다."
pub(super) const MENU_OPEN: usize = 1;
pub(super) const MENU_STOP: usize = 2;
pub(super) const MENU_ABOUT: usize = 3;
pub(super) const MENU_OPEN_LABEL: &str = "Open";
pub(super) const MENU_ABOUT_LABEL: &str = "About";
pub(super) const MENU_STOP_LABEL: &str = "Stop";

// 교시: "트레이 메뉴창은 씨발 어디다 쳐 팔아먹었지?"
pub(super) const CLASS: windows_sys::core::PCWSTR =
    windows_sys::core::w!("DataPond.NotificationArea");
pub(super) const CALLBACK: u32 =
    windows_sys::Win32::UI::WindowsAndMessaging::WM_APP + 1;
pub(super) const SUBCLASS: usize = 1;
pub(super) const ICON_ID: u32 = 1;
pub(crate) const HANDLER: windows_sys::core::PCWSTR =
    windows_sys::core::w!("DataPond.Tray.Handler");
pub(crate) const REQUESTS: windows_sys::core::PCWSTR =
    windows_sys::core::w!("DataPond.Tray.Requests");
pub(crate) const MENU_ERROR: windows_sys::core::PCWSTR =
    windows_sys::core::w!("DataPond.Tray.MenuError");

// 교시: "Windows 에서 Data Pond (즉 컨트롤러) 는 항상 패널 아이콘이
// 있어야 한다."
pub(super) const PROMOTED: windows_sys::core::PCWSTR =
    windows_sys::core::w!("DataPond.Tray.Promoted");
pub(super) const SETTINGS: windows_sys::core::PCWSTR =
    windows_sys::core::w!(r"Control Panel\NotifyIconSettings");
pub(super) const SETTINGS_PATH: windows_sys::core::PCWSTR =
    windows_sys::core::w!("ExecutablePath");
pub(super) const SETTINGS_PROMOTED: windows_sys::core::PCWSTR =
    windows_sys::core::w!("IsPromoted");
pub(super) const SETTINGS_NAME_UNITS: usize = 256;
pub(super) const SETTINGS_PATH_UNITS: usize = 1024;
pub(super) const SETTINGS_COMPONENTS: usize = 2;
