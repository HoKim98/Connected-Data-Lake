// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다.
// 서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
pub(super) const CLASS: &str = "DataPond.NotificationArea";
pub(super) const TOOLTIP: &str = "Data Pond";
pub(super) const TASKBAR_CREATED: &str = "TaskbarCreated";
pub(super) const CALLBACK: u32 =
    windows_sys::Win32::UI::WindowsAndMessaging::WM_APP + 1;
pub(super) const VERSION: &str = "Shell_NotifyIcon(NIM_SETVERSION)";
pub(super) const REGISTER: &str = "RegisterClass";
pub(super) const ICON_RESOURCE: &str = "CreateIconFromResourceEx";
pub(super) const REGISTER_MESSAGE: &str = "RegisterWindowMessage";
pub(super) const CREATE_WINDOW: &str = "CreateWindowEx";
pub(super) const MESSAGE_FILTER: &str = "ChangeWindowMessageFilterEx";
pub(super) const MENU: &str = "TrackPopupMenuEx";
pub(super) const WAIT: &str = "MsgWaitForMultipleObjectsEx";
pub(super) const ICON_RESOURCE_VERSION: u32 = 0x00030000;
pub(super) const ICON_PIXELS: i32 = 32;
pub(super) const ICON_ID: u32 = 1;
pub(super) const KEY_SELECT: u32 =
    windows_sys::Win32::UI::Shell::NIN_SELECT | 1;
// 교시: "Windows 에서 Data Pond (즉 컨트롤러) 는 항상 패널 아이콘이
// 있어야 한다."
pub(super) const PROMOTED: &str = "DataPond.Tray.Promoted";
pub(super) const POLL_MILLISECONDS: u64 = 50;
pub(super) const OPEN_REQUESTS: i32 = 8;
pub(super) const REPLIES: i32 = 1;
pub(super) const COMPLETION_END_BYTES: u64 = 1;
pub(super) const WORKERS: usize = 1;
pub(super) const ENGINE_OWNER: &str = "tray engine owner";
pub(super) const DISPATCH_OWNER: &str = "tray window dispatch";
pub(super) const STOP_OWNER: &str = "tray stop publication";
pub(super) const COMPLETION_OWNER: &str = "tray worker completion";
