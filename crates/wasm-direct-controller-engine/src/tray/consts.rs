// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다.
// 서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
pub(super) const MESSAGES: usize = 128;
pub(super) const SYSTEM_PATH_UNITS: usize = 32768;
pub(super) const URL_PROGRAM: &str = "rundll32.exe";
pub(super) const URL_ARGUMENT: &str = "url.dll,FileProtocolHandler";
pub(super) const PROCESS_RUNNING: i32 = -1;
pub(super) const POLL_MILLISECONDS: u64 = 50;
// 교시: "트레이 아이콘 우클릭 menu"
pub(super) const MENU_OPEN: usize = 1;
pub(super) const MENU_STOP: usize = 2;
pub(super) const MENU_OPEN_LABEL: &str = "콘솔 열기";
pub(super) const MENU_STOP_LABEL: &str = "종료";
