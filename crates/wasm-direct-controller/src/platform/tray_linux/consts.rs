// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(super) const APPLICATION: &str = "Data Pond";
pub(super) const ABOUT: &str = "About Data Pond";
pub(super) const DESCRIPTION: [&str; 3] = [
    "Data Pond",
    "Your devices, files and desktops",
    "in one workspace.",
];
pub(super) const CLOSE: &str = "Close";
pub(super) const MENU: [&str; 3] = ["Open", "About", "Stop"];
pub(super) const POLL_MILLISECONDS: u64 = 50;
pub(super) const REPLIES: i32 = 1;
pub(super) const PROCESS_ROOT: &str = "/proc";
pub(super) const BROWSERS: [&str; 3] =
    ["chrome", "chromium", "chromium-browser"];
pub(super) const PROFILE: &str = "--user-data-dir";
pub(super) const PROFILE_VALUE: &str = "--user-data-dir=";
pub(super) const PROCESS_TYPE: &str = "--type=";
pub(super) const SOCKET: &str = "SingletonSocket";
pub(super) const BROWSER_START: &[u8] = b"START\0/\0";
pub(super) const BROWSER_ACK: &[u8] = b"ACK";
pub(super) const BROWSER_RESPONSE_BYTES: u64 = 8;
