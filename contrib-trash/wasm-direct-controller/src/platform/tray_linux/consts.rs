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
pub(super) const REPLIES: i32 = 1;
// A tray whose X11 connection failed opens again after this delay.
pub(super) const REOPEN_MILLISECONDS: u64 = 5000;
pub(super) const PROCESS_ROOT: &str = "/proc";
// The Google Chrome launchers keep their own name as the browser's argv[0].
pub(super) const BROWSERS: [&str; 5] = [
    "chrome",
    "chromium",
    "chromium-browser",
    "google-chrome",
    "google-chrome-stable",
];
pub(super) const PROFILES: [&str; 5] = [
    "google-chrome",
    "chromium",
    "chromium",
    "google-chrome",
    "google-chrome",
];
pub(super) const CONFIGURATION_HOME: &str = "XDG_CONFIG_HOME=";
pub(super) const HOME: &str = "HOME=";
pub(super) const CONFIGURATION: &str = ".config";
pub(super) const PROFILE: &str = "--user-data-dir";
pub(super) const PROFILE_VALUE: &str = "--user-data-dir=";
pub(super) const PROCESS_TYPE: &str = "--type=";
pub(super) const SOCKET: &str = "SingletonSocket";
pub(super) const BROWSER_START: &[u8] = b"START\0/\0";
pub(super) const BROWSER_ACK: &[u8] = b"ACK";
pub(super) const BROWSER_RESPONSE_BYTES: u64 = 8;
// 교시: "DGX Spark 37 등 컨테이너 데스크톱 환경에서도 동작해야 한다."
pub(super) const USER: &str = "Uid:";
pub(super) const GROUP: &str = "Gid:";
pub(super) const ROOT: &str = "0";
pub(super) const SESSION: [&str; 2] = ["DBUS_SESSION_BUS_ADDRESS=", "DISPLAY="];
pub(super) const SWITCH: &str = "setpriv";
pub(super) const SWITCH_USER: &str = "--reuid=";
pub(super) const SWITCH_GROUP: &str = "--regid=";
pub(super) const SWITCH_GROUPS: &str = "--init-groups";
pub(super) const ENV: &str = "/usr/bin/env";
pub(super) const ENV_CLEAR: &str = "-i";
pub(super) const OPENER: &str = "xdg-open";
