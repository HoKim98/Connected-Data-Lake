//! The arguments of the controller and their environment values.

/// The commands of the service definition of an earlier package, `activate`
/// and `daemon`.
pub(super) const FORMER_COMMANDS: [&str; 2] = ["activate", "daemon"];

/// The arguments of the service definition and of the successor start of an
/// earlier package, each one with its value: `--adopt`, `--config`, `--state`
/// and `--subsystem`.
pub(super) const FORMER_IDS: [&str; 4] =
    ["adopt", "config", "state", "subsystem"];

/// The directory of the log files of the controller on its platform, on
/// Windows under the folder of programs `PROGRAMS` names.
pub(super) const LOGS: &str = cfg_select! {
    target_os = "linux" => "logs",
    target_os = "macos" => "Logs/Data Pond",
    windows => "wasm-direct\\Data Pond\\logs",
    _ => "/var/log/wasm-direct-controller",
};

/// The environment value of the directory of the log files.
pub(super) const LOGS_ENV: &str = "WASM_DIRECT_CONTROLLER_LOGS";

/// The argument of the directory of the log files, `--logs`.
pub(super) const LOGS_ID: &str = "logs";

/// The name of the controller binary.
pub(super) const NAME: &str = "wasm-direct-controller";

/// The arguments of the service definition of this package on its platform.
pub(super) const SERVICE: &[&str] = cfg_select! {
    target_os = "macos" => &[
        NAME,
        "--http",
        "--account",
        "--desktop",
        "--filesystem",
        "--mount",
        "--relay",
        "--share",
        "--update",
        "--vpn",
        "--workspace",
    ],
    _ => &[
        NAME,
        "--http",
        "--account",
        "--desktop",
        "--filesystem",
        "--mount",
        "--relay",
        "--share",
        "--tray",
        "--update",
        "--vpn",
        "--workspace",
    ],
};

/// The environment value of the folder of programs a default path of the
/// platform stands under, with its separator: `ProgramFiles` on Windows,
/// which the system sets in every process on whatever volume it installed
/// to, and none on Linux and macOS, whose default paths stand whole.
pub(super) const PROGRAMS: Option<(&str, char)> = cfg_select! {
    windows => Some(("ProgramFiles", '\\')),
    _ => None,
};

/// The argument of the folder of programs, `--programs`.
pub(super) const PROGRAMS_ID: &str = "programs";

/// The single JSON settings file of the controller on its platform, on
/// Windows under the folder of programs `PROGRAMS` names.
pub(super) const SETTINGS: &str = cfg_select! {
    target_os = "linux" => "settings.json",
    target_os = "macos" => "Data Pond/settings.json",
    windows => "wasm-direct\\Data Pond\\settings.json",
    _ => "/var/lib/wasm-direct-controller/settings.json",
};

/// The environment value of the settings file.
pub(super) const SETTINGS_ENV: &str = "WASM_DIRECT_CONTROLLER_SETTINGS";

/// The argument of the settings file, `--settings`.
pub(super) const SETTINGS_ID: &str = "settings";

/// Directories exported to the service by systemd.exec(5).
#[cfg(target_os = "linux")]
pub(super) const SERVICE_DIRECTORIES: [(&str, &str); 2] = [
    ("state-directory", "STATE_DIRECTORY"),
    ("logs-directory", "LOGS_DIRECTORY"),
];

/// The account state directory and home reported to a Linux process.
#[cfg(target_os = "linux")]
pub(super) const ACCOUNT_DIRECTORIES: [(&str, &str); 2] = [
    ("account-state", "XDG_STATE_HOME"),
    ("account-home", "HOME"),
];
