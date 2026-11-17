//! The arguments of the controller and their environment values.

/// The directory of the log files of the controller on its platform.
pub(super) const LOGS: &str = cfg_select! {
    target_os = "macos" => "/Library/Logs/Data Pond",
    windows => "C:\\Program Files\\wasm-direct\\Data Pond\\logs",
    _ => "/var/log/wasm-direct-controller",
};

/// The environment value of the directory of the log files.
pub(super) const LOGS_ENV: &str = "WASM_DIRECT_CONTROLLER_LOGS";

/// The argument of the directory of the log files, `--logs`.
pub(super) const LOGS_ID: &str = "logs";

/// The name of the controller binary.
pub(super) const NAME: &str = "wasm-direct-controller";

/// The single JSON settings file of the controller on its platform.
pub(super) const SETTINGS: &str = cfg_select! {
    target_os = "macos" => {
        "/Library/Application Support/Data Pond/settings.json"
    }
    windows => "C:\\Program Files\\wasm-direct\\Data Pond\\settings.json",
    _ => "/var/lib/wasm-direct-controller/settings.json",
};

/// The environment value of the settings file.
pub(super) const SETTINGS_ENV: &str = "WASM_DIRECT_CONTROLLER_SETTINGS";

/// The argument of the settings file, `--settings`.
pub(super) const SETTINGS_ID: &str = "settings";
