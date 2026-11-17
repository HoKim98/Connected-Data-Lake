/// The Clap id and the long name of the Cache Home setting.
pub(super) const CACHE_HOME: &str = "cache-home";

/// The environment value of the Cache Home setting on the platform.
pub(super) const CACHE_HOME_ENV: &str = cfg_select! {
    windows => "LOCALAPPDATA",
    _ => "XDG_CACHE_HOME",
};

/// The Clap id and the long name of the Home setting.
pub(super) const HOME: &str = "home";

/// The environment value of the Home setting on the platform.
pub(super) const HOME_ENV: &str = cfg_select! {
    windows => "USERPROFILE",
    _ => "HOME",
};

/// The Clap id and the long name of the Root setting.
pub(super) const ROOT: &str = "store-root";

/// The environment value of the Root setting.
pub(super) const ROOT_ENV: &str = "WASM_DIRECT_STORE_ROOT";
