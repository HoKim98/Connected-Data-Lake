/// The switch of the file that takes the fault of the installer, the `Log`
/// switch of the WinGet manifest.
pub(crate) const LOG: &str = "log";

/// The name of the installer program.
pub(crate) const NAME: &str = "wasm-direct-installer";

/// The switch of the silent installation, the `Silent` switch of the WinGet
/// manifest: the installer has no window in any case.
pub(crate) const SILENT: &str = "silent";

/// The switch of the account the installer deploys for, whose controllers
/// hold its package.
pub(crate) const USER: &str = "user";

/// The variable of the environment that names the account of the process on
/// Windows, the value of `USER`.
pub(crate) const USER_ENV: &str = "USERNAME";
