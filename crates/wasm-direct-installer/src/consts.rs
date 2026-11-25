/// The switch of the file that takes the fault of the installer, the `Log`
/// switch of the WinGet manifest.
pub(crate) const LOG: &str = "log";

/// The name of the installer program.
pub(crate) const NAME: &str = "wasm-direct-installer";

/// The switch of the end of the kept installer and of its tasks once the
/// package leaves the account, which the kept installer takes from its task.
pub(crate) const REMOVED: &str = "removed";

/// The switch of the silent installation, the `Silent` switch of the WinGet
/// manifest: the installer has no window in any case.
pub(crate) const SILENT: &str = "silent";

/// The switch of the deployment of the package of the release the manifest
/// of the releases names, which the kept installer takes from its task.
pub(crate) const UPDATE: &str = "update";

/// The switch of the account the installer deploys for, whose controllers
/// hold its package.
pub(crate) const USER: &str = "user";

/// The variable of the environment that names the account of the process on
/// Windows, the value of `USER`.
pub(crate) const USER_ENV: &str = "USERNAME";
