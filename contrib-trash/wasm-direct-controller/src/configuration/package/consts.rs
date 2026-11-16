// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(super) const PACKAGE_FIELDS: [&str; 2] =
    ["drivers", "controllerInstallation"];
pub(super) const DIRECTORY_PERMISSIONS: u32 = 0o755;
pub(super) const CONFIG_PERMISSIONS: libc::mode_t = 0o600;
