// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
#[cfg(windows)]
pub(super) const LIFECYCLE: &[&str] = &["drivers", "request-handoff"];
#[cfg(not(windows))]
pub(super) const LIFECYCLE: &[&str] = &["drivers"];
pub(super) const INVENTORY: &[&str] = &["resources", "telemetry"];
pub(super) const FILESYSTEM: &[&str] =
    &["mount", "umount", "files", "filesystem-queues"];
pub(super) const DESKTOP: &[&str] = &["remote-control"];
pub(super) const VPN: &[&str] = &["vpn"];
pub(super) const MODEC: &[&str] = &["modec"];
