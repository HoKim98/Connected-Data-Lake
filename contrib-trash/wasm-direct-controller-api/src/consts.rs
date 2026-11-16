// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(super) const RESOURCES: (&str, &str) = ("GET", "/v1/resources");
pub(super) const MOUNT: (&str, &str) = ("POST", "/v1/mount");
pub(super) const UMOUNT: (&str, &str) = ("POST", "/v1/umount");
pub(super) const SHARES: (&str, &str) = ("GET", "/v1/shares");
pub(super) const FILES: (&str, &str) = ("POST", "/v1/files");
pub(super) const SHUTDOWN: (&str, &str) = ("POST", "/v1/shutdown");
pub(super) const DESKTOP: (&str, &str) = ("GET", "/v1/desktop");
pub(super) const DESKTOP_START: (&str, &str) = ("POST", "/v1/desktop/start");
pub(super) const DESKTOP_STOP: (&str, &str) = ("POST", "/v1/desktop/stop");
pub(super) const FILESYSTEM_START: (&str, &str) = ("POST", "/v1/files/start");
pub(super) const FILESYSTEM_EXPORT: (&str, &str) = ("POST", "/v1/files/export");
pub(super) const PEER: (&str, &str) = ("GET", "/v1/peer");
pub(super) const VPN: (&str, &str) = ("POST", "/v1/vpn");
pub(super) const MODEC: (&str, &str) = ("POST", "/v1/modec");
