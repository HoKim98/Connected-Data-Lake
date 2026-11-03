// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(super) const LIFECYCLE: &[&str] = &["drivers", "request-handoff"];
// 교시: "오직 로컬 컨트롤러 제어만 가능하다." "계정 연동 정보를 확인할 수
// 있다."
pub(super) const ACCOUNTS: &[&str] = &["local-control", "oidc-accounts"];
pub(super) const INVENTORY: &[&str] = &["resources", "telemetry"];
pub(super) const FILESYSTEM: &[&str] =
    &["mount", "umount", "files", "filesystem-queues"];
pub(super) const DESKTOP: &[&str] = &["remote-control"];
pub(super) const VPN: &[&str] = &["vpn"];
pub(super) const ROUTING: &[&str] = &["routing"];
// 교시: "명시적으로 특정 서브시스템만 활성화하는 방식"
pub(super) const RELAY: &[&str] = &["relay"];
pub(super) const MODEC: &[&str] = &["modec"];
