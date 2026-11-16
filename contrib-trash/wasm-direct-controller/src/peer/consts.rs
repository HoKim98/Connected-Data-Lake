// 교시: "상수값은 crate별 consts.rs, gated subsystem이면 mod별 consts.rs."
pub(super) const INSTANCE_BYTES: usize = 32;
// 교시: "이 릴레이는 VPN 홀펀칭 등에도 사용한다."
pub(super) const RELAY_PATH: &str = "/remote";
pub(super) const RELAY_IDENTITY: &str = "/v1/relay";
pub(super) const RELAY_ORIGIN: &str = "https://relay.mobilex.kr";
pub(super) const LISTENER_BACKLOG: i32 = 128;
pub(super) const MAX_ADDRESSES: usize = 128;
pub(super) const PROBE_TIMEOUT_MS: u64 = 800;
#[cfg(feature = "vpn")]
pub(super) const TUNNEL_TIMEOUT_MS: u64 = 30000;
#[cfg(feature = "vpn")]
pub(super) const ACCEPT_TIMEOUT_MS: u64 = 3000;
pub(super) const PROBE_BYTES: usize = 4096;
pub(super) const DEADLINE_SLICE_MS: u64 = 50;
