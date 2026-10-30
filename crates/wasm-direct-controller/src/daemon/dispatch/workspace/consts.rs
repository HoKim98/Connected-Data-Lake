// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(super) const REQUESTS: i32 = 1;
pub(super) const REPLIES: i32 = 1;
#[cfg(feature = "relay")]
pub(super) const RELAY: &str = "https://relay.mobilex.kr/remote";
#[cfg(feature = "relay")]
pub(super) const IDENTITY: &str = "/v1/relay";
#[cfg(feature = "relay")]
pub(super) const LOCAL: &str = "/v1/local";
#[cfg(feature = "relay")]
pub(super) const REQUEST_SECONDS: u64 = 30;
#[cfg(feature = "relay")]
pub(super) const RESPONSE_BYTES: usize = 32 << 20;
#[cfg(feature = "relay")]
pub(super) const HALT_MILLISECONDS: u64 = 100;
