// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(super) const REQUESTS: i32 = 32;
pub(super) const REPLIES: i32 = 1;
pub(super) const DIRECTORY: &str = "controller/workspaces";
#[cfg(feature = "accounts")]
pub(super) const RELAY: &str = "https://relay.mobilex.kr/remote";
