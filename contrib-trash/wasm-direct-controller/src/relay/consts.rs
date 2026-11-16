// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다.
// 서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
pub(super) const REQUESTS: i32 = 32;
pub(super) const REPLIES: i32 = 1;
pub(super) const LEASE_SECONDS: i64 = 3660;
pub(super) const REQUEST_SECONDS: u64 = 120;
pub(super) const RESPONSE_BYTES: usize = 32 << 20;
pub(super) const HALT_MILLISECONDS: u64 = 100;
pub(crate) const CONTROLLER_AUTHORIZATION: &str = "X-Controller-Authorization";
