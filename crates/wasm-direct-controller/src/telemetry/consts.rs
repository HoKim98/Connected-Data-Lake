// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다.
// 서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
pub(super) const REQUESTS: i32 = 32;
pub(super) const REPLIES: i32 = 1;
pub(super) const NANOSECONDS: u64 = 1_000_000_000;
pub(super) const DISK_SECONDS: u64 = 10;
pub(super) const SAMPLE_SECONDS: u64 = 10;
