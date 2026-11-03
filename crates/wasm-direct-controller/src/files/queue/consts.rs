// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다.
// 서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
pub(super) const REQUEST_DEPTH: i32 = 64;
pub(super) const REPLY_DEPTH: i32 = 1;
pub(super) const LIST_PAGE: usize = 1000;
pub(super) const DIRECTORY: u32 = 0o755;
#[cfg(target_os = "linux")]
pub(super) const WORKER_THREADS: usize = 1;
#[cfg(feature = "lifecycle-trace")]
pub(super) const NANOSECONDS_PER_MICROSECOND: u64 = 1000;
#[cfg(feature = "lifecycle-trace")]
pub(super) const STDERR: i32 = 2;
