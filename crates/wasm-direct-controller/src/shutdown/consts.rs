// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(super) const REQUESTS: i32 = 32;
pub(super) const REPLIES: i32 = 1;
#[cfg(all(unix, not(target_os = "macos")))]
pub(super) const INTERRUPT_BYTES: u64 = 1;
#[cfg(feature = "lifecycle-trace")]
pub(super) const STDERR: i32 = 2;
