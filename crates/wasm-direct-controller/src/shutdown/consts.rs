// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(super) const REQUESTS: i32 = 32;
pub(super) const REPLIES: i32 = 1;
// 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로 컨트롤러를
// 무중단 배포하라."
#[cfg(any(windows, all(target_os = "linux", feature = "lifecycle")))]
pub(super) const SUCCESSOR_SECONDS: u64 = 5;
#[cfg(all(unix, not(target_os = "macos")))]
pub(super) const INTERRUPT_BYTES: u64 = 1;
#[cfg(feature = "lifecycle-trace")]
pub(super) const STDERR: i32 = 2;
