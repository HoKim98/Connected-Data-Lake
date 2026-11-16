// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다.
// 서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
pub(super) const COMMANDS: i32 = 16;
pub(super) const REPLIES: i32 = 1;
// 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
#[cfg(target_os = "macos")]
pub(super) const SLICE_MILLISECONDS: u64 = 10;
#[cfg(target_os = "macos")]
pub(super) const SLICE_STEPS: u64 = 10;
#[cfg(target_os = "macos")]
pub(super) const OPEN_STEPS: u64 = 1;
