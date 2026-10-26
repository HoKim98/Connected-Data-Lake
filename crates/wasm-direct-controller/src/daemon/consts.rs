// 교시: "모든 상수값 crate별 consts.rs, gated subsystem은 mod별 consts.rs."
pub(super) const REQUESTS: i32 = 32;
pub(super) const REPLIES: i32 = 1;
pub(super) const TICK: core::time::Duration =
    core::time::Duration::from_millis(100);
pub(super) const REPORT_TICKS: usize = 10;
pub(super) const COMMAND_TICKS: usize = 30;
