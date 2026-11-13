// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
use core::ffi::CStr;

pub(super) const PULSE: &str = "libpulse.so.0";
pub(super) const APPLICATION: &CStr = c"Data Pond";
pub(super) const PULSE_NO_AUTOSPAWN: i32 = 1;
pub(super) const PULSE_CONTEXT_READY: i32 = 4;
pub(super) const PULSE_CONTEXT_FAILED: i32 = 5;
pub(super) const PULSE_OPERATION_RUNNING: i32 = 0;
pub(super) const PULSE_POLL_MILLISECONDS: u64 = 10;
