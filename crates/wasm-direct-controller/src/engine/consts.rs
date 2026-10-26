//! The resident owns transports; replaceable engines own command admission.
// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(super) const BACKLOG: i32 = 32;
pub(super) const PLAN: &str = "/plan";
pub(super) const READY_BYTES: usize =
    core::mem::size_of::<u16>() + core::mem::size_of::<u32>();
pub(super) const POLL_MILLISECONDS: u64 = 100;
pub(super) const START_SECONDS: u64 = 30;
pub(super) const PARENT_POLL_MILLISECONDS: u64 = 1000;
pub(super) const ROUTE: &str = r"^/plan$";
pub(super) const RUNNING: i32 = -1;
