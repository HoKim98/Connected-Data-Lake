// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(super) const DIRECTORY_MODE: u32 = 0o700;
pub(super) const RANDOM_BYTES: usize = 16;
pub(super) const RUNNING: i32 = -1;
pub(super) const TERMINATED: i32 = -2;
pub const FAILED: i32 = -3;
pub(super) const TOKEN_DIGITS: usize = RANDOM_BYTES * 2;
