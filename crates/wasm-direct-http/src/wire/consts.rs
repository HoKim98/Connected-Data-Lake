// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(super) const BODY_MAX: usize = 16 << 20;
pub(super) const HEAD_MAX: usize = 64 << 10;
pub(super) const MAX_HEADERS: usize = 128;
