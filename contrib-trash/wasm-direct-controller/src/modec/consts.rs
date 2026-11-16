//! Channel owner task queues.

// 교시: "서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
pub(super) const REPLIES: i32 = 1;
pub(super) const REQUESTS: i32 = 32;
