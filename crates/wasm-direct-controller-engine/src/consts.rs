//! Controller operation paths.

// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
#[cfg(all(windows, feature = "routing"))]
pub(crate) const ROUTING_PATH: &str = "/v1/routing";
