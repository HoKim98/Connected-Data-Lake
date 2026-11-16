//! Controller operation paths.

// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(crate) const GET: &str = "GET";
pub(crate) const LOCAL: &str = "/v1/local";
pub(crate) const RESOURCES: &str = "/v1/resources";
pub(crate) const WORKSPACE: &str = "/v1/workspace";
#[cfg(all(windows, feature = "filesystem"))]
pub(crate) const MOUNTED: &str = "mounted";

#[cfg(all(windows, feature = "routing"))]
pub(crate) const ROUTING_PATH: &str = "/v1/routing";
