//! Windows routing owner configuration.

// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(super) const REQUESTS: i32 = 32;
pub(super) const REPLIES: i32 = 1;
pub(super) const COMMAND: &str = "netsh";
pub(super) const INTERFACE: &str = "interface";
pub(super) const IPV4: &str = "ipv4";
pub(super) const IPV6: &str = "ipv6";
pub(super) const ADD: &str = "add";
pub(super) const SET: &str = "set";
pub(super) const DELETE: &str = "delete";
pub(super) const ROUTE: &str = "route";
pub(super) const PREFIX: &str = "prefix=";
pub(super) const INTERFACE_INDEX: &str = "interface=";
pub(super) const NEXT_HOP: &str = "nexthop=";
pub(super) const METRIC: &str = "metric=";
pub(super) const STORE: &str = "store=active";
pub(super) const COMMAND_SECONDS: u64 = 30;
pub(super) const IPV4_BITS: u8 = 32;
pub(super) const IPV6_BITS: u8 = 128;
pub(super) const ID_KIND: &str = "route";

pub(crate) const PATH: &str = "/v1/routing";
pub(crate) const GET: &str = "GET";
pub(crate) const POST: &str = "POST";
