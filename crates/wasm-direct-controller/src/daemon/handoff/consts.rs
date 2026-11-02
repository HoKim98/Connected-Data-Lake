pub(in crate::daemon) const PATH: &str = "/v1/requests";
pub(super) const REMOTE: &str = "/v1/remote";
pub(super) const RESUME_MILLISECONDS: u64 = 250;
// 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
pub(super) const COMPLETE: &[u8] = b"{\"state\":\"complete\",\"status\":";
pub(super) const VALUE: &[u8] = b",\"value\":";
pub(super) const END: &[u8] = b"}";
pub(super) const RESUME: &[u8] = b"{\"state\":\"resume\"}";
