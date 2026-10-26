// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다.
// 서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
pub(super) const DIRECTORY: &str = "controller/requests";
pub(in crate::daemon) const PATH: &str = "/v1/requests";
pub(super) const REMOTE: &str = "/v1/remote";
pub(super) const RESUME_MILLISECONDS: u64 = 250;
