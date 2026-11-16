// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(super) const DISCOVERY: &str = "/.well-known/openid-configuration";
pub(super) const LINKS: &str = "/v1/links";
pub(super) const OIDC: &str = "oidc";
pub(super) const TOKEN_BYTES: usize = 16_384;
pub(super) const URL_BYTES: usize = 2048;
pub(super) const CLIENT_BYTES: usize = 256;
pub(super) const KEY_BYTES: usize = 64;
pub(super) const MIN_VERIFIER: usize = 43;
pub(super) const MAX_VERIFIER: usize = 128;
pub(super) const CLOCK_SKEW: i64 = 30;
