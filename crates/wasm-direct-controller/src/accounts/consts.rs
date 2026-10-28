// 교시: "서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
pub(super) const REQUESTS: i32 = 32;
pub(super) const REPLIES: i32 = 1;
pub(super) const KEYS_SECONDS: i64 = 300;
pub(super) const SESSION_SECONDS: i64 = 30;
pub(super) const SESSION_COUNT: usize = 64;
pub(super) const TOKEN_BYTES: usize = 16_384;
pub(crate) const PATH: &str = "/v1/accounts";
pub(crate) const PREFIX: &str = "/v1/accounts/";
pub(super) const PROVIDERS: &str = "/v1/accounts/providers";
pub(super) const PROVIDER: &str = "/v1/accounts/providers/";
pub(super) const SHARE: &str = "/share";
pub(super) const LINKS: &str = "/v1/accounts/links";
pub(super) const REFRESH: &str = "/v1/accounts/refresh";
