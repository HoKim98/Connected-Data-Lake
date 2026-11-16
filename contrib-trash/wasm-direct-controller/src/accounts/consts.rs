// 교시: "서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
pub(super) const REQUESTS: i32 = 32;
pub(super) const REPLIES: i32 = 1;
pub(super) const KEYS_SECONDS: i64 = 300;
// 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
pub(super) const PROVIDER_MS: u64 = 10_000;
pub(super) const SESSION_SECONDS: i64 = 30;
pub(super) const SESSION_COUNT: usize = 64;
pub(super) const TOKEN_BYTES: usize = 16_384;
// 교시: "token 의 보안성, TTL 등은 Ops 가 알아서 잘 챙겨야 한다."
// Registered relay calls own these memory credentials through completion.
pub(super) const RELAY_SESSION_EXPIRY: i64 = i64::MAX - 1;
pub(super) const RELAY_OWNER_EXPIRY: i64 = i64::MAX;
#[cfg(feature = "relay")]
pub(crate) const RELAY: &str = "/v1/accounts/relay";
pub(super) const POST: &str = "POST";
pub(crate) const PREPARE_SHARE: &str = "PREPARE-SHARE";
#[cfg(feature = "relay")]
pub(super) const DELETE: &str = "DELETE";
pub(crate) const PATH: &str = "/v1/accounts";
pub(crate) const PREFIX: &str = "/v1/accounts/";
pub(super) const PROVIDERS: &str = "/v1/accounts/providers";
pub(super) const PROVIDER: &str = "/v1/accounts/providers/";
pub(super) const SHARE: &str = "/share";
pub(super) const LINKS: &str = "/v1/accounts/links";
pub(super) const REFRESH: &str = "/v1/accounts/refresh";
