// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(super) const REQUESTS: i32 = 32;
pub(super) const DOCUMENTS: i32 = 32;
pub(super) const REPLIES: i32 = 1;
pub(super) const DIRECTORY: &str = "controller/workspaces";
// 교시: "오류 등 중요 진단 정보만 포함해야 한다."
pub(super) const OWNER_END: &str = "workspace owner ended";
pub(super) const DOCUMENTS_END: &str = "workspace documents owner ended";
#[cfg(feature = "accounts")]
pub(super) const RELAY: &str = "https://relay.mobilex.kr/remote";
#[cfg(feature = "accounts")]
pub(super) const INFO_PATH: &str = "/v1/info";
#[cfg(feature = "accounts")]
pub(super) const LOCAL_PATH: &str = "/v1/local";
#[cfg(feature = "accounts")]
pub(super) const TELEMETRY_PATH: &str = "/v1/telemetry";
#[cfg(feature = "accounts")]
pub(super) const TELEMETRY_CAPABILITY: &str = "telemetry";
#[cfg(feature = "accounts")]
pub(super) const COLLECTION_FAILURE: &str = "workspace controller";
