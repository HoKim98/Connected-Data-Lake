pub(super) const REQUESTS: i32 = 32;
pub(super) const REPLIES: i32 = 1;

// 교시: "오류 등 중요 진단 정보만 포함해야 한다."
pub(super) const SUBMIT: &str = "ledger submission";
pub(super) const PERSIST: &str = "ledger preferences commit";
pub(super) const COMPLETE: &str = "ledger completion write";
pub(super) const OWNER_END: &str = "ledger owner ended";
#[cfg(feature = "lifecycle-trace")]
pub(super) const STDERR: i32 = 2;
