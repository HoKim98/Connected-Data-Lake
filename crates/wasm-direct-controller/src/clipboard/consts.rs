//! Clipboard owner queues and reference lifetimes.

// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다.
// 서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
pub(super) const COMMANDS: i32 = 64;
pub(super) const REPLIES: i32 = 1;
pub(super) const OFFER_SECONDS: i64 = 600;
pub(super) const RETAIN_SECONDS: i64 = 86400;
pub(super) const ACCOUNT_LIMIT: usize = 64;
pub(super) const SNAPSHOT_ATTEMPTS: usize = 3;
#[cfg(windows)]
pub(super) const COMMIT_TICK_MS: u64 = 4;
pub(super) const MAINTAIN_TICK_SECONDS: u64 = 1;
pub(super) const MAINTAIN_SECONDS: u64 = 600;
pub(super) const TOKEN_BYTES: usize = 32;
pub(super) const FILES_MAX: usize = 256;
pub(super) const PATHS_BYTES: usize = 1 << 20;
pub(super) const ENTRIES_MAX: usize = 100_000;
pub(super) const PATH_BYTES: usize = 16384;
pub(super) const DIRECTORY_MODE: u32 = 0o700;
