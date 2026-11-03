//! Clipboard owner queues and reference lifetimes.

pub(super) const COMMANDS: i32 = 64;
pub(super) const REPLIES: i32 = 1;
pub(super) const OFFER_SECONDS: i64 = 600;
pub(super) const RETAIN_SECONDS: i64 = 86400;
pub(super) const ACCOUNT_LIMIT: usize = 64;
pub(super) const OFFER_LIMIT: usize = 256;
pub(super) const OFFERS_BYTES: usize = 4 << 20;
pub(super) const LEASE_LIMIT: usize = 4096;
pub(super) const SNAPSHOT_ATTEMPTS: usize = 3;
#[cfg(target_os = "linux")]
pub(super) const NATIVE_TICK_MS: u64 = 50;
#[cfg(windows)]
pub(super) const COMMIT_TICK_MS: u64 = 4;
pub(super) const MAINTAIN_TICK_SECONDS: u64 = 1;
pub(super) const MAINTAIN_SECONDS: u64 = 600;
pub(super) const TOKEN_BYTES: usize = 32;
pub(super) const FILES_MAX: usize = 256;
pub(super) const PATHS_BYTES: usize = 1 << 20;
pub(super) const ENTRIES_MAX: usize = 100_000;
pub(super) const PATH_BYTES: usize = 16384;
