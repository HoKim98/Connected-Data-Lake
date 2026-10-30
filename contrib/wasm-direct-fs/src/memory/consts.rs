//! Resident filesystem queue settings.

pub(super) const ROOT: &str = "edma-memory:";
pub(super) const REQUESTS: i32 = 64;
pub(super) const REPLIES: i32 = 1;
pub(super) const DIRECTORY_MODE: u32 = 0o700;
