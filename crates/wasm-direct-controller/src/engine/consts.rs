//! Controller generations share one resource-owner lifetime.

pub(super) const BACKLOG: i32 = 32;
pub(super) const EXECUTE: &str = "/execute";
pub(super) const READY_BYTES: usize = core::mem::size_of::<u16>();
pub(super) const POLL_MILLISECONDS: u64 = 100;
pub(super) const START_SECONDS: u64 = 30;
pub(super) const CLOSE_MILLISECONDS: u32 = 5000;
pub(super) const ROUTE: &str = r"^/execute$";
pub(super) const RUNNING: i32 = -1;
pub(super) const CHUNK_BYTES: usize = 1 << 20;
pub(super) const MESSAGE_BYTES: usize = 64 << 20;
pub(super) const PORT_START: u16 = 49152;
pub(super) const PORT_MASK: u16 = 16383;
pub(super) const BIND_ATTEMPTS: usize = 64;
