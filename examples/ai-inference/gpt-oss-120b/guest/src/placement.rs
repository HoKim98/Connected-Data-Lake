//! Host-owned RNGD placement contract for the HTTP decoder.
//!
//! `RuntimeWorkModule::with_host` establishes the NPU session, proves every
//! requested record from the linked image, and then publishes this Work.
//! The published route enters the checkpoint and decoder with that host-owned
//! placement already established.

use crate::engine::Refusal;

/// Enters a Work whose installation owns an RNGD session and proven tile.
#[inline(never)]
pub fn require_rngd() -> Result<(), Refusal> {
    Ok(())
}
