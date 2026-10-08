//! Every constant this crate defines.

use core::mem::size_of;

use crate::{RingHeader, SlotHeader};

/// Cap on ring depth; the actual depth is the largest power of two whose two
/// rings fit the shared window for the chosen slot size.
pub(crate) const DEFAULT_RING_SLOTS: u32 = 256;
/// Floor slot size; `init` derives the real slot size from the requested
/// payload, so the payload bound is the shared window alone.
pub(crate) const DEFAULT_SLOT_BYTES: u32 = 4096;
/// `flags` bit asking the responder to stop.
pub(crate) const FLAG_SHUTDOWN: u32 = 1 << 0;
/// FNV-1a (32-bit) offset basis.
pub(crate) const FNV_OFFSET: u32 = 0x811c_9dc5;
/// FNV-1a (32-bit) prime.
pub(crate) const FNV_PRIME: u32 = 0x0100_0193;
/// Bytes reserved for the [`crate::Header`] before the rings begin.
pub(crate) const HEADER_BYTES: usize = 128;
/// Magic stamped at the start of a formatted region (`b"CXLGSTv1"`).
pub(crate) const MAGIC: u64 = u64::from_le_bytes(*b"CXLGSTv1");
/// Ring-region alignment and [`RingHeader`] cache-line padding.
pub(crate) const RING_ALIGN: usize = 128;
/// Bytes of one [`RingHeader`].
pub(crate) const RING_HDR: usize = size_of::<RingHeader>();
/// Role `echo`: answer every request until the requester asks for shutdown.
pub(crate) const ROLE_ECHO: u64 = 2;
/// Role `init`, selected by the host runner: format the shared region.
pub(crate) const ROLE_INIT: u64 = 0;
/// Role `ping`: send checksummed round-trips through the shared region.
pub(crate) const ROLE_PING: u64 = 1;
/// Bytes of one [`SlotHeader`], ahead of the slot payload.
pub(crate) const SLOT_HDR: usize = size_of::<SlotHeader>();
/// Deadlock backstop: bail out after this many spins on a stalled ring.
pub(crate) const SPIN_CAP: u64 = 50_000_000_000;
/// Alignment of the shared window inside the guest arena: a real `/dev/dax`
/// device takes mmap addresses at its default 2 MiB alignment.
pub(crate) const WINDOW_ALIGN: usize = 2 * 1024 * 1024;
