//! The frame around every carried payload: its length as a little-endian
//! 64-bit integer, then the payload. A movement counts the framed bytes, the
//! bytes a wire carries.

use alloc::vec::Vec;

use wasm_direct_core::{error::error, primitive::U64Primitive, result::Result};

use crate::consts::link::LENGTH_BYTES;

/// Answers the framed bytes of a payload of `length` bytes, the count a
/// movement records, with zero copies.
pub const fn framed_len(length: usize) -> usize {
    LENGTH_BYTES.saturating_add(length)
}

/// Answers `payload` behind its length.
pub fn frame(payload: &[u8]) -> Vec<u8> {
    let mut framed = Vec::with_capacity(framed_len(payload.len()));
    framed.extend_from_slice(&payload.len().to_u64().to_le_bytes());
    framed.extend_from_slice(payload);
    framed
}

/// Answers the payload of one frame.
pub fn unframe(framed: &[u8]) -> Result<&[u8]> {
    let (length, payload) = framed
        .split_first_chunk::<LENGTH_BYTES>()
        .ok_or_else(|| error!(InvalidData, "a frame opens with its length"))?;
    let length = usize::try_from(u64::from_le_bytes(*length))
        .map_err(|_| error!(InvalidData, "a frame length fits the address"))?;
    payload
        .get(..length)
        .ok_or_else(|| error!(InvalidData, "a frame holds its whole payload"))
}
