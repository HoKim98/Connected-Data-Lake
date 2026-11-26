//! The CRC-32 checksum.

use crate::intrinsics;

/// The CRC-32 checksum.
pub trait Crc32: Sized {
    /// Answers the checksum `crc` carried over `bytes`.
    fn crc32(crc: Self, bytes: &[u8]) -> Self;
}

#[cfg(not(bootstrap))]
impl Crc32 for u32 {
    #[inline(always)]
    fn crc32(crc: u32, bytes: &[u8]) -> u32 {
        intrinsics::__crc32(crc, bytes)
    }
}
