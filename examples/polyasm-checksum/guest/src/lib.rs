//! A byte checksum summing every byte of one buffer, an empty one included.

#![no_std]

use wasm_direct_core as _;

/// Sums every byte of the buffer, wrapping at 64 bits.
#[inline(always)]
pub fn checksum(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .fold(0_u64, |sum, byte| sum.wrapping_add(u64::from(*byte)))
}

/// Publishes the byte loop as this crate's PolyASM entry point.
#[cfg(target_abi = "polyasm")]
pub fn polyasm_entry(bytes: &[u8]) -> u64 {
    checksum(bytes)
}

/// Requires the byte loop to compile for Wasm on every path.
#[cfg(target_abi = "polyasm")]
pub fn require_checksum() {
    use polyasm::property::{Wasm, arch, require_always};
    require_always::<Wasm, arch::Wasm32, _>(checksum);
}
