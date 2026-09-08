//! Sum every byte of one buffer, including an empty buffer.

#![no_std]

use wasm_direct_core as _;

#[inline(always)]
pub fn checksum(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .fold(0_u64, |sum, byte| sum.wrapping_add(u64::from(*byte)))
}

/// Publish the byte loop as this module's PolyASM entry point.
#[cfg(target_abi = "polyasm")]
pub fn polyasm_entry(bytes: &[u8]) -> u64 {
    checksum(bytes)
}

#[cfg(target_abi = "polyasm")]
#[unsafe(no_mangle)]
pub fn prove_checksum() {
    use polyasm::property::{Wasm, arch, require_always};
    require_always::<Wasm, arch::Wasm32, _>(checksum);
}
