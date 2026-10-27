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
pub fn polyasm_entry(bytes: &[u8]) -> u64 {
    let checksum = cfg_select! {
        target_arch = "polyasm" => {{
            use polyasm::property::{Native, arch, offload};
            offload::<Native, arch::Current, _>(checksum)
        }},
        _ => checksum,
    };
    checksum(bytes)
}
