//! A byte checksum summing every byte of one buffer, an empty one included.

#![feature(type_alias_impl_trait)]
#![no_std]

use core::hint::black_box;

use polyasm::{BoundedMemory, require_always};
use wasm_direct_core::{export, result::Result};

/// Sums every byte of the buffer, wrapping at 64 bits.
#[inline(always)]
pub fn checksum(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .fold(0_u64, |sum, byte| sum.wrapping_add(u64::from(*byte)))
}

/// `polyasm/checksum`: the sum the entry answers for the bytes 0, 1, 127,
/// 128 and 255; the compiler keeps the entry as a record whose every access
/// stays inside linear memory.
#[export(namespace = "polyasm", name = "checksum")]
pub async fn sum() -> Result<u64> {
    require_always::<BoundedMemory, _>(checksum);
    let checksum = cfg_select! {
        target_arch = "polyasm" => {{
            use polyasm::property::{Native, arch, offload};
            offload::<Native, arch::Current, _>(checksum)
        }},
        _ => checksum,
    };
    Ok(checksum(black_box(&[0, 1, 127, 128, 255])))
}
