//! This fixture must fail at the exact floating-point statement expression.

#![no_main]
#![no_std]

use wasm_direct_core as _;

#[cfg(not(feature = "std"))]
use polyasm::property::{EBPF, arch, require_statement};

/// Instantiates the deliberately invalid statement proof.
pub fn polyasm_entry() -> u32 {
    #[cfg(not(feature = "std"))]
    let _ = require_statement::<EBPF, arch::Ebpf, _>(1.25_f32 + 2.5_f32);
    0_u32
}
