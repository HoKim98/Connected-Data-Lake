//! This fixture must fail because floating point is outside eBPF.

#![no_main]
#![no_std]

use wasm_direct_core as _;

#[cfg(not(feature = "std"))]
use polyasm::property::{EBPF, arch, require_always};

#[cfg(not(feature = "std"))]
#[inline(never)]
fn floating() -> f32 {
    1.25_f32 + 2.5_f32
}

/// Instantiates the deliberately invalid positive proof.
pub fn polyasm_entry() -> u32 {
    #[cfg(not(feature = "std"))]
    require_always::<EBPF, arch::Ebpf, _>(floating);
    0_u32
}
