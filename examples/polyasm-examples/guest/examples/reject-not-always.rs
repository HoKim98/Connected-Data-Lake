//! This fixture must fail because the universal body is eBPF-compatible.

#![no_main]
#![no_std]

use wasm_direct_core as _;

#[cfg(not(feature = "std"))]
use polyasm::property::{EBPF, arch, require_not_always};

#[cfg(not(feature = "std"))]
#[inline(never)]
fn universal() -> u32 {
    42_u32
}

/// Instantiates the deliberately invalid negative proof.
pub fn polyasm_entry() -> u32 {
    #[cfg(not(feature = "std"))]
    require_not_always::<EBPF, arch::Ebpf, _>(universal);
    0_u32
}
