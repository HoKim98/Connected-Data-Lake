//! This fixture must fail because floating point is outside eBPF.

#![no_main]
#![no_std]

mod support;

#[cfg(not(feature = "std"))]
use polyasm::property::{EBPF, arch, require_always};

#[cfg(not(feature = "std"))]
#[inline(never)]
fn floating() -> f32 {
    1.25_f32 + 2.5_f32
}

/// Instantiates the deliberately invalid positive proof.
#[unsafe(no_mangle)]
pub extern "C" fn reject_always() -> u32 {
    #[cfg(not(feature = "std"))]
    require_always::<EBPF, arch::Ebpf, _>(floating);
    0_u32
}
