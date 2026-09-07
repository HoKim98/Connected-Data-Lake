//! This fixture must fail because the universal body is eBPF-compatible.

#![no_main]
#![no_std]

mod support;

use polyasm::property::{EBPF, arch, require_not_always};

#[inline(never)]
fn universal() -> u32 {
    42_u32
}

/// Instantiates the deliberately invalid negative proof.
#[unsafe(no_mangle)]
pub extern "C" fn reject_not_always() -> u32 {
    require_not_always::<EBPF, arch::Ebpf, _>(universal);
    0_u32
}
