//! Portable scalar decoder operations for PolyASM backend validation.
#![no_std]
#![feature(const_default, const_trait_impl)]

use wasm_direct_core::math::{self, decoder::Math, elementary::Portable};

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

/// This artifact owns the lang items, so it installs the core allocator the
/// `alloc` feature of its `wasm-direct-core` dependency links.
#[global_allocator]
static ALLOCATOR: wasm_direct_core::alloc::GlobalAlloc =
    wasm_direct_core::alloc::GlobalAlloc::default();

pub fn tensor_exp(value: f32) -> f32 {
    Portable.exp(value)
}

pub fn tensor_pow(base: f32, exponent: f32) -> f32 {
    Portable.pow(base, exponent)
}

pub fn tensor_sin(value: f32) -> f32 {
    Portable.sin_cos(value).0
}

pub fn tensor_cos(value: f32) -> f32 {
    Portable.sin_cos(value).1
}

pub fn tensor_sqrt(value: f32) -> f32 {
    Portable.sqrt(value)
}

pub fn polyasm_entry() -> u32 {
    let seed = math::consts::F32_ONE;
    // SAFETY: seed remains initialized and aligned throughout the read.
    let value = unsafe { core::ptr::read_volatile(&seed) };
    (tensor_exp(value)
        + tensor_pow(value, value)
        + tensor_sin(value)
        + tensor_cos(value)
        + tensor_sqrt(value))
    .to_bits()
}
