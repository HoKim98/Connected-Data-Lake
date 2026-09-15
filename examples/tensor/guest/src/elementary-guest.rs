//! Portable scalar decoder operations for PolyASM backend validation.
#![feature(specialization)]
#![expect(incomplete_features, reason = "tensor specialization")]
#![no_std]

#[path = "../../../../crates/wasm-direct-core/src/math/mod.rs"]
pub mod math;
use math::{decoder::Math, elementary::Portable};

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[unsafe(no_mangle)]
pub fn tensor_exp(value: f32) -> f32 {
    Portable.exp(value)
}

#[unsafe(no_mangle)]
pub fn tensor_pow(base: f32, exponent: f32) -> f32 {
    Portable.pow(base, exponent)
}

#[unsafe(no_mangle)]
pub fn tensor_sin(value: f32) -> f32 {
    Portable.sin_cos(value).0
}

#[unsafe(no_mangle)]
pub fn tensor_cos(value: f32) -> f32 {
    Portable.sin_cos(value).1
}

#[unsafe(no_mangle)]
pub fn tensor_sqrt(value: f32) -> f32 {
    Portable.sqrt(value)
}

#[unsafe(no_mangle)]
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
