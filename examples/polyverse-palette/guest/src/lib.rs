//! Blend red and green while increasing the blue channel.

#![no_std]
use wasm_direct_core as _;

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Color {
    pub red: f32,
    pub green: f32,
    pub blue: f32,
    pub alpha: f32,
}

pub fn polyasm_entry(horizontal: f32) -> Color {
    Color {
        red: horizontal,
        green: 1.0 - horizontal,
        blue: horizontal * horizontal,
        alpha: 1.0,
    }
}

#[cfg(target_abi = "polyasm")]
#[unsafe(no_mangle)]
pub fn prove_color() {
    use polyasm::property::{Accelerator, arch, require_always};
    require_always::<Accelerator, arch::Gpu, _>(polyasm_entry);
}
