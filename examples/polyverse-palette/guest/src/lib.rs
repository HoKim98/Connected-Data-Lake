//! Blend red and green while increasing the blue channel.

#![no_std]

use wasm_direct_core as _;

/// One RGBA pixel with channels in `[0, 1]`.
#[derive(Copy, Clone)]
#[repr(C)]
pub struct Color {
    /// Red channel.
    pub red: f32,
    /// Green channel.
    pub green: f32,
    /// Blue channel.
    pub blue: f32,
    /// Opacity.
    pub alpha: f32,
}

/// Shades one pixel from its horizontal coordinate in `[0, 1]`.
pub fn polyasm_entry(horizontal: f32) -> Color {
    Color {
        red: horizontal,
        green: 1.0 - horizontal,
        blue: horizontal * horizontal,
        alpha: 1.0,
    }
}

/// Requires the shader to compile for a GPU on every path.
#[cfg(target_abi = "polyasm")]
pub fn require_color() {
    use polyasm::property::{Accelerator, arch, require_always};
    require_always::<Accelerator, arch::Gpu, _>(polyasm_entry);
}
