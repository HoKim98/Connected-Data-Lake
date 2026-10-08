//! A horizontal color gradient from a single floating-point expression.

#![no_std]

#[cfg(feature = "std")]
extern crate std;

use wasm_direct_core as _;

/// Shades one pixel from its horizontal coordinate in `[0, 1]`.
pub fn polyasm_entry(horizontal: f32) -> f32 {
    horizontal * horizontal
}

/// Requires the shader to compile for a GPU on every path.
#[cfg(target_abi = "polyasm")]
pub fn require_shader() {
    use polyasm::property::{Accelerator, arch, require_always};
    require_always::<Accelerator, arch::Gpu, _>(polyasm_entry);
}
