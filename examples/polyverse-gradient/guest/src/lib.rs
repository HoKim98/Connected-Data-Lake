//! A horizontal color gradient from a single floating-point expression.

#![no_std]

use wasm_direct_core as _;

/// Shades one pixel from its horizontal coordinate in `[0, 1]`.
pub fn polyasm_entry(horizontal: f32) -> f32 {
    horizontal * horizontal
}
