//! A smooth transition with zero slope at either edge.

#![no_std]

use wasm_direct_core as _;

/// Shades one pixel from its horizontal coordinate in `[0, 1]`.
pub fn polyasm_entry(horizontal: f32) -> f32 {
    horizontal * horizontal * (3.0 - 2.0 * horizontal)
}
