//! A bright central band whose edges fade to zero.

#![no_std]

use wasm_direct_core as _;

/// Shades one pixel from its horizontal coordinate in `[0, 1]`.
pub fn polyasm_entry(horizontal: f32) -> f32 {
    4.0 * horizontal * (1.0 - horizontal)
}
