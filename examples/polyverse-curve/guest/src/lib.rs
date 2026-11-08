//! A smooth transition with zero slope at either edge.

#![feature(type_alias_impl_trait)]
#![no_std]

use core::hint::black_box;

use polyasm::{BoundedLoops, require_always};
use wasm_direct_core::{export, result::Result};

/// Shades one pixel from its horizontal coordinate in `[0, 1]`.
pub fn polyasm_entry(horizontal: f32) -> f32 {
    horizontal * horizontal * (3.0 - 2.0 * horizontal)
}

/// `polyverse/curve`: shades the middle column; the compiler keeps the shader
/// as a record whose every loop ends.
#[export(namespace = "polyverse")]
pub async fn curve() -> Result<()> {
    require_always::<BoundedLoops, _>(polyasm_entry);
    black_box(polyasm_entry(black_box(0.5)));
    Ok(())
}
