//! Blend red and green while increasing the blue channel.

#![feature(type_alias_impl_trait)]
#![no_std]

use core::hint::black_box;

use polyasm::{BoundedLoops, require_always};
use wasm_direct_core::{export, result::Result};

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

/// `polyverse/palette`: shades the middle column; the compiler keeps the
/// shader as a record whose every loop ends.
#[export(namespace = "polyverse")]
pub async fn palette() -> Result<()> {
    require_always::<BoundedLoops, _>(polyasm_entry);
    black_box(polyasm_entry(black_box(0.5)));
    Ok(())
}
