//! Browser and native demos share the same Rust guest implementations.

#![no_std]

pub use wasm_direct_example_polyverse_curve_guest as curve;
pub use wasm_direct_example_polyverse_gradient_guest as gradient;
pub use wasm_direct_example_polyverse_palette_guest as palette;
pub use wasm_direct_example_polyverse_pulse_guest as pulse;

pub use self::consts::NAMES;

mod consts;
