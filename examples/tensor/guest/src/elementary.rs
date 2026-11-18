//! Decoder transcendentals, computed with core arithmetic alone.

use wasm_direct_core::math::elementary::Elementary;

/// The exponential.
pub fn exp(value: f32) -> f32 {
    Elementary::exp(value)
}

/// `base` raised to `exponent`.
pub fn pow(base: f32, exponent: f32) -> f32 {
    Elementary::pow(base, exponent)
}

/// The sine.
pub fn sin(value: f32) -> f32 {
    Elementary::sin(value)
}

/// The cosine.
pub fn cos(value: f32) -> f32 {
    Elementary::cos(value)
}

/// The square root.
pub fn sqrt(value: f32) -> f32 {
    Elementary::sqrt(value)
}

/// Sums the five functions at one argument, `pow` raising it to itself.
pub fn combined(value: f32) -> f32 {
    exp(value) + pow(value, value) + sin(value) + cos(value) + sqrt(value)
}
