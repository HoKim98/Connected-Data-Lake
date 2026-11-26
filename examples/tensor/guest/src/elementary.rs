//! The transcendentals of the elementary works, each through the exact
//! class of the math set.

use wasm_direct_core::math::{
    math::{Elementary, Tolerance},
    vector::{Elements, Name},
};

/// Answers e raised to `value`.
pub fn exp(value: f32) -> f32 {
    <f32 as Elementary<{ Tolerance::Exact }>>::exp(value)
}

/// Answers `base` raised to `exponent`.
pub fn pow(base: f32, exponent: f32) -> f32 {
    <f32 as Elementary<{ Tolerance::Exact }>>::pow(base, exponent)
}

/// Answers the sine of `value`.
pub fn sin(value: f32) -> f32 {
    <f32 as Elementary<{ Tolerance::Exact }>>::sin(value)
}

/// Answers the cosine of `value`.
pub fn cos(value: f32) -> f32 {
    <f32 as Elementary<{ Tolerance::Exact }>>::cos(value)
}

/// Answers the square root of `value`.
pub fn sqrt(value: f32) -> f32 {
    core::f32::math::sqrt(value)
}

/// Writes each element of `from` raised to itself into `to`.
pub fn powers(to: &mut [f32], from: &[f32]) {
    <f32 as Elementary<{ Tolerance::Exact }>>::powers(to, from, from);
}

/// Writes the square root of each element of `from` into `to` through the
/// slice map of the vector set.
pub fn square_roots(to: &mut [f32], from: &[f32]) {
    <f32 as Elements<{ Name::MapF32Sqrt }>>::elements(to, from);
}

/// Answers the sum of the five transcendentals of `value`.
pub fn combined(value: f32) -> f32 {
    exp(value) + pow(value, value) + sin(value) + cos(value) + sqrt(value)
}
