//! Normalization and positional transforms for decoder attention heads.

use super::consts::{F32_ONE, F32_ZERO, MATRIX_RANK, ZERO};

/// RMS normalization over one feature vector or one Q/K head.
/// `None` supplies unit weights. The caller selects square-root precision.
/// Invalid inputs leave the output unchanged.
pub fn rms_norm<const WIDTH: usize>(
    input: &[f32; WIDTH],
    weight: Option<&[f32; WIDTH]>,
    output: &mut [f32; WIDTH],
    epsilon: f32,
    mut sqrt: impl FnMut(f32) -> f32,
) -> Option<()> {
    if WIDTH == ZERO || !epsilon.is_finite() || epsilon <= F32_ZERO {
        return None;
    }
    let mut squares = F32_ZERO;
    for &value in input {
        if !value.is_finite() {
            return None;
        }
        squares += value * value;
    }
    let denominator = sqrt(squares / WIDTH as f32 + epsilon);
    if !denominator.is_finite() || denominator <= F32_ZERO {
        return None;
    }
    let scale = F32_ONE / denominator;
    let mut result = [F32_ZERO; WIDTH];
    for index in ZERO..WIDTH {
        let weight = weight.map_or(F32_ONE, |weight| weight[index]);
        result[index] = input[index] * scale * weight;
        if !result[index].is_finite() {
            return None;
        }
    }
    *output = result;
    Some(())
}

/// Applies RoPE using the split-half convention used by Qwen3.
///
/// Pair `i` connects components `i` and `i + WIDTH/2`. Its angle is
/// `position * base^(-2*i/WIDTH)`. This differs from adjacent-pair storage.
/// The callbacks provide power and `(sine, cosine)` without a libm dependency.
pub fn rotary<const WIDTH: usize>(
    input: &[f32; WIDTH],
    output: &mut [f32; WIDTH],
    position: usize,
    base: f32,
    mut pow: impl FnMut(f32, f32) -> f32,
    mut sin_cos: impl FnMut(f32) -> (f32, f32),
) -> Option<()> {
    if WIDTH == ZERO
        || WIDTH % MATRIX_RANK != ZERO
        || !base.is_finite()
        || base <= F32_ZERO
    {
        return None;
    }
    let half = WIDTH / MATRIX_RANK;
    let mut result = [F32_ZERO; WIDTH];
    for index in ZERO..half {
        let angle = position as f32 * pow(base, -(index as f32) / half as f32);
        let (sin, cos) = sin_cos(angle);
        result[index] = input[index] * cos - input[index + half] * sin;
        result[index + half] = input[index + half] * cos + input[index] * sin;
        if !result[index].is_finite() || !result[index + half].is_finite() {
            return None;
        }
    }
    *output = result;
    Some(())
}
