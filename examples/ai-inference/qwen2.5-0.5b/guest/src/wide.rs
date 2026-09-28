//! BF16 matrix products over the borrowed Qwen checkpoint.

use alloc::vec::Vec;
use wasm_direct_core::math::weights::{Dtype, Weights};

fn bf16(value: f32) -> Option<u16> {
    if !value.is_finite() {
        return None;
    }
    let bits = value.to_bits();
    let rounded = bits.wrapping_add(0x7fff + ((bits >> 16) & 1));
    let exponent = rounded & 0x7f80_0000;
    if exponent == 0x7f80_0000 {
        return None;
    }
    Some(if exponent == 0 {
        ((rounded >> 16) as u16) & 0x8000
    } else {
        (rounded >> 16) as u16
    })
}

pub fn input_bf16(input: &[f32]) -> Option<Vec<u16>> {
    input.iter().copied().map(bf16).collect()
}

pub fn rows_for(columns: usize, remaining: usize) -> Option<usize> {
    if columns == 0 || remaining == 0 {
        return None;
    }
    Some(remaining)
}

pub fn run(input: &[u16], weights: &[u8], output: &mut [f32]) -> Option<()> {
    let columns = input.len();
    if columns == 0 || weights.len() != output.len().checked_mul(columns)?.checked_mul(2)? {
        return None;
    }
    for (row, slot) in output.iter_mut().enumerate() {
        let mut sum = 0.0_f32;
        for column in 0..columns {
            let at = (row * columns + column) * 2;
            let weight = u16::from_le_bytes([weights[at], weights[at + 1]]);
            let activation = u16::from_le(input[column]);
            sum += f32::from_bits(u32::from(weight) << 16)
                * f32::from_bits(u32::from(activation) << 16);
        }
        *slot = sum;
    }
    Some(())
}

pub fn project_bytes(source: &[u8], input: &[f32], output: &mut [f32]) -> Option<()> {
    let encoded = input_bf16(input)?;
    run(&encoded, source, output)
}

#[cfg(all(feature = "bf16-output", feature = "fused-projections"))]
pub fn project_batch_bytes(
    source: &[u8],
    input: &[u16],
    output: &mut [f32],
    tokens: usize,
    rows: usize,
    columns: usize,
) -> Option<()> {
    if tokens == 0 || rows == 0 || columns == 0
        || input.len() != tokens.checked_mul(columns)?
        || output.len() != tokens.checked_mul(rows)?
        || source.len() != rows.checked_mul(columns)?.checked_mul(2)?
    {
        return None;
    }
    for token in 0..tokens {
        let input = &input[token * columns..(token + 1) * columns];
        let output = &mut output[token * rows..(token + 1) * rows];
        run(input, source, output)?;
        for value in output {
            *value = f32::from_bits(u32::from(bf16(*value)?) << 16);
        }
    }
    Some(())
}

pub fn project(
    weight: &Weights<'_, Dtype>,
    input: &[f32],
    bias: Option<&[f32]>,
    output: &mut [f32],
) -> Option<()> {
    if bias.is_some_and(|values| values.len() != output.len()) {
        return None;
    }
    project_bytes(weight.bf16_bytes()?, input, output)?;
    if let Some(bias) = bias {
        for (slot, value) in output.iter_mut().zip(bias) {
            *slot += *value;
        }
    }
    Some(())
}

pub fn project_down(
    weight: &Weights<'_, Dtype>,
    input: &[f32],
    output: &mut [f32],
) -> Option<()> {
    project(weight, input, None, output)
}
