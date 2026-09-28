//! Complete BF16 CPU projection for the hybrid Qwen HTTP image.

use wasm_direct_core::math::weights::{Dtype, Weights};

/// Computes the published row-major BF16 matrix product in FP32 order.
pub fn project(
    weight: &Weights<'_, Dtype>,
    input: &[f32],
    bias: Option<&[f32]>,
    output: &mut [f32],
) -> Option<()> {
    let columns = input.len();
    let rows = output.len();
    let bytes = weight.bf16_bytes()?;
    if bytes.len() != rows.checked_mul(columns)?.checked_mul(2)?
        || bias.is_some_and(|values| values.len() != rows)
    { return None; }
    for (row, slot) in output.iter_mut().enumerate() {
        let mut sum = 0.0_f32;
        let start = row * columns * 2;
        for column in 0..columns {
            let at = start + column * 2;
            // Scalar volatile loads keep the portable fallback inside the
            // interpreter's scalar instruction vocabulary.
            let low = unsafe { core::ptr::read_volatile(bytes.as_ptr().add(at)) };
            let high = unsafe { core::ptr::read_volatile(bytes.as_ptr().add(at + 1)) };
            let activation = unsafe { core::ptr::read_volatile(input.as_ptr().add(column)) };
            let bits = u16::from_le_bytes([low, high]);
            sum += f32::from_bits(u32::from(bits) << 16) * activation;
        }
        *slot = sum + bias.map_or(0.0, |values| values[row]);
    }
    Some(())
}
