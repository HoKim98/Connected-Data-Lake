//! Linear projections from borrowed encoded checkpoint weights.

use super::{
    consts::*,
    weights::{Encoding, Weights},
};

// Share the loop while keeping array lengths visible in the static path.
// An array-to-slice forwarding wrapper triggers a nightly MIR const-eval ICE.
macro_rules! projection {
    ($weight:ident, $input:ident, $bias:ident, $output:ident, $BLOCK:ident) => {{
        if $BLOCK == ZERO
            || $weight.len() != $input.len().checked_mul($output.len())?
            || $bias.is_some_and(|bias| bias.len() != $output.len())
        {
            return None;
        }
        if let Some(routed) = super::kernel::project(
            $weight,
            &$input[..],
            $bias.map(|bias| &bias[..]),
            &mut $output[..],
        ) {
            return routed;
        }
        let mut decoded = [F32_ZERO; $BLOCK];
        for (row, result) in $output.iter_mut().enumerate() {
            let mut sum = F32_ZERO;
            let mut column = ZERO;
            while column < $input.len() {
                let count = $BLOCK.min($input.len() - column);
                $weight.decode_range(
                    row * $input.len() + column,
                    &mut decoded[..count],
                )?;
                for (weight, input) in
                    decoded[..count].iter().zip(&$input[column..column + count])
                {
                    sum += *weight * *input;
                }
                column += count;
            }
            *result = sum + $bias.map_or(F32_ZERO, |bias| bias[row]);
        }
        Some(())
    }};
}

/// Computes `output = weight * input + bias` in exported output-major order.
/// An encoding with an operator-row code projects through the `Gemm` row.
/// Only `BLOCK` decoded scalars are held at once, regardless of matrix size.
/// Choosing a multiple of the encoding's block length enables bulk decoding.
/// Shape errors leave output unchanged; custom decoding failures may leave
/// earlier rows written. `None` means there is no bias.
pub fn project<
    const INPUT: usize,
    const OUTPUT: usize,
    const BLOCK: usize,
    E: Encoding,
>(
    weight: &Weights<'_, E>,
    input: &[f32; INPUT],
    bias: Option<&[f32; OUTPUT]>,
    output: &mut [f32; OUTPUT],
) -> Option<()> {
    projection!(weight, input, bias, output, BLOCK)
}

/// Runtime dimensions with a const decoding workspace. Bias, when present,
/// must have one element per output row. All shape checks precede writes.
pub fn project_dynamic<const BLOCK: usize, E: Encoding>(
    weight: &Weights<'_, E>,
    input: &[f32],
    bias: Option<&[f32]>,
    output: &mut [f32],
) -> Option<()> {
    projection!(weight, input, bias, output, BLOCK)
}
