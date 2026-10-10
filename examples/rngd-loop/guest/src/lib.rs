//! Bounded BF16 matrix windows as plain Rust works.
//!
//! Every work builds its window at run time, multiplies it through
//! [`bf16_matvec`] and answers the bits of the output sum, so the compiler
//! keeps each workload whole and placement chooses the machine it runs on.

#![feature(type_alias_impl_trait)]
#![no_std]

mod consts;

use wasm_direct_core::{export, result::Result};

use self::consts::{
    BASE_WEIGHT, LARGE, NEGATIVE_LARGE, ONE, REDUCTION_PLACEMENTS, SIGN,
};

/// The value one BF16 word holds.
fn widen(bits: u16) -> f32 {
    f32::from_bits(u32::from(bits) << 16)
}

/// Row-major BF16 matrix-vector product: each output row is the dot product of
/// its weight row and the input, summed in column order.
pub fn bf16_matvec(input: &[u16], weights: &[u16], output: &mut [f32]) {
    for (row, sum) in weights.chunks_exact(input.len()).zip(output) {
        *sum =
            row.iter()
                .zip(input)
                .fold(0.0, |sum, (&weight, &activation)| {
                    sum + widen(weight) * widen(activation)
                });
    }
}

/// The bits of the sum of a window's output rows.
fn output_bits(output: &[f32]) -> u32 {
    output.iter().sum::<f32>().to_bits()
}

/// One small step above a base word: `value` modulo `span`.
fn step(value: usize, span: usize) -> u16 {
    u16::try_from(value % span).unwrap_or_default()
}

/// Multiplies one generated `ROWS` x `COLUMNS` window and answers the bits of
/// its output sum.
fn window<const ROWS: usize, const COLUMNS: usize>() -> u32 {
    let input: [u16; COLUMNS] =
        core::array::from_fn(|column| ONE + step(column * 7, 32));
    let weights: [[u16; COLUMNS]; ROWS] = core::array::from_fn(|row| {
        core::array::from_fn(|column| {
            let bits = BASE_WEIGHT + step(row * 73 + column * 19, 256);
            if (row + column) % 3 == 0 {
                bits | SIGN
            } else {
                bits
            }
        })
    });
    let mut output = [0.0_f32; ROWS];
    bf16_matvec(&input, weights.as_flattened(), &mut output);
    output_bits(&output)
}

/// Multiplies one 16-row reduction window of `COLUMNS` columns whose rows
/// cancel two large terms around two ones, the term `first` names leading,
/// with `lead` before the cancelling block, and answers the bits of its
/// output sum.
fn reduction<const COLUMNS: usize>(first: u16, lead: Option<u16>) -> u32 {
    let input = [ONE; COLUMNS];
    let second = if first == LARGE {
        NEGATIVE_LARGE
    } else {
        LARGE
    };
    let offset = COLUMNS - 16;
    let weights: [[u16; COLUMNS]; 16] = core::array::from_fn(|row| {
        let mut values = [0_u16; COLUMNS];
        if let Some(lead) = lead {
            values[0] = lead;
        }
        let [big, one, cancel, other_one] = REDUCTION_PLACEMENTS[row];
        values[offset + big] = first;
        values[offset + one] = ONE;
        values[offset + cancel] = second;
        values[offset + other_one] = ONE;
        values
    });
    let mut output = [0.0_f32; 16];
    bf16_matvec(&input, weights.as_flattened(), &mut output);
    output_bits(&output)
}

/// Runs one 16 x 32 window.
#[export(namespace = "bf16", name = "window-16x32")]
pub async fn window_16x32() -> Result<u32> {
    Ok(window::<16, 32>())
}

/// Runs one 128 x 32 window.
#[export(namespace = "bf16", name = "window-128x32")]
pub async fn window_128x32() -> Result<u32> {
    Ok(window::<128, 32>())
}

/// Runs one 128 x 256 window.
#[export(namespace = "bf16", name = "window-128x256")]
pub async fn window_128x256() -> Result<u32> {
    Ok(window::<128, 256>())
}

/// Runs one 128 x 4096 window.
#[export(namespace = "bf16", name = "window-128x4096")]
pub async fn window_128x4096() -> Result<u32> {
    Ok(window::<128, 4096>())
}

/// Runs one 512 x 32 window.
#[export(namespace = "bf16", name = "window-512x32")]
pub async fn window_512x32() -> Result<u32> {
    Ok(window::<512, 32>())
}

/// Runs two 512 x 896 windows and answers the wrapping sum of their bits.
#[export(namespace = "bf16", name = "window-512x896")]
pub async fn window_512x896() -> Result<u32> {
    Ok(window::<512, 896>().wrapping_add(window::<512, 896>()))
}

/// Runs one 16 x 16 window whose rows cancel two large terms around
/// two ones, the large positive term first.
#[export(namespace = "bf16", name = "reduction-16x16")]
pub async fn reduction_16x16() -> Result<u32> {
    Ok(reduction::<16>(LARGE, None))
}

/// Runs one 16 x 16 window whose rows cancel two large terms around
/// two ones, the large negative term first.
#[export(namespace = "bf16", name = "reduction-mirror-16x16")]
pub async fn reduction_mirror_16x16() -> Result<u32> {
    Ok(reduction::<16>(NEGATIVE_LARGE, None))
}

/// Runs one 16 x 32 window: a large leading term, then the cancelling
/// rows of the 16 x 16 reduction.
#[export(namespace = "bf16", name = "reduction-16x32")]
pub async fn reduction_16x32() -> Result<u32> {
    Ok(reduction::<32>(LARGE, Some(LARGE)))
}
