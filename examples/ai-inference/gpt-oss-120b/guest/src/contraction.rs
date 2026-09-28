//! Borrowed checkpoint matrix products in source accumulation order.

use alloc::vec;
use wasm_direct_core::math::{
    quantized::Mxfp4Planes,
    weights::{Encoding, Weights},
};

use crate::config::WIDTH;

pub trait MatrixWeights {
    fn len(&self) -> usize;
    fn get(&self, index: usize) -> Option<f32>;
    fn decode_range(&self, start: usize, output: &mut [f32]) -> Option<()>;
}

impl<E: Encoding> MatrixWeights for Weights<'_, E> {
    fn len(&self) -> usize {
        Weights::len(self)
    }

    fn get(&self, index: usize) -> Option<f32> {
        Weights::get(self, index)
    }

    fn decode_range(&self, start: usize, output: &mut [f32]) -> Option<()> {
        Weights::decode_range(self, start, output)
    }
}

impl MatrixWeights for Mxfp4Planes<'_> {
    fn len(&self) -> usize {
        Mxfp4Planes::len(self)
    }

    fn get(&self, index: usize) -> Option<f32> {
        Mxfp4Planes::get(self, index)
    }

    fn decode_range(&self, start: usize, output: &mut [f32]) -> Option<()> {
        Mxfp4Planes::decode_range(self, start, output)
    }
}

/// One parity of the published expert's interleaved gate/up rows.
#[derive(Clone, Copy, Debug)]
pub struct InterleavedMxfp4<'a> {
    both: Mxfp4Planes<'a>,
    rows: usize,
    columns: usize,
    parity: usize,
}

impl<'a> InterleavedMxfp4<'a> {
    pub fn new(
        both: Mxfp4Planes<'a>,
        rows: usize,
        columns: usize,
        parity: usize,
    ) -> Option<Self> {
        if parity > 1
            || columns == 0
            || columns % 32 != 0
            || rows.checked_mul(2)?.checked_mul(columns)? != both.len()
        {
            return None;
        }
        Some(Self { both, rows, columns, parity })
    }

    pub const fn len(&self) -> usize {
        self.rows * self.columns
    }
}

impl MatrixWeights for InterleavedMxfp4<'_> {
    fn len(&self) -> usize {
        self.len()
    }

    fn get(&self, index: usize) -> Option<f32> {
        if index >= self.len() {
            return None;
        }
        let row = index / self.columns;
        let column = index % self.columns;
        self.both.get((row * 2 + self.parity) * self.columns + column)
    }

    fn decode_range(&self, start: usize, output: &mut [f32]) -> Option<()> {
        let end = start.checked_add(output.len())?;
        if end > self.len() {
            return None;
        }
        for (offset, value) in output.iter_mut().enumerate() {
            let index = start + offset;
            let row = index / self.columns;
            let column = index % self.columns;
            *value = self.both.get((row * 2 + self.parity) * self.columns + column)?;
        }
        Some(())
    }
}

pub const BLOCK: usize = 32768;

/// Accumulate a row-major matrix product in column order.
pub fn contract(weights: &[f32], inputs: &[f32], sums: &mut [f32]) -> Option<()> {
    let columns = inputs.len();
    if weights.len() != sums.len().checked_mul(columns)? {
        return None;
    }
    for (row, sum) in sums.iter_mut().enumerate() {
        for column in 0..columns {
            *sum += weights[row * columns + column] * inputs[column];
        }
    }
    Some(())
}

pub fn contracted(weights: &[f32], inputs: &[f32], sums: &mut [f32]) -> Option<()> {
    contract(weights, inputs, sums)
}

/// Project a resident tensor into caller-owned output storage.
pub fn project_into<W: MatrixWeights + ?Sized>(
    weight: &W,
    input: &[f32],
    bias: Option<&[f32]>,
    output: &mut [f32],
) -> Option<()> {
    if weight.len() != output.len().checked_mul(input.len())?
        || bias.is_some_and(|values| values.len() != output.len())
    {
        return None;
    }
    for (row, result) in output.iter_mut().enumerate() {
        let mut sum = 0.0_f32;
        for (column, value) in input.iter().enumerate() {
            sum += weight.get(row * input.len() + column)? * *value;
        }
        *result = sum + bias.map_or(0.0, |values| values[row]);
    }
    Some(())
}

pub fn project_head_window(
    bytes: &[u8],
    input: &[f32; WIDTH],
    output: &mut [f32],
) -> Option<()> {
    if bytes.len() != output.len().checked_mul(WIDTH)?.checked_mul(2)? {
        return None;
    }
    let weights = Weights::new(bytes, wasm_direct_core::math::weights::BFloat16)?;
    project(&weights, input, None, output)
}

/// Decode bounded rows and compute output = weight * input + bias.
pub fn project<W: MatrixWeights + ?Sized>(
    weight: &W,
    input: &[f32],
    bias: Option<&[f32]>,
    output: &mut [f32],
) -> Option<()> {
    let columns = input.len();
    let rows = output.len();
    if weight.len() != columns.checked_mul(rows)?
        || bias.is_some_and(|values| values.len() != rows)
    {
        return None;
    }
    output.fill(0.0);
    let held = if columns == 0 {
        rows
    } else {
        (BLOCK / columns).min(128).min(rows)
    };
    let span = if held == 0 { BLOCK } else { held * columns };
    let mut decoded = vec![0.0; span];
    let mut row = 0;
    while row < rows {
        if held == 0 {
            let mut column = 0;
            while column < columns {
                let count = BLOCK.min(columns - column);
                weight.decode_range(row * columns + column, &mut decoded[..count])?;
                contract(
                    &decoded[..count],
                    &input[column..column + count],
                    &mut output[row..row + 1],
                )?;
                column += count;
            }
            row += 1;
        } else {
            let taken = held.min(rows - row);
            let tile = taken * columns;
            weight.decode_range(row * columns, &mut decoded[..tile])?;
            contract(&decoded[..tile], input, &mut output[row..row + taken])?;
            row += taken;
        }
    }
    if let Some(bias) = bias {
        for (slot, value) in output.iter_mut().zip(bias) {
            *slot += *value;
        }
    }
    Some(())
}
