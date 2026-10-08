//! A dtype, shape and borrowed byte range common to checkpoint importers.

use wasm_direct_core::math::{
    consts::{ONE, ZERO},
    tensor::Tensor,
    weights::{Encoding, Weights},
};

/// Encoded tensor bytes with their checked shape.
#[derive(Debug)]
pub struct Payload<'a, const RANK: usize, E> {
    dimensions: [usize; RANK],
    weights: Weights<'a, E>,
}

impl<'a, const RANK: usize, E: Encoding> Payload<'a, RANK, E> {
    /// Pairs encoded bytes with a shape whose scalar count matches them.
    pub fn new(
        bytes: &'a [u8],
        dimensions: [usize; RANK],
        encoding: E,
    ) -> Option<Self> {
        let count = if dimensions.contains(&ZERO) {
            ZERO
        } else {
            dimensions
                .iter()
                .try_fold(ONE, |size, &axis| size.checked_mul(axis))?
        };
        let weights = Weights::new(bytes, encoding)?;
        if count != weights.len() {
            return None;
        }
        Some(Self {
            dimensions,
            weights,
        })
    }

    /// The row-major shape.
    pub fn dimensions(&self) -> &[usize; RANK] {
        &self.dimensions
    }

    /// The encoded weights.
    pub fn weights(&self) -> &Weights<'a, E> {
        &self.weights
    }

    /// Decodes into caller-owned storage and returns its checked tensor view.
    /// A custom encoding may fail after earlier elements have been written.
    pub fn decode_into<'b>(
        &self,
        output: &'b mut [f32],
    ) -> Option<Tensor<RANK, f32, &'b mut [f32]>> {
        if output.len() != self.weights.len() {
            return None;
        }
        ::wasm_direct_core::tracing::debug!(
            rank = RANK,
            elements = output.len(),
            "decoding tensor payload"
        );
        self.weights.decode_into(output)?;
        Tensor::new(output, &self.dimensions)
    }
}
