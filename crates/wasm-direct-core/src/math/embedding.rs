//! Borrowed embedding tables with static or runtime vocabulary dimensions.

use core::marker::PhantomData;

use super::{
    consts::*,
    linear,
    shape::{Dynamic, Matrix, Shape, Static},
    weights::{Encoding, Weights},
};

/// A statically sized vocabulary using the same implementation as runtime
/// tables.
pub type Vocabulary<'a, const TOKENS: usize, const WIDTH: usize, E> =
    Embedding<'a, E, Matrix<Static<TOKENS>, Static<WIDTH>>>;

/// A row-major `[tokens, width]` table. The same borrowed weights can project
/// decoder output to vocabulary logits, implementing tied embedding weights.
pub struct Embedding<'a, E, S = Dynamic<MATRIX_RANK>> {
    weights: &'a Weights<'a, E>,
    dimensions: [usize; MATRIX_RANK],
    shape: PhantomData<S>,
}

impl<'a, E: Encoding, S: Shape<MATRIX_RANK>> Embedding<'a, E, S> {
    pub fn new(
        weights: &'a Weights<'a, E>,
        dimensions: [usize; MATRIX_RANK],
    ) -> Option<Self> {
        if !S::matches(&dimensions)
            || dimensions[ZERO].checked_mul(dimensions[ONE])? != weights.len()
        {
            return None;
        }
        Some(Self {
            weights,
            dimensions,
            shape: PhantomData,
        })
    }

    pub fn dimensions(&self) -> &[usize; MATRIX_RANK] {
        &self.dimensions
    }

    /// Reads only the selected row. Invalid token IDs and output shapes leave
    /// output untouched. Custom decoder failures can partially write a row.
    pub fn lookup(&self, token: usize, output: &mut [f32]) -> Option<()> {
        if token >= self.dimensions[ZERO]
            || output.len() != self.dimensions[ONE]
        {
            return None;
        }
        self.weights
            .decode_range(token * self.dimensions[ONE], output)
    }

    /// Computes logits with this table as an output-major projection matrix.
    /// `None` supplies no output bias; decoding uses only `BLOCK` local
    /// scalars.
    pub fn project<const BLOCK: usize>(
        &self,
        input: &[f32],
        bias: Option<&[f32]>,
        logits: &mut [f32],
    ) -> Option<()> {
        if input.len() != self.dimensions[ONE]
            || logits.len() != self.dimensions[ZERO]
        {
            return None;
        }
        linear::project_dynamic::<BLOCK, E>(self.weights, input, bias, logits)
    }
}
