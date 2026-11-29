//! The seeded SwiGLU classifier and cached grouped-query attention
//! workloads over generated weights, and the layers the grid network works
//! share with them: the products through the matrix set, the exponential and
//! the softmax through the math set.

use alloc::{vec, vec::Vec};

use wasm_direct_core::math::{
    math::{Elementary, Tolerance},
    matrix::{Axpy, Dots},
};

use crate::{
    consts::{
        BENCH_EDGE, F32_ONE, F32_ZERO, HYPERCUBE_RANK, MATRIX_RANK, NN_CLASSES,
        NN_HIDDEN, NN_SCALE, NN_WIDTH, SEED_PERIOD, SWIGLU_PROJECTIONS,
        U32_ZERO,
    },
    kernels,
};

/// Answers the SiLU of `value`: `value / (1 + e^−value)`.
pub fn silu(value: f32) -> f32 {
    value / (F32_ONE + <f32 as Elementary<{ Tolerance::Exact }>>::exp(-value))
}

/// Answers the index of the largest of `values`, the first of equals.
pub fn argmax(values: &[f32]) -> Option<usize> {
    let mut best: Option<(usize, f32)> = None;
    for (index, &value) in values.iter().enumerate() {
        if best.is_none_or(|(_, top)| value > top) {
            best = Some((index, value));
        }
    }
    best.map(|(index, _)| index)
}

/// The keys and values of one token: `HEADS` heads of `WIDTH` elements, laid
/// out in order, so the tokens of a cache are one run of their elements.
#[derive(Copy, Clone, Debug)]
#[repr(C)]
pub struct Token<const HEADS: usize, const WIDTH: usize> {
    /// The key of each head.
    pub key: [[f32; WIDTH]; HEADS],
    /// The value of each head.
    pub value: [[f32; WIDTH]; HEADS],
}

/// The cached tokens of one sequence, at most `capacity` of them, and the
/// scores and weights of one attention over them.
#[derive(Clone, Debug)]
pub struct Cache<const HEADS: usize, const WIDTH: usize> {
    tokens: Vec<Token<HEADS, WIDTH>>,
    scores: Vec<f32>,
    weights: Vec<f32>,
}

impl<const HEADS: usize, const WIDTH: usize> Cache<HEADS, WIDTH> {
    /// An empty cache of room for `capacity` tokens.
    pub fn new(capacity: usize) -> Self {
        Self {
            tokens: Vec::with_capacity(capacity),
            scores: vec![F32_ZERO; capacity],
            weights: vec![F32_ZERO; capacity],
        }
    }

    /// Answers the cached tokens.
    pub fn len(&self) -> usize {
        self.tokens.len()
    }

    /// Answers whether the cache holds no token.
    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    /// Keeps the first `kept` tokens.
    pub fn truncate(&mut self, kept: usize) -> Option<()> {
        (kept <= self.tokens.len()).then(|| self.tokens.truncate(kept))
    }

    /// Caches `token`, while the cache has room for it.
    pub fn push(&mut self, token: Token<HEADS, WIDTH>) -> Option<()> {
        (self.tokens.len() < self.scores.len()).then(|| self.tokens.push(token))
    }

    /// Writes into `output` the attention of each query head over the cached
    /// tokens: query head `q` reads key and value head `q · HEADS / QUERIES`,
    /// its scores `scale · (q · k)` through the dot products of many rows of
    /// the matrix set, their softmax through the math set and the sum of the
    /// values each weight scales through the scaled sums of many rows of the
    /// matrix set, the values read in place from the tokens as one run, the
    /// rows written in the caller's frame, no array answered by value.
    pub fn attend<const QUERIES: usize>(
        &mut self,
        query: &[[f32; WIDTH]; QUERIES],
        scale: f32,
        output: &mut [[f32; WIDTH]; QUERIES],
    ) -> Option<()> {
        let count = self.tokens.len();
        let scores = self.scores.get_mut(..count)?;
        let weights = self.weights.get_mut(..count)?;
        output.iter_mut().for_each(|row| row.fill(F32_ZERO));
        // SAFETY: a token holds binary32 arrays alone in C order, so the
        // tokens are one run of their elements.
        let run: &[f32] = unsafe {
            ::core::slice::from_raw_parts(
                self.tokens.as_ptr().cast(),
                count * 2 * HEADS * WIDTH,
            )
        };
        for (index, (head, row)) in query.iter().zip(output).enumerate() {
            let shared = index * HEADS / QUERIES;
            let keys = run.get(shared * WIDTH..)?;
            <f32 as Dots>::dots(head, keys, 2 * HEADS * WIDTH, scores);
            for score in scores.iter_mut() {
                *score *= scale;
            }
            <f32 as Elementary<{ Tolerance::Exact }>>::softmax(weights, scores);
            let values = run.get((HEADS + shared) * WIDTH..)?;
            <f32 as Axpy>::axpys(weights, values, 2 * HEADS * WIDTH, row);
        }
        Some(())
    }
}

/// Writes the residual SwiGLU block of `input`, `width` wide and `hidden`
/// deep, into `residual`: `silu(input · gate) * (input · up)`, its product
/// with `down`, plus `input`.
#[expect(clippy::too_many_arguments, reason = "one argument per weight")]
pub fn swiglu(
    [rows, width, hidden]: [usize; 3],
    gate: &[f32],
    up: &[f32],
    down: &[f32],
    input: &[f32],
    gated: &mut [f32],
    expanded: &mut [f32],
    residual: &mut [f32],
) {
    kernels::matmul([rows, width, hidden], input, gate, gated);
    kernels::matmul([rows, width, hidden], input, up, expanded);
    for (value, &up) in gated.iter_mut().zip(&*expanded) {
        *value = silu(*value) * up;
    }
    kernels::matmul([rows, hidden, width], gated, down, residual);
    for (value, &x) in residual.iter_mut().zip(input) {
        *value += x;
    }
}

/// Answers `index` as a float; every index here stays below 2^16.
fn level(index: usize) -> f32 {
    u16::try_from(index).map_or(f32::MAX, f32::from)
}

/// Answers the offset `seed` shifts a generated input by.
fn offset(seed: u32) -> usize {
    usize::try_from(seed % SEED_PERIOD).unwrap_or_default()
}

/// The class the residual SwiGLU classifier answers over generated weights
/// for the input of one seed.
pub fn seeded_swiglu(seed: u32) -> u32 {
    let projection = NN_WIDTH * NN_HIDDEN;
    let weights: Vec<f32> = (0..projection * SWIGLU_PROJECTIONS
        + NN_WIDTH * NN_CLASSES)
        .map(|index| level(index % NN_CLASSES) * NN_SCALE - NN_SCALE)
        .collect();
    let shift = offset(seed);
    let input: [f32; NN_WIDTH] =
        core::array::from_fn(|index| level(index + shift) * NN_SCALE);
    let (gate, rest) = weights.split_at(projection);
    let (up, rest) = rest.split_at(projection);
    let (down, head) = rest.split_at(projection);
    let mut gated = [F32_ZERO; NN_HIDDEN];
    let mut expanded = [F32_ZERO; NN_HIDDEN];
    let mut residual = [F32_ZERO; NN_WIDTH];
    swiglu(
        [1, NN_WIDTH, NN_HIDDEN],
        gate,
        up,
        down,
        &input,
        &mut gated,
        &mut expanded,
        &mut residual,
    );
    let mut logits = [F32_ZERO; NN_CLASSES];
    kernels::matmul([1, NN_WIDTH, NN_CLASSES], &residual, head, &mut logits);
    argmax(&logits)
        .and_then(|class| u32::try_from(class).ok())
        .unwrap_or(U32_ZERO)
}

/// The bits of the output sum of one cached grouped-query attention decode
/// step over 32 cached tokens, its query scaled by one seed.
pub fn seeded_attention(seed: u32) -> u32 {
    let token = Token::<MATRIX_RANK, BENCH_EDGE> {
        key: [[NN_SCALE; BENCH_EDGE]; MATRIX_RANK],
        value: [[F32_ONE; BENCH_EDGE]; MATRIX_RANK],
    };
    let mut cache = Cache::new(NN_HIDDEN);
    for _ in 0..NN_HIDDEN {
        if cache.push(token).is_none() {
            return U32_ZERO;
        }
    }
    let query =
        [[NN_SCALE * level(offset(seed) + 1); BENCH_EDGE]; HYPERCUBE_RANK];
    let mut attended = [[F32_ZERO; BENCH_EDGE]; HYPERCUBE_RANK];
    cache
        .attend(&query, NN_SCALE, &mut attended)
        .map(|()| {
            attended
                .iter()
                .flatten()
                .fold(F32_ZERO, |sum, value| sum + value)
                .to_bits()
        })
        .unwrap_or(U32_ZERO)
}
