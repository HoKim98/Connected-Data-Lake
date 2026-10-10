//! The seeded SwiGLU classifier and cached grouped-query attention
//! workloads over generated weights.

use alloc::vec::Vec;

use wasm_direct_core::math::{
    attention::{KeyValue, KvCache},
    consts::{
        BENCH_EDGE, F32_ONE, F32_ZERO, HYPERCUBE_RANK, MATRIX_RANK, NN_CLASSES,
        NN_HIDDEN, NN_SCALE, NN_WIDTH, ONE, TILE_EDGE, U32_ZERO, ZERO,
    },
    neural::{SwiGlu, classify, silu},
    sampling::argmax,
    tensor::Tensor,
};

use crate::{
    consts::{SEED_PERIOD, SWIGLU_PROJECTIONS},
    elementary,
};

/// Answers `index` as a float; every index here stays below 2^16.
fn level(index: usize) -> f32 {
    u16::try_from(index).map_or(f32::MAX, f32::from)
}

/// Answers the offset `seed` shifts a generated input by.
fn offset(seed: u32) -> usize {
    usize::try_from(seed % SEED_PERIOD).unwrap_or(ZERO)
}

/// The class the residual SwiGLU classifier answers over generated weights
/// for the input of one seed.
pub fn seeded_swiglu(seed: u32) -> u32 {
    let projection = NN_WIDTH * NN_HIDDEN;
    let weights: Vec<f32> = (ZERO..projection * SWIGLU_PROJECTIONS
        + NN_WIDTH * NN_CLASSES)
        .map(|index| level(index % NN_CLASSES) * NN_SCALE - NN_SCALE)
        .collect();
    let shift = offset(seed);
    let input: [f32; NN_WIDTH] =
        core::array::from_fn(|index| level(index + shift) * NN_SCALE);
    let (gate, rest) = weights.split_at(projection);
    let (up, rest) = rest.split_at(projection);
    let (down, head) = rest.split_at(projection);
    let (Some(gate), Some(up), Some(down)) = (
        Tensor::new(gate, &[NN_WIDTH, NN_HIDDEN]),
        Tensor::new(up, &[NN_WIDTH, NN_HIDDEN]),
        Tensor::new(down, &[NN_HIDDEN, NN_WIDTH]),
    ) else {
        return U32_ZERO;
    };
    let layer = SwiGlu::<NN_WIDTH, NN_HIDDEN> { gate, up, down };
    classify::<NN_WIDTH, NN_HIDDEN, NN_CLASSES, TILE_EDGE>(
        &layer,
        head,
        &input,
        |value| silu(value, elementary::exp),
    )
    .and_then(|logits| argmax(&logits))
    .and_then(|class| u32::try_from(class).ok())
    .unwrap_or(U32_ZERO)
}

/// The bits of the output sum of one cached grouped-query attention decode
/// step over 32 cached tokens, its query scaled by one seed.
pub fn seeded_attention(seed: u32) -> u32 {
    let token = KeyValue::<MATRIX_RANK, BENCH_EDGE> {
        key: [[NN_SCALE; BENCH_EDGE]; MATRIX_RANK],
        value: [[F32_ONE; BENCH_EDGE]; MATRIX_RANK],
    };
    let mut cache = KvCache::new([token; NN_HIDDEN]);
    for _ in ZERO..NN_HIDDEN {
        if cache.push(token).is_none() {
            return U32_ZERO;
        }
    }
    let query =
        [[NN_SCALE * level(offset(seed) + ONE); BENCH_EDGE]; HYPERCUBE_RANK];
    cache
        .attend(&query, NN_SCALE, elementary::exp)
        .map(|attended| {
            attended
                .iter()
                .flatten()
                .fold(F32_ZERO, |sum, value| sum + value)
                .to_bits()
        })
        .unwrap_or(U32_ZERO)
}
