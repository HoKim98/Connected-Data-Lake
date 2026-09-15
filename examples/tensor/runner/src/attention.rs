//! Cached grouped-query benchmark and dense-oracle checks.
#![no_std]
#![cfg_attr(test, feature(core_intrinsics))]
#![cfg_attr(
    test,
    expect(internal_features, reason = "independent test exponential")
)]
#[cfg(test)]
extern crate alloc;
#[cfg(test)]
use alloc::vec::Vec;
pub use wasm_direct_core::math;

#[cfg(test)]
fn exp(x: f32) -> f32 {
    core::intrinsics::expf32(x)
}

use math::{
    attention::{KeyValue, KvCache},
    consts::*,
};

#[test]
fn every_cached_prefix_matches_dense_grouped_attention() {
    let empty = KeyValue::<MATRIX_RANK, HYPERCUBE_RANK> {
        key: [[F32_ZERO; HYPERCUBE_RANK]; MATRIX_RANK],
        value: [[F32_ZERO; HYPERCUBE_RANK]; MATRIX_RANK],
    };
    let mut cache = KvCache::new([empty; BENCH_EDGE]);
    let query = core::array::from_fn::<_, HYPERCUBE_RANK, _>(|head| {
        core::array::from_fn::<_, HYPERCUBE_RANK, _>(|dim| {
            (head + dim + ONE) as f32 * NN_SCALE
        })
    });
    for position in ZERO..BENCH_EDGE {
        let token = KeyValue {
            key: core::array::from_fn(|head| {
                core::array::from_fn(|dim| {
                    (position + head + dim + ONE) as f32 * NN_SCALE
                })
            }),
            value: core::array::from_fn(|head| {
                core::array::from_fn(|dim| {
                    (position * (head + ONE) + dim) as f32 - NN_SCALE
                })
            }),
        };
        assert_eq!(cache.push(token), Some(position));
        let actual = cache.attend(&query, NN_SCALE, exp).unwrap();
        for head in ZERO..HYPERCUBE_RANK {
            let kv = head / MATRIX_RANK;
            let scores: Vec<f64> = cache
                .tokens()
                .iter()
                .map(|token| {
                    query[head]
                        .iter()
                        .zip(token.key[kv])
                        .map(|(&q, k)| f64::from(q) * f64::from(k))
                        .sum::<f64>()
                        * f64::from(NN_SCALE)
                })
                .collect();
            let maximum = scores.iter().copied().reduce(f64::max).unwrap();
            let weights: Vec<_> = scores
                .iter()
                .map(|score| core::intrinsics::expf64(score - maximum))
                .collect();
            let sum: f64 = weights.iter().sum();
            for dim in ZERO..HYPERCUBE_RANK {
                let expected: f64 = cache
                    .tokens()
                    .iter()
                    .zip(&weights)
                    .map(|(token, weight)| {
                        weight * f64::from(token.value[kv][dim]) / sum
                    })
                    .sum();
                assert!(
                    (f64::from(actual[head][dim]) - expected).abs()
                        < f64::from(NN_TOLERANCE)
                );
            }
        }
    }
    let saved = cache.tokens().to_vec();
    assert!(cache.push(empty).is_none());
    assert_eq!(cache.len(), BENCH_EDGE);
    for (a, b) in cache.tokens().iter().zip(saved) {
        assert_eq!(a.key, b.key);
        assert_eq!(a.value, b.value);
    }
    cache.clear();
    assert!(cache.is_empty());
    assert!(cache.attend(&query, F32_ONE, exp).is_none());
    assert_eq!(cache.push(empty), Some(ZERO));
    assert_eq!(
        cache.attend(&query, F32_ONE, exp),
        Some([[F32_ZERO; HYPERCUBE_RANK]; HYPERCUBE_RANK])
    );
}

#[test]
fn borrowed_capacity_group_mapping_and_extreme_scores() {
    let token = KeyValue {
        key: [[F32_ZERO]; MATRIX_RANK],
        value: [[F32_ONE], [-F32_ONE]],
    };
    let mut backing = [token; MATRIX_RANK];
    let mut cache = KvCache::new(backing.as_mut_slice());
    cache.push(token).unwrap();
    let query = [[F32_ONE]; HYPERCUBE_RANK];
    assert_eq!(
        cache.attend(&query, F32_ONE, exp),
        Some([[F32_ONE], [F32_ONE], [-F32_ONE], [-F32_ONE]])
    );
    let mut extreme = token;
    extreme.key = [[NN_HIDDEN as f32 * NN_HIDDEN as f32]; MATRIX_RANK];
    extreme.value = [[NN_SCALE]; MATRIX_RANK];
    cache.push(extreme).unwrap();
    assert_eq!(
        cache.attend(&query, F32_ONE, exp),
        Some([[NN_SCALE]; HYPERCUBE_RANK])
    );
    assert!(
        cache
            .attend(&[[F32_ONE]; CUBE_RANK], F32_ONE, exp)
            .is_none()
    );
    assert!(cache.attend(&query, -F32_ONE, exp).is_none());
    assert!(cache.attend(&query, F32_ONE, |_| f32::NAN).is_none());
}

#[test]
fn rewinding_speculative_tokens_preserves_the_committed_prefix() {
    let first = KeyValue {
        key: [[F32_ONE; ONE]; ONE],
        value: [[NN_SCALE; ONE]; ONE],
    };
    let second = KeyValue {
        key: first.key,
        value: [[-F32_ONE; ONE]; ONE],
    };
    let mut cache = KvCache::new([first; MATRIX_RANK]);
    cache.push(first).unwrap();
    let query = [[F32_ONE; ONE]; ONE];
    let committed = cache.attend(&query, F32_ONE, exp).unwrap();
    cache.push(second).unwrap();
    assert_ne!(cache.attend(&query, F32_ONE, exp).unwrap(), committed);
    assert!(cache.truncate(CUBE_RANK).is_none());
    assert_eq!(cache.len(), MATRIX_RANK);
    cache.truncate(ONE).unwrap();
    assert_eq!(cache.attend(&query, F32_ONE, exp).unwrap(), committed);
    assert_eq!(cache.push(first), Some(ONE));
    assert_eq!(cache.attend(&query, F32_ONE, exp).unwrap(), committed);
}

/// Executes the cached decode workload using the runtime's clock builtin.
pub async fn run(
    exp: impl Fn(f32) -> f32 + Copy,
) -> Result<i128, &'static str> {
    use core::hint::black_box;
    use wasm_direct_core::builtins::clock;
    let token = KeyValue::<MATRIX_RANK, BENCH_EDGE> {
        key: [[NN_SCALE; BENCH_EDGE]; MATRIX_RANK],
        value: [[F32_ONE; BENCH_EDGE]; MATRIX_RANK],
    };
    let mut cache = KvCache::new([token; NN_HIDDEN]);
    for _ in ZERO..NN_HIDDEN {
        cache.push(token).unwrap();
    }
    let query = [[NN_SCALE; BENCH_EDGE]; HYPERCUBE_RANK];
    let start = clock::wall_clock_now().await.map_err(|_| "clock failed")?;
    for _ in ZERO..BENCH_ITERATIONS {
        let result = cache
            .attend(black_box(&query), black_box(NN_SCALE), exp)
            .unwrap();
        black_box(result);
    }
    let end = clock::wall_clock_now().await.map_err(|_| "clock failed")?;
    let elapsed_nanoseconds = end
        .as_nanosecond()
        .checked_sub(start.as_nanosecond())
        .filter(|elapsed| *elapsed >= ZERO as i128)
        .ok_or("clock moved backwards")?;
    assert_eq!(
        cache.attend(&query, NN_SCALE, exp),
        Some([[F32_ONE; BENCH_EDGE]; HYPERCUBE_RANK])
    );
    #[cfg(feature = "tracing")]
    ::tracing::info!(
        iterations = BENCH_ITERATIONS,
        elapsed_nanoseconds,
        "cached GQA benchmark completed"
    );
    Ok(elapsed_nanoseconds)
}
