//! Independent scalar checks for composed decoder attention.
#![feature(specialization, core_intrinsics)]
#![expect(incomplete_features, reason = "tensor specialization")]
#![expect(internal_features, reason = "independent transcendental test policy")]
#[path = "../../../../crates/wasm-direct-core/src/math/mod.rs"]
pub mod math;
use math::{
    attention::{KeyValue, KvCache},
    decoder::{Attention, Math},
    weights::{Float32, Weights},
};

struct Native;
impl Math for Native {
    fn exp(&mut self, x: f32) -> f32 {
        core::intrinsics::expf32(x)
    }

    fn pow(&mut self, x: f32, y: f32) -> f32 {
        core::intrinsics::powf32(x, y)
    }

    fn sin_cos(&mut self, x: f32) -> (f32, f32) {
        (core::intrinsics::sinf32(x), core::intrinsics::cosf32(x))
    }

    fn sqrt(&mut self, x: f32) -> f32 {
        core::intrinsics::sqrtf32(x)
    }
}
fn bytes(values: &[f32]) -> Vec<u8> {
    values.iter().flat_map(|x| x.to_le_bytes()).collect()
}

#[test]
fn normalized_rotary_gqa_matches_full_prefix_oracle_and_rolls_back() {
    let identity = bytes(&[
        1., 0., 0., 0., 0., 1., 0., 0., 0., 0., 1., 0., 0., 0., 0., 1.,
    ]);
    let key = bytes(&[1., 0., 0., 0., 0., 1., 0., 0.]);
    let value = bytes(&[0., 0., 1., 0., 0., 0., 0., 1.]);
    let q = Weights::new(&identity, Float32).unwrap();
    let k = Weights::new(&key, Float32).unwrap();
    let v = Weights::new(&value, Float32).unwrap();
    let qnorm = [1.25f32, 0.75];
    let knorm = [0.5f32, 1.5];
    let mut layer = Attention::<4, 2, 1, 2, _> {
        query: &q,
        key: &k,
        value: &v,
        output: &q,
        query_norm: Some(&qnorm),
        key_norm: Some(&knorm),
    };
    let empty = KeyValue {
        key: [[0.; 2]; 1],
        value: [[0.; 2]; 1],
    };
    let mut cache = KvCache::new([empty; 4]);
    let inputs = [
        [0.25f32, -0.5, 0.75, 1.],
        [-1., 0.5, 0.25, -0.75],
        [0.5, 0.25, -1., 0.5],
    ];
    fn normalized_rotated(
        x: [f32; 2],
        norm: [f32; 2],
        position: usize,
    ) -> [f64; 2] {
        let denominator = core::intrinsics::sqrtf64(
            ((f64::from(x[0]) * f64::from(x[0]))
                + (f64::from(x[1]) * f64::from(x[1])))
                / 2.
                + f64::from(0.001f32),
        );
        let a = f64::from(x[0]) * f64::from(norm[0]) / denominator;
        let b = f64::from(x[1]) * f64::from(norm[1]) / denominator;
        let angle = position as f64;
        let (sin, cos) = (
            core::intrinsics::sinf64(angle),
            core::intrinsics::cosf64(angle),
        );
        [a * cos - b * sin, a * sin + b * cos]
    }
    for (position, input) in inputs.iter().enumerate() {
        let mut output = [99.; 4];
        layer
            .forward::<3, _, _>(
                input,
                &mut cache,
                &mut output,
                0.001,
                10000.,
                &mut Native,
            )
            .unwrap();
        assert_eq!(cache.len(), position + 1);
        for head in 0..2 {
            let query = normalized_rotated(
                [input[head * 2], input[head * 2 + 1]],
                qnorm,
                position,
            );
            let mut scores = Vec::new();
            for (i, previous) in inputs[..=position].iter().enumerate() {
                let key =
                    normalized_rotated([previous[0], previous[1]], knorm, i);
                scores.push(
                    (query[0] * key[0] + query[1] * key[1])
                        / core::intrinsics::sqrtf64(2.),
                );
            }
            let maximum =
                scores.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            let weights: Vec<_> = scores
                .iter()
                .map(|x| core::intrinsics::expf64(x - maximum))
                .collect();
            let total: f64 = weights.iter().sum();
            for lane in 0..2 {
                let expected: f64 = weights
                    .iter()
                    .zip(&inputs)
                    .map(|(w, x)| w * f64::from(x[lane + 2]) / total)
                    .sum();
                assert!(
                    (f64::from(output[head * 2 + lane]) - expected).abs()
                        < 2e-6
                );
            }
        }
    }
    let prefix = cache.tokens().to_vec();
    let bad = Weights::new(&[], Float32).unwrap();
    layer.output = &bad;
    let mut untouched = [99.; 4];
    assert!(
        layer
            .forward::<3, _, _>(
                &inputs[0],
                &mut cache,
                &mut untouched,
                0.001,
                10000.,
                &mut Native
            )
            .is_none()
    );
    assert_eq!(untouched, [99.; 4]);
    assert_eq!(cache.len(), 3);
    for (a, b) in cache.tokens().iter().zip(&prefix) {
        assert_eq!(a.key, b.key);
        assert_eq!(a.value, b.value);
    }
    layer.output = &q;
    layer
        .forward::<3, _, _>(
            &inputs[0],
            &mut cache,
            &mut untouched,
            0.001,
            10000.,
            &mut Native,
        )
        .unwrap();
    assert_eq!(cache.len(), 4);
    let previous = untouched;
    assert!(
        layer
            .forward::<3, _, _>(
                &inputs[0],
                &mut cache,
                &mut untouched,
                0.001,
                10000.,
                &mut Native
            )
            .is_none()
    );
    assert_eq!(untouched, previous);
    assert_eq!(cache.len(), 4);
}

#[test]
fn absent_norms_use_split_half_frequencies_without_normalizing_keys() {
    let identity = bytes(&[
        1., 0., 0., 0., 0., 1., 0., 0., 0., 0., 1., 0., 0., 0., 0., 1.,
    ]);
    let weights = Weights::new(&identity, Float32).unwrap();
    let layer = Attention::<4, 1, 1, 4, _> {
        query: &weights,
        key: &weights,
        value: &weights,
        output: &weights,
        query_norm: None,
        key_norm: None,
    };
    let empty = KeyValue {
        key: [[0.; 4]; 1],
        value: [[0.; 4]; 1],
    };
    let mut cache = KvCache::new([empty; 2]);
    let input = [1., 2., 3., 4.];
    let mut output = [0.; 4];
    for position in 0..2 {
        layer
            .forward::<2, _, _>(
                &input,
                &mut cache,
                &mut output,
                f32::NAN,
                16.,
                &mut Native,
            )
            .unwrap();
        let key = cache.tokens()[position].key[0];
        for lane in 0..2 {
            let angle = position as f64 * if lane == 0 { 1. } else { 0.25 };
            let (sin, cos) = (
                core::intrinsics::sinf64(angle),
                core::intrinsics::cosf64(angle),
            );
            let left = f64::from(input[lane]);
            let right = f64::from(input[lane + 2]);
            assert!(
                (f64::from(key[lane]) - (left * cos - right * sin)).abs()
                    < 1e-6
            );
            assert!(
                (f64::from(key[lane + 2]) - (left * sin + right * cos)).abs()
                    < 1e-6
            );
        }
    }
}

#[test]
fn complete_block_matches_scalar_residual_order_and_rewinds_late_failures() {
    use math::{block::Block, feedforward::SwiGlu};
    let identity_bytes = bytes(&[1., 0., 0., 1.]);
    let zero_bytes = bytes(&[0.; 4]);
    let gate_values = [0.5f32, 0.25, -0.25, 0.75];
    let up_values = [1.0f32, -0.5, 0.25, 0.5];
    let down_values = [0.125f32, 0.25, -0.5, 0.25];
    let gate_bytes = bytes(&gate_values);
    let up_bytes = bytes(&up_values);
    let down_bytes = bytes(&down_values);
    let bad_bytes = bytes(&[f32::NAN; 4]);
    let identity = Weights::new(&identity_bytes, Float32).unwrap();
    let zero = Weights::new(&zero_bytes, Float32).unwrap();
    let gate = Weights::new(&gate_bytes, Float32).unwrap();
    let up = Weights::new(&up_bytes, Float32).unwrap();
    let down = Weights::new(&down_bytes, Float32).unwrap();
    let bad = Weights::new(&bad_bytes, Float32).unwrap();
    let before = [1.25f32, 0.75];
    let after = [0.75f32, 1.25];
    let invalid_norm = [f32::NAN; 2];
    let mut block = Block::<2, 2, 1, 1, 2, _> {
        attention: Attention {
            query: &zero,
            key: &zero,
            value: &identity,
            output: &identity,
            query_norm: None,
            key_norm: None,
        },
        feedforward: SwiGlu::new(&gate, &up, &down).unwrap(),
        attention_norm: Some(&before),
        feedforward_norm: Some(&after),
    };
    let empty = KeyValue {
        key: [[0.; 2]; 1],
        value: [[0.; 2]; 1],
    };
    let mut cache = KvCache::new([empty; 4]);
    let inputs = [[0.5f32, -0.75], [-0.25, 1.0]];
    fn norm(input: [f64; 2], scale: [f32; 2]) -> [f64; 2] {
        let rms = core::intrinsics::sqrtf64(
            (input[0] * input[0] + input[1] * input[1]) / 2.
                + f64::from(0.001f32),
        );
        core::array::from_fn(|i| input[i] * f64::from(scale[i]) / rms)
    }
    let mut values = Vec::new();
    for input in inputs {
        values.push(norm(input.map(f64::from), before));
        // Zero Q/K scores give a uniform causal average, independently of RoPE.
        let residual: [f64; 2] = core::array::from_fn(|i| {
            f64::from(input[i])
                + values.iter().map(|x| x[i]).sum::<f64>() / values.len() as f64
        });
        let normalized = norm(residual, after);
        let mut hidden = [0.0; 2];
        for row in 0..2 {
            let g = (0..2)
                .map(|col| {
                    f64::from(gate_values[row * 2 + col]) * normalized[col]
                })
                .sum::<f64>();
            let u = (0..2)
                .map(|col| {
                    f64::from(up_values[row * 2 + col]) * normalized[col]
                })
                .sum::<f64>();
            hidden[row] = g / (1. + core::intrinsics::expf64(-g)) * u;
        }
        let expected: [f64; 2] = core::array::from_fn(|row| {
            residual[row]
                + (0..2)
                    .map(|col| {
                        f64::from(down_values[row * 2 + col]) * hidden[col]
                    })
                    .sum::<f64>()
        });
        let mut output = [99.; 2];
        block
            .forward::<3, _, _>(
                &input,
                &mut cache,
                &mut output,
                0.001,
                10000.,
                &mut Native,
            )
            .unwrap();
        for (actual, expected) in output.into_iter().zip(expected) {
            assert!((f64::from(actual) - expected).abs() < 2e-6);
        }
    }
    let prefix = cache.tokens().to_vec();
    let mut output = [99.; 2];
    block.feedforward_norm = Some(&invalid_norm);
    assert!(
        block
            .forward::<3, _, _>(
                &inputs[0],
                &mut cache,
                &mut output,
                0.001,
                10000.,
                &mut Native
            )
            .is_none()
    );
    assert_eq!(cache.len(), 2);
    assert_eq!(output, [99.; 2]);
    block.feedforward_norm = Some(&after);
    block.feedforward = SwiGlu::new(&gate, &up, &bad).unwrap();
    assert!(
        block
            .forward::<3, _, _>(
                &inputs[0],
                &mut cache,
                &mut output,
                0.001,
                10000.,
                &mut Native
            )
            .is_none()
    );
    assert_eq!(cache.len(), 2);
    assert_eq!(output, [99.; 2]);
    for (a, b) in cache.tokens().iter().zip(&prefix) {
        assert_eq!(a.key, b.key);
        assert_eq!(a.value, b.value);
    }
    block.feedforward = SwiGlu::new(&gate, &up, &down).unwrap();
    block
        .forward::<3, _, _>(
            &inputs[0],
            &mut cache,
            &mut output,
            0.001,
            10000.,
            &mut Native,
        )
        .unwrap();
    assert_eq!(cache.len(), 3);
}

#[test]
fn token_stack_rolls_back_every_layer_and_final_head_failures() {
    use math::{block::Block, feedforward::SwiGlu};
    let zero_bytes = bytes(&[0.; 4]);
    let zero = Weights::new(&zero_bytes, Float32).unwrap();
    let make = || Block::<2, 2, 1, 1, 2, _> {
        attention: Attention {
            query: &zero,
            key: &zero,
            value: &zero,
            output: &zero,
            query_norm: None,
            key_norm: None,
        },
        feedforward: SwiGlu::new(&zero, &zero, &zero).unwrap(),
        attention_norm: None,
        feedforward_norm: None,
    };
    let mut blocks = [make(), make()];
    let empty = KeyValue {
        key: [[0.; 2]; 1],
        value: [[0.; 2]; 1],
    };
    let mut caches = [KvCache::new([empty; 3]), KvCache::new([empty; 3])];
    let embedding_bytes = bytes(&[1., 2., -1., 0.5, 0.25, -0.75]);
    let embedding = Weights::new(&embedding_bytes, Float32).unwrap();
    let norm = [1., 0.5];
    let logits = Block::token::<3, 3, _, _, _, _>(
        &blocks,
        &embedding,
        &embedding,
        Some(&norm),
        1,
        &mut caches,
        0.001,
        10000.,
        &mut Native,
    )
    .unwrap();
    let denominator =
        core::intrinsics::sqrtf64(1.25 / 2. + f64::from(0.001f32));
    for (actual, row) in
        logits
            .into_iter()
            .zip([[1., 2.], [-1., 0.5], [0.25, -0.75]])
    {
        let expected = (-row[0] + 0.25 * row[1]) / denominator;
        assert!((f64::from(actual) - expected).abs() < 2e-6);
    }
    assert!(caches.iter().all(|cache| cache.len() == 1));
    let bad_bytes = bytes(&[f32::NAN; 6]);
    let bad_head = Weights::new(&bad_bytes, Float32).unwrap();
    assert!(
        Block::token::<3, 3, _, _, _, _>(
            &blocks,
            &embedding,
            &bad_head,
            Some(&norm),
            1,
            &mut caches,
            0.001,
            10000.,
            &mut Native
        )
        .is_none()
    );
    assert!(caches.iter().all(|cache| cache.len() == 1));
    let invalid_norm = [f32::NAN; 2];
    blocks[1].feedforward_norm = Some(&invalid_norm);
    let mut unchanged = [99.; 2];
    assert!(
        Block::forward_stack::<3, _, _>(
            &blocks,
            &[1., 2.],
            &mut caches,
            &mut unchanged,
            0.001,
            10000.,
            &mut Native
        )
        .is_none()
    );
    assert_eq!(unchanged, [99.; 2]);
    assert!(caches.iter().all(|cache| cache.len() == 1));
    blocks[1].feedforward_norm = None;
    Block::token::<3, 3, _, _, _, _>(
        &blocks,
        &embedding,
        &embedding,
        Some(&norm),
        1,
        &mut caches,
        0.001,
        10000.,
        &mut Native,
    )
    .unwrap();
    assert!(caches.iter().all(|cache| cache.len() == 2));
    caches[0].truncate(1).unwrap();
    assert!(
        Block::forward_stack::<3, _, _>(
            &blocks,
            &[1., 2.],
            &mut caches,
            &mut unchanged,
            0.001,
            10000.,
            &mut Native
        )
        .is_none()
    );
    assert_eq!(caches[0].len(), 1);
    assert_eq!(caches[1].len(), 2);
    assert_eq!(unchanged, [99.; 2]);
}

#[test]
fn greedy_selection_rejects_unordered_values_and_keeps_first_ties() {
    use math::sampling::argmax;
    assert_eq!(argmax::<f32>(&[]), None);
    assert_eq!(argmax(&[1.0, 3.0, 3.0, -1.0]), Some(1));
    assert_eq!(argmax(&[f32::NAN]), None);
    assert_eq!(argmax(&[1.0, f32::NAN]), None);
    assert_eq!(argmax(&[-3i32, -1, -2]), Some(1));
}

#[test]
fn greedy_generation_consumes_prompt_and_feeds_back_only_emitted_tokens() {
    use math::sampling::greedy;
    let mut calls = Vec::new();
    let mut step = |token: usize| {
        calls.push(token);
        let mut logits = [0.; 4];
        logits[(token + 1) % 4] = 1.;
        Some(logits)
    };
    let tokens = greedy::<4, 4>(&[0, 1], 3, None, &mut step).unwrap();
    assert_eq!(tokens, [Some(2), Some(3), Some(0), None]);
    assert_eq!(calls, [0, 1, 2, 3]);
    calls.clear();
    let tokens = greedy::<4, 4>(&[0, 1], 4, Some(3), |token| {
        calls.push(token);
        let mut logits = [0.; 4];
        logits[(token + 1) % 4] = 1.;
        Some(logits)
    })
    .unwrap();
    assert_eq!(tokens, [Some(2), Some(3), None, None]);
    assert_eq!(calls, [0, 1, 2]);
    calls.clear();
    assert_eq!(
        greedy::<4, 4>(&[0], 0, None, |token| {
            calls.push(token);
            Some([0.; 4])
        }),
        Some([None; 4])
    );
    assert!(
        greedy::<4, 4>(&[], 1, None, |_| panic!(
            "invalid prompt reached decoder"
        ))
        .is_none()
    );
    assert!(
        greedy::<4, 4>(&[0, 4], 1, None, |_| panic!(
            "invalid token reached decoder"
        ))
        .is_none()
    );
    assert!(
        greedy::<4, 4>(&[0], 5, None, |_| panic!(
            "invalid limit reached decoder"
        ))
        .is_none()
    );
    assert!(
        greedy::<4, 4>(&[0], 1, Some(4), |_| panic!(
            "invalid stop reached decoder"
        ))
        .is_none()
    );
    assert!(calls.is_empty());
    let failed = greedy::<4, 4>(&[0, 1], 4, None, |token| {
        calls.push(token);
        if token == 2 {
            return None;
        }
        let mut logits = [0.; 4];
        logits[token + 1] = 1.;
        Some(logits)
    });
    assert!(failed.is_none());
    assert_eq!(calls, [0, 1, 2]);
}
