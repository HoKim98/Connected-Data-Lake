//! Exhaustive scalar decoding checks for imported checkpoints.
#![feature(core_intrinsics, generic_const_exprs)]
#![expect(incomplete_features, reason = "cross-crate tensor const expressions")]
#![expect(internal_features, reason = "independent exponential test oracle")]
use math::{
    consts::*,
    weights::{BFloat16, Dtype, Encoding, Float16, Float32, Weights},
};
use wasm_direct_core::math;

#[test]
fn every_half_encoding_matches_an_arithmetic_reference() {
    for bits in u16::MIN..=u16::MAX {
        let bytes = bits.to_le_bytes();
        let bf = BFloat16.decode(&bytes).unwrap();
        assert_eq!(bf.to_bits(), u32::from(bits) << BF16_SHIFT);
        let value = Float16.decode(&bytes).unwrap();
        let exponent = (bits & F16_EXPONENT_MASK) >> F16_EXPONENT_SHIFT;
        let fraction = bits & F16_FRACTION_MASK;
        if bits & F16_EXPONENT_MASK == F16_EXPONENT_MASK {
            assert_eq!(value.is_nan(), fraction != 0);
            assert_eq!(value.is_infinite(), fraction == 0);
            continue;
        }
        let magnitude = if exponent == 0 {
            f64::from(fraction) * 2f64.powi(-24)
        } else {
            (1.0 + f64::from(fraction) / 1024.0)
                * 2f64.powi(i32::from(exponent) - 15)
        };
        let expected = if bits & F16_SIGN_MASK == 0 {
            magnitude
        } else {
            -magnitude
        } as f32;
        assert_eq!(value.to_bits(), expected.to_bits());
    }
}

#[test]
fn static_and_dynamic_unaligned_views_agree_and_refuse_truncation() {
    let mut bytes = vec![0xff];
    bytes.extend_from_slice(&NN_SCALE.to_le_bytes());
    bytes.extend_from_slice(&(-F32_ONE).to_le_bytes());
    let static_view = Weights::new(&bytes[ONE..], Float32).unwrap();
    let dynamic_view = Weights::new(&bytes[ONE..], Dtype::F32).unwrap();
    assert_eq!(static_view.len(), MATRIX_RANK);
    assert_eq!(static_view.get(ZERO), Some(NN_SCALE));
    assert_eq!(static_view.get(ONE), Some(-F32_ONE));
    assert_eq!(dynamic_view.get(ONE), static_view.get(ONE));
    assert_eq!(static_view.get(usize::MAX), None);
    assert_eq!(static_view.get(MATRIX_RANK), None);
    assert!(Weights::new(&bytes, Float32).is_none());
    assert!(Weights::new(&[], Dtype::BF16).unwrap().is_empty());
}

#[test]
fn quantized_nibbles_signed_bytes_and_block_boundaries() {
    use math::quantized::{Q4_0, Q8_0};
    for (scale_bits, scale) in [(0x4000u16, 2f32), (0xb800, -0.5), (0, 0.)] {
        for packed in u8::MIN..=u8::MAX {
            let mut q4 = [packed; Q4_BLOCK_BYTES];
            q4[..WEIGHT_F16_BYTES].copy_from_slice(&scale_bits.to_le_bytes());
            let static_view = Weights::new(&q4, Q4_0).unwrap();
            let dynamic_view = Weights::new(&q4, Dtype::Q4_0).unwrap();
            assert_eq!(static_view.len(), QUANT_BLOCK_ELEMENTS);
            let mut bulk = [f32::NAN; QUANT_BLOCK_ELEMENTS];
            dynamic_view.decode_into(&mut bulk).unwrap();
            for index in ZERO..QUANT_BLOCK_ELEMENTS {
                let code = if index < QUANT_HALF_BLOCK {
                    packed % 16
                } else {
                    packed / 16
                };
                let expected = f32::from(i16::from(code) - 8) * scale;
                assert_eq!(static_view.get(index), Some(expected));
                assert_eq!(dynamic_view.get(index), Some(expected));
                assert_eq!(bulk[index], expected);
            }
            assert!(static_view.get(QUANT_BLOCK_ELEMENTS).is_none());
            let mut q8 = [packed; Q8_BLOCK_BYTES];
            q8[..WEIGHT_F16_BYTES].copy_from_slice(&scale_bits.to_le_bytes());
            let expected = (if packed < 128 {
                i16::from(packed)
            } else {
                i16::from(packed) - 256
            }) as f32
                * scale;
            let values = Weights::new(&q8, Q8_0).unwrap();
            values.decode_into(&mut bulk).unwrap();
            assert_eq!(bulk, [expected; QUANT_BLOCK_ELEMENTS]);
            for index in ZERO..QUANT_BLOCK_ELEMENTS {
                assert_eq!(values.get(index), Some(expected));
            }
            assert_eq!(
                Weights::new(&q8, Dtype::Q8_0).unwrap().get(31),
                Some(expected)
            );
        }
    }
    let mut bytes = vec![0xff];
    for code in [0x88u8, 0x99] {
        bytes.extend_from_slice(&0x3c00u16.to_le_bytes());
        bytes.extend_from_slice(&[code; QUANT_HALF_BLOCK]);
    }
    let values = Weights::new(&bytes[ONE..], Q4_0).unwrap();
    assert_eq!(values.len(), QUANT_BLOCK_ELEMENTS * MATRIX_RANK);
    assert_eq!(values.get(QUANT_BLOCK_ELEMENTS - ONE), Some(0.));
    assert_eq!(values.get(QUANT_BLOCK_ELEMENTS), Some(1.));
    assert!(Weights::new(&bytes[ONE..bytes.len() - ONE], Q4_0).is_none());
}

#[test]
fn invalid_encoding_geometry_is_rejected() {
    struct Blocks(usize);
    impl Encoding for Blocks {
        const BYTES: Option<usize> = None;

        fn bytes(&self) -> usize {
            ONE
        }

        fn elements(&self) -> usize {
            self.0
        }

        fn decode(&self, _: &[u8]) -> Option<f32> {
            None
        }
    }
    assert!(Weights::new(&[0u8; 2], Blocks(usize::MAX)).is_none());
    assert!(Weights::new(&[], Blocks(ZERO)).is_none());
}

#[test]
fn encoded_ranges_and_projection_cross_quantized_blocks() {
    use math::quantized::Q4_0;
    let mut bytes = Vec::new();
    for block in 0..3 {
        bytes.extend_from_slice(&0x3c00u16.to_le_bytes());
        bytes.extend((0..16).map(|i| {
            ((i + block) % 16) as u8 | (((15 - i + block) % 16) as u8) << 4
        }));
    }
    let weight = Weights::new(&bytes, Q4_0).unwrap();
    let reference: Vec<_> = (0..96)
        .map(|i| {
            let block = i / 32;
            let lane = i % 32;
            let code = if lane < 16 {
                (lane + block) % 16
            } else {
                (31 - lane + block) % 16
            };
            code as f32 - 8.0
        })
        .collect();
    for start in 0..=96 {
        for end in start..=96 {
            let mut actual = vec![0.0; end - start];
            weight.decode_range(start, &mut actual).unwrap();
            assert_eq!(actual, reference[start..end]);
        }
    }
    let mut sentinel = [19.0; 2];
    assert!(weight.decode_range(95, &mut sentinel).is_none());
    assert!(weight.decode_range(usize::MAX, &mut sentinel).is_none());
    assert_eq!(sentinel, [19.0; 2]);
    fn check<const BLOCK: usize>(
        weight: &Weights<'_, Q4_0>,
        reference: &[f32],
    ) {
        let input =
            core::array::from_fn::<_, 24, _>(|i| i as f32 * 0.125 - 1.0);
        let bias = [1.0, -2.0, 3.0, -4.0];
        let expected = core::array::from_fn::<_, 4, _>(|row| {
            reference[row * 24..(row + 1) * 24]
                .iter()
                .zip(input)
                .map(|(w, x)| w * x)
                .sum::<f32>()
                + bias[row]
        });
        let mut actual = [0.0; 4];
        math::linear::project::<24, 4, BLOCK, _>(
            weight,
            &input,
            Some(&bias),
            &mut actual,
        )
        .unwrap();
        assert_eq!(actual, expected);
    }
    check::<1>(&weight, &reference);
    check::<7>(&weight, &reference);
    check::<32>(&weight, &reference);
    check::<64>(&weight, &reference);
    let mut sentinel = [19.0; 4];
    assert!(
        math::linear::project::<24, 4, 0, _>(
            &weight,
            &[0.0; 24],
            None,
            &mut sentinel
        )
        .is_none()
    );
    assert!(
        math::linear::project::<23, 4, 32, _>(
            &weight,
            &[0.0; 23],
            None,
            &mut sentinel
        )
        .is_none()
    );
    assert_eq!(sentinel, [19.0; 4]);
}

#[test]
fn encoded_projection_handles_empty_axes_and_optional_bias() {
    let empty = Weights::new(&[], Float32).unwrap();
    let mut output = [9.0; 3];
    math::linear::project::<0, 3, 1, _>(&empty, &[], None, &mut output)
        .unwrap();
    assert_eq!(output, [0.0; 3]);
    let bias = [1.0, -2.0, 3.0];
    math::linear::project::<0, 3, 1, _>(&empty, &[], Some(&bias), &mut output)
        .unwrap();
    assert_eq!(output, bias);
    math::linear::project::<4, 0, 1, _>(&empty, &[1.0; 4], None, &mut [])
        .unwrap();
    assert_eq!(empty.decode_range(0, &mut []), Some(()));
    assert_eq!(empty.decode_range(1, &mut []), None);
}

#[test]
fn encoded_swiglu_matches_an_independent_mixed_precision_network() {
    use math::{feedforward, neural, quantized::Q8_0};
    let gate_values: [f32; 32] =
        core::array::from_fn(|i| (i as f32 - 13.0) / 64.0);
    let up_values: [f32; 32] = core::array::from_fn(|i| (i % 7) as f32 / 16.0);
    let down_values: [f32; 32] =
        core::array::from_fn(|i| ((i % 5) as f32 - 2.0) / 4.0);
    let gate_bytes: Vec<_> =
        gate_values.iter().flat_map(|x| x.to_le_bytes()).collect();
    let up_bytes: Vec<_> = up_values
        .iter()
        .flat_map(|x| ((x.to_bits() >> 16) as u16).to_le_bytes())
        .collect();
    let mut down_bytes = Vec::from(0x3400u16.to_le_bytes());
    down_bytes.extend((0..32).map(|i| ((i % 5) as i8 - 2) as u8));
    let gate = Weights::new(&gate_bytes, Float32).unwrap();
    let up = Weights::new(&up_bytes, BFloat16).unwrap();
    let down = Weights::new(&down_bytes, Q8_0).unwrap();
    let layer =
        feedforward::SwiGlu::<4, 8, _, _, _>::new(&gate, &up, &down).unwrap();
    let input = [0.25, -0.5, 0.75, 1.0];
    let mut hidden = [0.0f64; 8];
    for row in 0..8 {
        let mut g = 0.0f64;
        let mut u = 0.0f64;
        for column in 0..4 {
            g += f64::from(input[column])
                * f64::from(gate_values[row * 4 + column]);
            u += f64::from(input[column])
                * f64::from(up_values[row * 4 + column]);
        }
        hidden[row] = g / (1.0 + core::intrinsics::expf64(-g)) * u;
    }
    let expected: [f64; 4] = core::array::from_fn(|row| {
        (0..8)
            .map(|column| {
                hidden[column] * f64::from(down_values[row * 8 + column])
            })
            .sum()
    });
    let mut gated = [0.0; 8];
    let mut expanded = [0.0; 8];
    let mut output = [0.0; 4];
    layer
        .forward::<7>(&input, &mut gated, &mut expanded, &mut output, |x| {
            neural::silu(x, core::intrinsics::expf32)
        })
        .unwrap();
    for (actual, expected) in output.iter().zip(expected) {
        assert!((f64::from(*actual) - expected).abs() < 1e-6);
    }
    let head_values = [1.0f32, 0.0, -1.0, 0.5, -0.5, 1.0, 0.0, 1.0];
    let head_bytes: Vec<_> =
        head_values.iter().flat_map(|x| x.to_le_bytes()).collect();
    let head = Weights::new(&head_bytes, Float32).unwrap();
    let actual = layer
        .classify::<2, 32, _>(&head, &input, |x| {
            neural::silu(x, core::intrinsics::expf32)
        })
        .unwrap();
    for row in 0..2 {
        let expected: f64 = (0..4)
            .map(|column| {
                (expected[column] + f64::from(input[column]))
                    * f64::from(head_values[row * 4 + column])
            })
            .sum();
        assert!((f64::from(actual[row]) - expected).abs() < 1e-6);
    }
    assert!(
        feedforward::SwiGlu::<4, 7, _, _, _>::new(&gate, &up, &down).is_none()
    );
    assert!(layer.classify::<3, 32, _>(&head, &input, |x| x).is_none());
}

#[test]
fn static_and_runtime_embeddings_share_lookup_and_tied_logits() {
    use math::{
        embedding::{Embedding, Vocabulary},
        quantized::Q8_0,
        shape::Dynamic,
    };
    let mut bytes = Vec::new();
    let values: Vec<f32> = (0..96).map(|i| (i % 17) as f32 - 8.0).collect();
    for block in values.chunks_exact(32) {
        bytes.extend_from_slice(&0x3c00u16.to_le_bytes());
        bytes.extend(block.iter().map(|x| (*x as i8) as u8));
    }
    let weights = Weights::new(&bytes, Q8_0).unwrap();
    let fixed = Vocabulary::<6, 16, _>::new(&weights, [6, 16]).unwrap();
    let dynamic =
        Embedding::<_, Dynamic<MATRIX_RANK>>::new(&weights, [6, 16]).unwrap();
    assert_eq!(dynamic.dimensions(), &[6, 16]);
    assert!(Vocabulary::<6, 16, _>::new(&weights, [3, 32]).is_none());
    assert!(
        Embedding::<_, Dynamic<MATRIX_RANK>>::new(&weights, [usize::MAX, 2])
            .is_none()
    );
    for token in 0..6 {
        let mut row = [0.0; 16];
        fixed.lookup(token, &mut row).unwrap();
        assert_eq!(row, values[token * 16..(token + 1) * 16]);
        let mut runtime = [0.0; 16];
        dynamic.lookup(token, &mut runtime).unwrap();
        assert_eq!(runtime, row);
    }
    let mut unchanged = [19.0; 16];
    assert!(fixed.lookup(6, &mut unchanged).is_none());
    assert!(fixed.lookup(usize::MAX, &mut unchanged).is_none());
    assert!(fixed.lookup(0, &mut unchanged[..15]).is_none());
    assert_eq!(unchanged, [19.0; 16]);
    let input: [f32; 16] = core::array::from_fn(|i| i as f32 / 8.0);
    let expected: [f32; 6] = core::array::from_fn(|row| {
        values[row * 16..(row + 1) * 16]
            .iter()
            .zip(input)
            .map(|(w, x)| w * x)
            .sum()
    });
    let mut logits = [0.0; 6];
    fixed.project::<7>(&input, None, &mut logits).unwrap();
    assert_eq!(logits, expected);
    dynamic.project::<32>(&input, None, &mut logits).unwrap();
    assert_eq!(logits, expected);
    assert!(
        dynamic
            .project::<32>(&input, Some(&[1.0; 5]), &mut logits)
            .is_none()
    );
    assert_eq!(logits, expected);
    let empty = Weights::new(&[], Float32).unwrap();
    let vocabulary = Vocabulary::<0, 16, _>::new(&empty, [0, 16]).unwrap();
    assert!(vocabulary.lookup(0, &mut unchanged).is_none());
    vocabulary.project::<1>(&input, None, &mut []).unwrap();
}
