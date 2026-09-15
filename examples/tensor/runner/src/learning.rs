//! Independent numerical checks for the math learning primitives.
#![feature(specialization)]
#![expect(
    incomplete_features,
    reason = "tensor storage uses nightly specialization"
)]
#[path = "../../../../crates/wasm-direct-core/src/math/mod.rs"]
pub mod math;

use math::{
    consts::*,
    learning::{cross_entropy, linear_backward, sgd},
};

#[test]
fn loss_gradient_matches_central_differences() {
    let logits = [-NN_SCALE, F32_ZERO, NN_SCALE, F32_ONE];
    for label in ZERO..NN_CLASSES {
        let result = cross_entropy(&logits, label, f32::exp, f32::ln).unwrap();
        assert!(result.gradient.iter().sum::<f32>().abs() < NN_TOLERANCE);
        for column in ZERO..NN_CLASSES {
            let mut plus = logits;
            let mut minus = logits;
            plus[column] += NN_GRADIENT_STEP;
            minus[column] -= NN_GRADIENT_STEP;
            let difference =
                (cross_entropy(&plus, label, f32::exp, f32::ln).unwrap().loss
                    - cross_entropy(&minus, label, f32::exp, f32::ln)
                        .unwrap()
                        .loss)
                    / (NN_GRADIENT_STEP + NN_GRADIENT_STEP);
            assert!(
                (difference - result.gradient[column]).abs()
                    < NN_GRADIENT_TOLERANCE
            );
        }
    }
    // The target probability underflows, but log-sum-exp retains its loss.
    let separated = [NN_HIDDEN as f32 * NN_HIDDEN as f32, F32_ZERO];
    let result = cross_entropy(&separated, ONE, f32::exp, f32::ln).unwrap();
    assert_eq!(result.loss, separated[ZERO]);
    assert_eq!(result.gradient, [F32_ONE, -F32_ONE]);
    let extreme = [f32::MAX, -f32::MAX];
    let result = cross_entropy(&extreme, ZERO, f32::exp, f32::ln).unwrap();
    assert_eq!(result.loss, F32_ZERO);
    assert_eq!(result.gradient, [F32_ZERO; MATRIX_RANK]);
    assert!(cross_entropy(&extreme, ONE, f32::exp, f32::ln).is_none());
    assert!(cross_entropy(&[], ZERO, f32::exp, f32::ln).is_none());
    assert!(cross_entropy(&[f32::NAN], ZERO, f32::exp, f32::ln).is_none());
}

#[test]
fn linear_reverse_mode_matches_weight_and_input_differences() {
    let input = [NN_SCALE, -F32_ONE];
    let weight = [NN_SCALE; MATRIX_RANK * NN_CLASSES];
    let upstream = [-NN_SCALE, NN_SCALE, F32_ONE, F32_ZERO];
    let objective = |input: &[f32; MATRIX_RANK], weight: &[f32]| {
        let mut value = F32_ZERO;
        for row in ZERO..MATRIX_RANK {
            for column in ZERO..NN_CLASSES {
                value += input[row]
                    * weight[row * NN_CLASSES + column]
                    * upstream[column];
            }
        }
        value
    };
    let mut dx = [F32_ZERO; MATRIX_RANK];
    let mut dw = [F32_ZERO; MATRIX_RANK * NN_CLASSES];
    linear_backward(&input, &weight, &upstream, &mut dx, &mut dw).unwrap();
    for index in ZERO..weight.len() {
        let mut plus = weight;
        let mut minus = weight;
        plus[index] += NN_GRADIENT_STEP;
        minus[index] -= NN_GRADIENT_STEP;
        let numerical = (objective(&input, &plus) - objective(&input, &minus))
            / (NN_GRADIENT_STEP + NN_GRADIENT_STEP);
        assert!((numerical - dw[index]).abs() < NN_GRADIENT_TOLERANCE);
    }
    for index in ZERO..input.len() {
        let mut plus = input;
        let mut minus = input;
        plus[index] += NN_GRADIENT_STEP;
        minus[index] -= NN_GRADIENT_STEP;
        let numerical = (objective(&plus, &weight)
            - objective(&minus, &weight))
            / (NN_GRADIENT_STEP + NN_GRADIENT_STEP);
        assert!((numerical - dx[index]).abs() < NN_GRADIENT_TOLERANCE);
    }
}

#[test]
fn updates_reduce_loss_and_refuse_invalid_values_without_mutation() {
    let mut logits = [F32_ZERO; NN_CLASSES];
    let initial = cross_entropy(&logits, ZERO, f32::exp, f32::ln)
        .unwrap()
        .loss;
    for _ in ZERO..NN_HIDDEN {
        let result = cross_entropy(&logits, ZERO, f32::exp, f32::ln).unwrap();
        sgd(&mut logits, &result.gradient, NN_LEARNING_RATE).unwrap();
    }
    assert!(
        cross_entropy(&logits, ZERO, f32::exp, f32::ln)
            .unwrap()
            .loss
            < initial
    );
    let saved = logits;
    let mut invalid = [F32_ONE; NN_CLASSES];
    invalid[NN_CLASSES - ONE] = f32::INFINITY;
    assert!(sgd(&mut logits, &invalid, NN_LEARNING_RATE).is_none());
    assert_eq!(logits, saved);
    assert!(sgd(&mut logits, &[], NN_LEARNING_RATE).is_none());
    assert_eq!(logits, saved);
}

#[test]
fn trainable_head_learns_distinct_feature_vectors() {
    use math::learning::train_head;
    let mut weights = [F32_ZERO; NN_CLASSES * NN_CLASSES];
    let mut gradient = weights;
    let mut first = F32_ZERO;
    let mut last = F32_ZERO;
    for epoch in ZERO..NN_HIDDEN {
        let mut loss = F32_ZERO;
        for label in ZERO..NN_CLASSES {
            let mut features = [F32_ZERO; NN_CLASSES];
            features[label] = F32_ONE;
            loss += train_head::<NN_CLASSES, NN_CLASSES, TILE_EDGE>(
                &features,
                &mut weights,
                &mut gradient,
                label,
                NN_LEARNING_RATE,
                f32::exp,
                f32::ln,
            )
            .unwrap();
        }
        if epoch == ZERO {
            first = loss;
        }
        last = loss;
    }
    assert!(last < first);
    for label in ZERO..NN_CLASSES {
        let row = &weights[label * NN_CLASSES..(label + ONE) * NN_CLASSES];
        let winner = row
            .iter()
            .enumerate()
            .max_by(|a, b| a.1.total_cmp(b.1))
            .unwrap()
            .0;
        assert_eq!(winner, label);
    }
}

#[test]
fn swiglu_reverse_mode_matches_all_parameter_and_input_differences() {
    use math::{
        neural::{SwiGlu, SwiGluGradient, silu, silu_derivative},
        tensor::Tensor,
    };
    let input = [NN_SCALE, -F32_ONE];
    let upstream = [F32_ONE, -NN_SCALE];
    let gate = [NN_SCALE, -NN_SCALE, F32_ONE, NN_SCALE];
    let up = [-F32_ONE, NN_SCALE, NN_SCALE, F32_ONE];
    let down = [F32_ONE, NN_SCALE, -NN_SCALE, F32_ONE];
    fn layer<'a>(
        gate: &'a [f32],
        up: &'a [f32],
        down: &'a [f32],
    ) -> SwiGlu<'a, MATRIX_RANK, MATRIX_RANK> {
        SwiGlu {
            gate: Tensor::new(gate, &[MATRIX_RANK; MATRIX_RANK]).unwrap(),
            up: Tensor::new(up, &[MATRIX_RANK; MATRIX_RANK]).unwrap(),
            down: Tensor::new(down, &[MATRIX_RANK; MATRIX_RANK]).unwrap(),
        }
    }
    let objective =
        |input: &[f32; MATRIX_RANK], gate: &[f32], up: &[f32], down: &[f32]| {
            let mut hidden = [F32_ZERO; MATRIX_RANK];
            let mut expanded = hidden;
            let mut output = hidden;
            layer(gate, up, down)
                .forward::<ONE>(
                    input,
                    &mut hidden,
                    &mut expanded,
                    &mut output,
                    |x| silu(x, f32::exp),
                )
                .unwrap();
            output.iter().zip(upstream).map(|(a, b)| a * b).sum::<f32>()
        };
    let mut dg = [F32_ZERO; HYPERCUBE_RANK];
    let mut du = dg;
    let mut dd = dg;
    let dx = layer(&gate, &up, &down)
        .backward::<TILE_EDGE>(
            &input,
            &upstream,
            SwiGluGradient {
                gate: &mut dg,
                up: &mut du,
                down: &mut dd,
            },
            |x| silu_derivative(x, f32::exp),
        )
        .unwrap();
    for parameter in ZERO..CUBE_RANK {
        let gradient = [&dg, &du, &dd][parameter];
        for index in ZERO..HYPERCUBE_RANK {
            let mut plus = [gate, up, down];
            let mut minus = plus;
            plus[parameter][index] += NN_GRADIENT_STEP;
            minus[parameter][index] -= NN_GRADIENT_STEP;
            let numeric = (objective(
                &input,
                &plus[ZERO],
                &plus[ONE],
                &plus[MATRIX_RANK],
            ) - objective(
                &input,
                &minus[ZERO],
                &minus[ONE],
                &minus[MATRIX_RANK],
            )) / (NN_GRADIENT_STEP + NN_GRADIENT_STEP);
            assert!((numeric - gradient[index]).abs() < NN_GRADIENT_TOLERANCE);
        }
    }
    for index in ZERO..MATRIX_RANK {
        let mut plus = input;
        let mut minus = input;
        plus[index] += NN_GRADIENT_STEP;
        minus[index] -= NN_GRADIENT_STEP;
        let numeric = (objective(&plus, &gate, &up, &down)
            - objective(&minus, &gate, &up, &down))
            / (NN_GRADIENT_STEP + NN_GRADIENT_STEP);
        assert!((numeric - dx[index]).abs() < NN_GRADIENT_TOLERANCE);
    }
}

#[test]
fn qwen_norm_and_rotary_preserve_their_reference_invariants() {
    use math::transformer::{rms_norm, rotary};
    let input = [F32_ONE, -F32_ONE, NN_SCALE, -NN_SCALE];
    let mut output = [F32_ZERO; HYPERCUBE_RANK];
    rms_norm(&input, None, &mut output, QWEN_RMS_EPSILON, f32::sqrt).unwrap();
    let square_mean =
        input.iter().map(|x| x * x).sum::<f32>() / HYPERCUBE_RANK as f32;
    for (x, y) in input.into_iter().zip(output) {
        assert!(
            (y - x / (square_mean + QWEN_RMS_EPSILON).sqrt()).abs()
                < NN_TOLERANCE
        );
    }
    rotary(
        &input,
        &mut output,
        ZERO,
        QWEN_ROPE_BASE,
        f32::powf,
        f32::sin_cos,
    )
    .unwrap();
    assert_eq!(input, output);
    rotary(
        &input,
        &mut output,
        NN_HIDDEN,
        QWEN_ROPE_BASE,
        f32::powf,
        f32::sin_cos,
    )
    .unwrap();
    let norm = |x: &[f32]| x.iter().map(|x| x * x).sum::<f32>();
    assert!((norm(&input) - norm(&output)).abs() < NN_TOLERANCE);
    let angle = NN_HIDDEN as f32;
    assert!(
        (output[ZERO]
            - (input[ZERO] * angle.cos() - input[MATRIX_RANK] * angle.sin()))
        .abs()
            < NN_TOLERANCE
    );
    let saved = output;
    assert!(rms_norm(&input, None, &mut output, -F32_ONE, f32::sqrt).is_none());
    assert_eq!(output, saved);
    assert!(
        rotary(&input, &mut output, ONE, f32::NAN, f32::powf, f32::sin_cos)
            .is_none()
    );
    assert_eq!(output, saved);
}
