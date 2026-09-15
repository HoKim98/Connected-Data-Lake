//! Allocation-free classification losses and linear-layer reverse mode.

use super::consts::{F32_ONE, F32_ZERO, ZERO};

/// A scalar loss and its derivative with respect to each input logit.
#[derive(Clone, Copy, Debug)]
pub struct Classification<const CLASSES: usize, T = f32> {
    pub loss: T,
    pub gradient: [T; CLASSES],
}

/// Stable softmax cross entropy for one class label.
///
/// Computes log-sum-exp after subtracting the maximum. In particular, it
/// does not take the logarithm of a probability that may have underflowed.
/// Invalid labels, non-finite inputs, or invalid transcendental results
/// return `None`. The callbacks specify the caller's numerical policy.
pub fn cross_entropy<const CLASSES: usize>(
    logits: &[f32; CLASSES],
    label: usize,
    mut exp: impl FnMut(f32) -> f32,
    mut ln: impl FnMut(f32) -> f32,
) -> Option<Classification<CLASSES>> {
    let target = *logits.get(label)?;
    let mut maximum = target;
    for &value in logits {
        if !value.is_finite() {
            return None;
        }
        maximum = maximum.max(value);
    }
    let mut gradient = [F32_ZERO; CLASSES];
    let mut sum = F32_ZERO;
    for (value, &logit) in gradient.iter_mut().zip(logits) {
        *value = exp(logit - maximum);
        if !value.is_finite() || *value < F32_ZERO {
            return None;
        }
        sum += *value;
    }
    if !sum.is_finite() || sum <= F32_ZERO {
        return None;
    }
    let loss = (maximum - target) + ln(sum);
    if !loss.is_finite() {
        return None;
    }
    for value in &mut gradient {
        *value /= sum;
    }
    gradient[label] -= F32_ONE;
    Some(Classification { loss, gradient })
}

/// Reverse mode for `output = input * weight`, with row-major `[input,output]`
/// weights. Overwrites both derivative buffers; accumulation is caller-owned.
/// Shape errors leave the derivative buffers unchanged.
pub fn linear_backward<const INPUT: usize, const OUTPUT: usize>(
    input: &[f32; INPUT],
    weight: &[f32],
    output_gradient: &[f32; OUTPUT],
    input_gradient: &mut [f32; INPUT],
    weight_gradient: &mut [f32],
) -> Option<()> {
    let count = INPUT.checked_mul(OUTPUT)?;
    if weight.len() != count || weight_gradient.len() != count {
        return None;
    }
    for row in ZERO..INPUT {
        let mut value = F32_ZERO;
        for column in ZERO..OUTPUT {
            let index = row * OUTPUT + column;
            value += weight[index] * output_gradient[column];
            weight_gradient[index] = input[row] * output_gradient[column];
        }
        input_gradient[row] = value;
    }
    Some(())
}

/// One stochastic-gradient-descent update without momentum or weight decay.
/// Invalid shapes, rates, gradients or overflowing updates leave weights
/// unchanged. A zero learning rate is permitted.
pub fn sgd(weight: &mut [f32], gradient: &[f32], rate: f32) -> Option<()> {
    if weight.len() != gradient.len() || !rate.is_finite() || rate < F32_ZERO {
        return None;
    }
    for (&weight, &gradient) in weight.iter().zip(gradient) {
        if !weight.is_finite()
            || !gradient.is_finite()
            || !(weight - rate * gradient).is_finite()
        {
            return None;
        }
    }
    for (weight, &gradient) in weight.iter_mut().zip(gradient) {
        *weight -= rate * gradient;
    }
    Some(())
}

/// Trains a bias-free classification head on one feature vector.
/// Returns the loss before the update. The feature extractor may be frozen,
/// while the caller owns and persists the trainable row-major head weights.
pub fn train_head<
    const WIDTH: usize,
    const CLASSES: usize,
    const TILE: usize,
>(
    features: &[f32; WIDTH],
    weight: &mut [f32],
    gradient: &mut [f32],
    label: usize,
    rate: f32,
    exp: impl FnMut(f32) -> f32,
    ln: impl FnMut(f32) -> f32,
) -> Option<f32> {
    use super::{
        consts::{MATRIX_RANK, ONE},
        shape::{Matrix, Static},
        tensor::{Matmul, Tensor},
    };
    type View<const M: usize, const N: usize, B> =
        Tensor<MATRIX_RANK, f32, B, Matrix<Static<M>, Static<N>>>;
    let features_view = View::<ONE, WIDTH, _>::new(features, &[ONE, WIDTH])?;
    let weights = View::<WIDTH, CLASSES, _>::new(&*weight, &[WIDTH, CLASSES])?;
    let mut logits = [F32_ZERO; CLASSES];
    let mut output =
        View::<ONE, CLASSES, _>::new(&mut logits, &[ONE, CLASSES])?;
    Matmul::<TILE>::typed(
        &features_view,
        &weights,
        &mut output,
        F32_ZERO,
        |a, b| a * b,
        |a, b| a + b,
    )?;
    let result = cross_entropy(&logits, label, exp, ln)?;
    let mut input_gradient = [F32_ZERO; WIDTH];
    linear_backward(
        features,
        weight,
        &result.gradient,
        &mut input_gradient,
        gradient,
    )?;
    sgd(weight, gradient, rate)?;
    Some(result.loss)
}
