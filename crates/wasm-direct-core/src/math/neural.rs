//! Allocation-free SwiGLU inference over caller-owned matrices.

use crate::math::{
    consts::{F32_ONE, F32_ZERO, MATRIX_RANK, ONE},
    shape::{Matrix, Static},
    tensor::{Matmul, Tensor},
};

type MatrixView<const M: usize, const N: usize, B> =
    Tensor<MATRIX_RANK, f32, B, Matrix<Static<M>, Static<N>>>;

/// Three projections forming `down(silu(gate(x)) * up(x))`.
/// Weights are row-major `[input, output]`, without biases.
pub struct SwiGlu<'a, const WIDTH: usize, const HIDDEN: usize> {
    pub gate: MatrixView<WIDTH, HIDDEN, &'a [f32]>,
    pub up: MatrixView<WIDTH, HIDDEN, &'a [f32]>,
    pub down: MatrixView<HIDDEN, WIDTH, &'a [f32]>,
}

impl<const WIDTH: usize, const HIDDEN: usize> SwiGlu<'_, WIDTH, HIDDEN> {
    /// One-token inference. No allocation or platform transcendental intrinsic
    /// is needed: the caller supplies SiLU, including its precision policy.
    pub fn forward<const TILE: usize>(
        &self,
        input: &[f32; WIDTH],
        gate: &mut [f32; HIDDEN],
        up: &mut [f32; HIDDEN],
        output: &mut [f32; WIDTH],
        mut silu: impl FnMut(f32) -> f32,
    ) -> Option<()> {
        let input = MatrixView::<ONE, WIDTH, _>::new(input, &[ONE, WIDTH])?;
        let mut gated =
            MatrixView::<ONE, HIDDEN, _>::new(gate, &[ONE, HIDDEN])?;
        let mut expanded =
            MatrixView::<ONE, HIDDEN, _>::new(up, &[ONE, HIDDEN])?;
        Matmul::<TILE>::typed(
            &input,
            &self.gate,
            &mut gated,
            F32_ZERO,
            |a, b| a * b,
            |a, b| a + b,
        )?;
        Matmul::<TILE>::typed(
            &input,
            &self.up,
            &mut expanded,
            F32_ZERO,
            |a, b| a * b,
            |a, b| a + b,
        )?;
        for index in crate::math::consts::ZERO..HIDDEN {
            *gated.get_linear_mut(index)? =
                silu(*gated.get_linear(index)?) * expanded.get_linear(index)?;
        }
        let mut output =
            MatrixView::<ONE, WIDTH, _>::new(output, &[ONE, WIDTH])?;
        Matmul::<TILE>::typed(
            &gated,
            &self.down,
            &mut output,
            F32_ZERO,
            |a, b| a * b,
            |a, b| a + b,
        )
    }
}

/// A residual feed-forward block followed by a learned classification head.
pub fn classify<
    const WIDTH: usize,
    const HIDDEN: usize,
    const CLASSES: usize,
    const TILE: usize,
>(
    layer: &SwiGlu<'_, WIDTH, HIDDEN>,
    head: &[f32],
    input: &[f32; WIDTH],
    silu: impl FnMut(f32) -> f32,
) -> Option<[f32; CLASSES]> {
    let head = MatrixView::<WIDTH, CLASSES, _>::new(head, &[WIDTH, CLASSES])?;
    let mut gate = [F32_ZERO; HIDDEN];
    let mut up = [F32_ZERO; HIDDEN];
    let mut residual = [F32_ZERO; WIDTH];
    layer.forward::<TILE>(input, &mut gate, &mut up, &mut residual, silu)?;
    for (value, input) in residual.iter_mut().zip(input) {
        *value += input;
    }
    let residual = MatrixView::<ONE, WIDTH, _>::new(&residual, &[ONE, WIDTH])?;
    let mut logits = [F32_ZERO; CLASSES];
    let mut output =
        MatrixView::<ONE, CLASSES, _>::new(&mut logits, &[ONE, CLASSES])?;
    Matmul::<TILE>::typed(
        &residual,
        &head,
        &mut output,
        F32_ZERO,
        |a, b| a * b,
        |a, b| a + b,
    )?;
    Some(logits)
}

/// Stable SiLU with a caller-supplied exponential implementation.
/// Passing `f32::exp` on a standard-library host uses that host's libm policy.
/// Exponential arguments are non-positive, avoiding intermediate overflow.
pub fn silu(x: f32, exp: impl FnMut(f32) -> f32) -> f32 {
    silu_derivative(x, exp).0
}

/// Caller-owned row-major gradient buffers for the three SwiGLU projections.
pub struct SwiGluGradient<'a> {
    pub gate: &'a mut [f32],
    pub up: &'a mut [f32],
    pub down: &'a mut [f32],
}

impl<const WIDTH: usize, const HIDDEN: usize> SwiGlu<'_, WIDTH, HIDDEN> {
    /// Recomputes activations and overwrites parameter gradients, returning
    /// the input gradient. The callback returns activation and derivative.
    /// Gradient shape errors are checked before writing any caller buffer.
    pub fn backward<const TILE: usize>(
        &self,
        input: &[f32; WIDTH],
        output_gradient: &[f32; WIDTH],
        gradient: SwiGluGradient<'_>,
        mut activation: impl FnMut(f32) -> (f32, f32),
    ) -> Option<[f32; WIDTH]> {
        use super::{consts::ZERO, learning::linear_backward};
        let count = WIDTH.checked_mul(HIDDEN)?;
        if gradient.gate.len() != count
            || gradient.up.len() != count
            || gradient.down.len() != count
        {
            return None;
        }
        let mut hidden = [F32_ZERO; HIDDEN];
        let mut up = [F32_ZERO; HIDDEN];
        let mut activated = [F32_ZERO; HIDDEN];
        let mut derivative = [F32_ZERO; HIDDEN];
        let mut output = [F32_ZERO; WIDTH];
        let mut index = ZERO;
        self.forward::<TILE>(
            input,
            &mut hidden,
            &mut up,
            &mut output,
            |value| {
                let (value, slope) = activation(value);
                activated[index] = value;
                derivative[index] = slope;
                index += ONE;
                value
            },
        )?;
        let mut hidden_gradient = [F32_ZERO; HIDDEN];
        linear_backward(
            &hidden,
            self.down.as_slice(),
            output_gradient,
            &mut hidden_gradient,
            gradient.down,
        )?;
        for index in ZERO..HIDDEN {
            let upstream = hidden_gradient[index];
            hidden_gradient[index] = upstream * up[index] * derivative[index];
            up[index] = upstream * activated[index];
        }
        let mut input_gradient = [F32_ZERO; WIDTH];
        let mut up_input_gradient = [F32_ZERO; WIDTH];
        linear_backward(
            input,
            self.gate.as_slice(),
            &hidden_gradient,
            &mut input_gradient,
            gradient.gate,
        )?;
        linear_backward(
            input,
            self.up.as_slice(),
            &up,
            &mut up_input_gradient,
            gradient.up,
        )?;
        for (value, up) in input_gradient.iter_mut().zip(up_input_gradient) {
            *value += up;
        }
        Some(input_gradient)
    }
}

/// SiLU and its analytical derivative, sharing one exponential evaluation.
pub fn silu_derivative(x: f32, mut exp: impl FnMut(f32) -> f32) -> (f32, f32) {
    let sigmoid = if x >= F32_ZERO {
        F32_ONE / (F32_ONE + exp(-x))
    } else {
        let exponential = exp(x);
        exponential / (F32_ONE + exponential)
    };
    let value = x * sigmoid;
    (value, sigmoid + value * (F32_ONE - sigmoid))
}
