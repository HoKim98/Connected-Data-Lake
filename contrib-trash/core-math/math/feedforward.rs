//! SwiGLU inference directly from borrowed encoded checkpoint matrices.

use super::{
    consts::*,
    linear,
    weights::{Encoding, Weights},
};

/// Output-major `gate`, `up` and `down` projections, with independent
/// encodings. Dimensions are checked before any activation buffers are written.
pub struct SwiGlu<'a, const WIDTH: usize, const HIDDEN: usize, G, U = G, D = G>
{
    gate: &'a Weights<'a, G>,
    up: &'a Weights<'a, U>,
    down: &'a Weights<'a, D>,
}

impl<
    'a,
    const WIDTH: usize,
    const HIDDEN: usize,
    G: Encoding,
    U: Encoding,
    D: Encoding,
> SwiGlu<'a, WIDTH, HIDDEN, G, U, D>
{
    pub fn new(
        gate: &'a Weights<'a, G>,
        up: &'a Weights<'a, U>,
        down: &'a Weights<'a, D>,
    ) -> Option<Self> {
        let count = WIDTH.checked_mul(HIDDEN)?;
        if gate.len() != count || up.len() != count || down.len() != count {
            return None;
        }
        Some(Self { gate, up, down })
    }

    /// Computes `down(silu(gate(input)) * up(input))` without expanding
    /// weights. Caller-owned activations are reused. Custom decoder
    /// failures may leave part of these buffers written, as in
    /// `linear::project`.
    pub fn forward<const BLOCK: usize>(
        &self,
        input: &[f32; WIDTH],
        gate: &mut [f32; HIDDEN],
        up: &mut [f32; HIDDEN],
        output: &mut [f32; WIDTH],
        mut silu: impl FnMut(f32) -> f32,
    ) -> Option<()> {
        linear::project::<WIDTH, HIDDEN, BLOCK, _>(
            self.gate, input, None, gate,
        )?;
        linear::project::<WIDTH, HIDDEN, BLOCK, _>(self.up, input, None, up)?;
        for (gate, up) in gate.iter_mut().zip(up.iter()) {
            *gate = silu(*gate) * *up;
        }
        linear::project::<HIDDEN, WIDTH, BLOCK, _>(
            self.down, gate, None, output,
        )
    }

    /// Adds the residual input, then applies an encoded output-major head.
    pub fn classify<const CLASSES: usize, const BLOCK: usize, E: Encoding>(
        &self,
        head: &Weights<'_, E>,
        input: &[f32; WIDTH],
        silu: impl FnMut(f32) -> f32,
    ) -> Option<[f32; CLASSES]> {
        if head.len() != WIDTH.checked_mul(CLASSES)? {
            return None;
        }
        let mut gate = [F32_ZERO; HIDDEN];
        let mut up = [F32_ZERO; HIDDEN];
        let mut residual = [F32_ZERO; WIDTH];
        self.forward::<BLOCK>(input, &mut gate, &mut up, &mut residual, silu)?;
        for (value, input) in residual.iter_mut().zip(input) {
            *value += input;
        }
        let mut logits = [F32_ZERO; CLASSES];
        linear::project::<WIDTH, CLASSES, BLOCK, _>(
            head,
            &residual,
            None,
            &mut logits,
        )?;
        Some(logits)
    }
}
