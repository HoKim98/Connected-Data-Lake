//! Named checkpoint tensors connected to complete decoder-block math.

use crate::{
    consts::{F32_ZERO, MATRIX_RANK, ONE, ZERO},
    payload::{Encoding, Payload},
    source::Source,
};

/// Explicit architecture/exporter names, borrowed as given. A named optional
/// norm exists in the checkpoint with the exact shape.
pub struct Names<'a> {
    /// The attention query projection.
    pub query: &'a str,

    /// The attention key projection.
    pub key: &'a str,

    /// The attention value projection.
    pub value: &'a str,

    /// The attention output projection.
    pub output: &'a str,

    /// The feed-forward gate projection.
    pub gate: &'a str,

    /// The feed-forward up projection.
    pub up: &'a str,

    /// The feed-forward down projection.
    pub down: &'a str,

    /// The norm before attention, when the layer carries one.
    pub attention_norm: Option<&'a str>,

    /// The norm before the feed-forward block, when the layer carries one.
    pub feedforward_norm: Option<&'a str>,

    /// The per-head query norm, when the layer carries one.
    pub query_norm: Option<&'a str>,

    /// The per-head key norm, when the layer carries one.
    pub key_norm: Option<&'a str>,
}

/// Encoded matrices remain borrowed. Only the small norm vectors are decoded
/// once during loading. Runtime `Dtype` allows each matrix to differ in
/// encoding.
pub struct Layer<
    'a,
    const WIDTH: usize,
    const HIDDEN: usize,
    const QUERIES: usize,
    const KEYS: usize,
    const HEAD: usize,
    E,
> {
    query: Payload<'a, MATRIX_RANK, E>,
    key: Payload<'a, MATRIX_RANK, E>,
    value: Payload<'a, MATRIX_RANK, E>,
    output: Payload<'a, MATRIX_RANK, E>,
    gate: Payload<'a, MATRIX_RANK, E>,
    up: Payload<'a, MATRIX_RANK, E>,
    down: Payload<'a, MATRIX_RANK, E>,
    attention_norm: Option<[f32; WIDTH]>,
    feedforward_norm: Option<[f32; WIDTH]>,
    query_norm: Option<[f32; HEAD]>,
    key_norm: Option<[f32; HEAD]>,
}

impl<
    'a,
    const WIDTH: usize,
    const HIDDEN: usize,
    const QUERIES: usize,
    const KEYS: usize,
    const HEAD: usize,
    E: Encoding,
> Layer<'a, WIDTH, HIDDEN, QUERIES, KEYS, HEAD, E>
{
    /// Resolves every named matrix and norm with its exact shape.
    pub fn new(
        source: &mut impl Source<'a, Encoding = E>,
        names: &Names<'_>,
    ) -> Option<Self> {
        if WIDTH == ZERO
            || HIDDEN == ZERO
            || QUERIES == ZERO
            || KEYS == ZERO
            || HEAD == ZERO
            || HEAD % MATRIX_RANK != ZERO
            || QUERIES % KEYS != ZERO
        {
            return None;
        }
        let queries = QUERIES.checked_mul(HEAD)?;
        let keys = KEYS.checked_mul(HEAD)?;
        Some(Self {
            query: matrix(source, names.query, [queries, WIDTH])?,
            key: matrix(source, names.key, [keys, WIDTH])?,
            value: matrix(source, names.value, [keys, WIDTH])?,
            output: matrix(source, names.output, [WIDTH, queries])?,
            gate: matrix(source, names.gate, [HIDDEN, WIDTH])?,
            up: matrix(source, names.up, [HIDDEN, WIDTH])?,
            down: matrix(source, names.down, [WIDTH, HIDDEN])?,
            attention_norm: norm(source, names.attention_norm)?,
            feedforward_norm: norm(source, names.feedforward_norm)?,
            query_norm: norm(source, names.query_norm)?,
            key_norm: norm(source, names.key_norm)?,
        })
    }

    /// Borrows the loaded tensors as one decoder block and leaves the
    /// checkpoint bytes in place. Cache state and transcendental policy belong
    /// to its caller.
    pub fn block(&self) -> Block<'_, 'a, WIDTH, HEAD, E> {
        Block {
            query: &self.query,
            key: &self.key,
            value: &self.value,
            output: &self.output,
            gate: &self.gate,
            up: &self.up,
            down: &self.down,
            attention_norm: self.attention_norm.as_ref(),
            feedforward_norm: self.feedforward_norm.as_ref(),
            query_norm: self.query_norm.as_ref(),
            key_norm: self.key_norm.as_ref(),
        }
    }
}

/// The tensors of one decoder block borrowed from its [`Layer`]: the
/// attention projections, the gated feed-forward projections and the norms.
pub struct Block<'b, 'a, const WIDTH: usize, const HEAD: usize, E> {
    /// The query projection.
    pub query: &'b Payload<'a, MATRIX_RANK, E>,
    /// The key projection.
    pub key: &'b Payload<'a, MATRIX_RANK, E>,
    /// The value projection.
    pub value: &'b Payload<'a, MATRIX_RANK, E>,
    /// The attention output projection.
    pub output: &'b Payload<'a, MATRIX_RANK, E>,
    /// The feed-forward gate projection.
    pub gate: &'b Payload<'a, MATRIX_RANK, E>,
    /// The feed-forward up projection.
    pub up: &'b Payload<'a, MATRIX_RANK, E>,
    /// The feed-forward down projection.
    pub down: &'b Payload<'a, MATRIX_RANK, E>,
    /// The norm before the attention, when the layer carries one.
    pub attention_norm: Option<&'b [f32; WIDTH]>,
    /// The norm before the feed-forward block, when the layer carries one.
    pub feedforward_norm: Option<&'b [f32; WIDTH]>,
    /// The norm of each query head, when the layer carries one.
    pub query_norm: Option<&'b [f32; HEAD]>,
    /// The norm of each key head, when the layer carries one.
    pub key_norm: Option<&'b [f32; HEAD]>,
}

/// Resolves one matrix and holds it to its exact shape.
fn matrix<'a, S: Source<'a>>(
    source: &mut S,
    name: &str,
    dimensions: [usize; MATRIX_RANK],
) -> Option<Payload<'a, MATRIX_RANK, S::Encoding>> {
    let payload = source.tensor(name)?;
    (*payload.dimensions() == dimensions).then_some(payload)
}

/// Decodes one optional norm vector of `WIDTH` finite values.
fn norm<'a, const WIDTH: usize, S: Source<'a>>(
    source: &mut S,
    name: Option<&str>,
) -> Option<Option<[f32; WIDTH]>> {
    let Some(name) = name else {
        return Some(None);
    };
    let payload = source.tensor::<ONE>(name)?;
    if payload.dimensions() != &[WIDTH] {
        return None;
    }
    let mut values = [F32_ZERO; WIDTH];
    payload.decode_into(&mut values)?;
    if values.iter().any(|value| !value.is_finite()) {
        return None;
    }
    Some(Some(values))
}
