//! Named checkpoint tensors connected to complete decoder-block math.

use crate::{payload::Payload, source::Source};
use wasm_direct_core::math::{
    block::Block, consts::*, decoder::Attention, feedforward::SwiGlu,
    weights::Encoding,
};

/// Explicit architecture/exporter names, borrowed as given. A named optional
/// norm exists in the checkpoint with the exact shape.
pub struct Names<'a> {
    pub query: &'a str,
    pub key: &'a str,
    pub value: &'a str,
    pub output: &'a str,
    pub gate: &'a str,
    pub up: &'a str,
    pub down: &'a str,
    pub attention_norm: Option<&'a str>,
    pub feedforward_norm: Option<&'a str>,
    pub query_norm: Option<&'a str>,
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

    /// Borrows the loaded tensors as a mathematical block and leaves the
    /// checkpoint bytes in place. Cache state and transcendental policy belong
    /// to its caller.
    pub fn block(
        &self,
    ) -> Option<Block<'_, WIDTH, HIDDEN, QUERIES, KEYS, HEAD, E>> {
        Some(Block {
            attention: Attention {
                query: self.query.weights(),
                key: self.key.weights(),
                value: self.value.weights(),
                output: self.output.weights(),
                query_norm: self.query_norm.as_ref(),
                key_norm: self.key_norm.as_ref(),
            },
            feedforward: SwiGlu::new(
                self.gate.weights(),
                self.up.weights(),
                self.down.weights(),
            )?,
            attention_norm: self.attention_norm.as_ref(),
            feedforward_norm: self.feedforward_norm.as_ref(),
        })
    }
}

fn matrix<'a, S: Source<'a>>(
    source: &mut S,
    name: &str,
    dimensions: [usize; MATRIX_RANK],
) -> Option<Payload<'a, MATRIX_RANK, S::Encoding>> {
    let payload = source.tensor(name)?;
    (*payload.dimensions() == dimensions).then_some(payload)
}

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
    payload.weights().decode_into(&mut values)?;
    if values.iter().any(|value| !value.is_finite()) {
        return None;
    }
    Some(Some(values))
}
