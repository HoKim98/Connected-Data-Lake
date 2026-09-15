//! Grouped-query decoding with bounded, caller-owned key/value storage.

use core::marker::PhantomData;

use super::consts::{F32_ONE, F32_ZERO, ONE, ZERO};

/// One token's key/value heads; keys have already been normalized and rotated.
#[derive(Clone, Copy, Debug)]
pub struct KeyValue<const HEADS: usize, const WIDTH: usize, T = f32> {
    pub key: [[T; WIDTH]; HEADS],
    pub value: [[T; WIDTH]; HEADS],
}

/// Append-only cache for one decoder layer. An array storage type fixes its
/// capacity at compile time; a borrowed slice supplies runtime capacity.
/// Only the initialized prefix is visible, including after clearing the cache.
#[derive(Debug)]
pub struct KvCache<const HEADS: usize, const WIDTH: usize, T, B> {
    storage: B,
    len: usize,
    element: PhantomData<T>,
}

impl<const HEADS: usize, const WIDTH: usize, T, B> KvCache<HEADS, WIDTH, T, B>
where
    B: AsRef<[KeyValue<HEADS, WIDTH, T>]>,
{
    /// Starts an empty cache over initialized storage, without allocation.
    pub fn new(storage: B) -> Self {
        Self {
            storage,
            len: ZERO,
            element: PhantomData,
        }
    }

    pub fn capacity(&self) -> usize {
        self.storage.as_ref().len()
    }

    /// Discards the visible prefix. Does not erase the backing bytes.
    pub fn clear(&mut self) {
        self.len = ZERO;
    }

    pub fn is_empty(&self) -> bool {
        self.len == ZERO
    }

    pub fn len(&self) -> usize {
        self.len
    }

    /// Rewinds a speculative suffix without touching earlier tokens.
    /// Extending the prefix is rejected; only `push` can initialize a token.
    pub fn truncate(&mut self, len: usize) -> Option<()> {
        if len > self.len {
            return None;
        }
        self.len = len;
        Some(())
    }

    pub fn tokens(&self) -> &[KeyValue<HEADS, WIDTH, T>] {
        &self.storage.as_ref()[..self.len]
    }
}

impl<const HEADS: usize, const WIDTH: usize, T, B> KvCache<HEADS, WIDTH, T, B>
where
    B: AsRef<[KeyValue<HEADS, WIDTH, T>]> + AsMut<[KeyValue<HEADS, WIDTH, T>]>,
{
    /// Appends a token and returns its position. A full cache is unchanged.
    pub fn push(&mut self, token: KeyValue<HEADS, WIDTH, T>) -> Option<usize> {
        let position = self.len;
        let next = position.checked_add(ONE)?;
        *self.storage.as_mut().get_mut(position)? = token;
        self.len = next;
        Some(position)
    }
}

impl<const HEADS: usize, const WIDTH: usize, B> KvCache<HEADS, WIDTH, f32, B>
where
    B: AsRef<[KeyValue<HEADS, WIDTH>]>,
{
    /// Attends one query token to the initialized prefix. Append the current
    /// token first for causal decoding; future capacity is never observed.
    /// Consecutive groups of query heads share one KV head.
    ///
    /// Online softmax rescales the sum and weighted values whenever its maximum
    /// changes, using O(query-heads * head-width) output storage and no score
    /// matrix. Exponential arguments are non-positive. Non-finite arithmetic,
    /// invalid head ratios and empty prefixes return `None`.
    pub fn attend<const QUERIES: usize>(
        &self,
        query: &[[f32; WIDTH]; QUERIES],
        scale: f32,
        mut exp: impl FnMut(f32) -> f32,
    ) -> Option<[[f32; WIDTH]; QUERIES]> {
        if HEADS == ZERO
            || WIDTH == ZERO
            || QUERIES == ZERO
            || QUERIES % HEADS != ZERO
            || self.is_empty()
            || !scale.is_finite()
            || scale <= F32_ZERO
        {
            return None;
        }
        let group = QUERIES / HEADS;
        let mut result = [[F32_ZERO; WIDTH]; QUERIES];
        for (head, query) in query.iter().enumerate() {
            if query.iter().any(|value| !value.is_finite()) {
                return None;
            }
            let kv = head / group;
            let mut maximum: Option<f32> = None;
            let mut sum = F32_ZERO;
            for token in self.tokens() {
                let mut score = F32_ZERO;
                for (&query, &key) in query.iter().zip(&token.key[kv]) {
                    score += query * key;
                }
                score *= scale;
                if !score.is_finite() {
                    return None;
                }
                let next = maximum.map_or(score, |value| value.max(score));
                let previous =
                    maximum.map_or(F32_ZERO, |value| exp(value - next));
                let weight = exp(score - next);
                if !previous.is_finite()
                    || !weight.is_finite()
                    || previous < F32_ZERO
                    || weight < F32_ZERO
                {
                    return None;
                }
                sum = sum * previous + weight;
                for (answer, &value) in
                    result[head].iter_mut().zip(&token.value[kv])
                {
                    *answer = *answer * previous + weight * value;
                    if !answer.is_finite() {
                        return None;
                    }
                }
                maximum = Some(next);
            }
            if !sum.is_finite() || sum <= F32_ZERO {
                return None;
            }
            let reciprocal = F32_ONE / sum;
            for answer in &mut result[head] {
                *answer *= reciprocal;
                if !answer.is_finite() {
                    return None;
                }
            }
        }
        Some(result)
    }
}
