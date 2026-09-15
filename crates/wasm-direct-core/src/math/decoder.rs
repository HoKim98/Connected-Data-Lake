//! One-token decoder attention over encoded projections and caller-owned KV
//! state.

use super::{
    attention::{KeyValue, KvCache},
    consts::*,
    linear,
    transformer::{rms_norm, rotary},
    weights::{Encoding, Weights},
};

/// Platform-selected transcendental operations; no external math library is
/// required.
pub trait Math {
    fn exp(&mut self, value: f32) -> f32;
    fn pow(&mut self, base: f32, exponent: f32) -> f32;
    fn sin_cos(&mut self, angle: f32) -> (f32, f32);
    fn sqrt(&mut self, value: f32) -> f32;
}

/// Output-major projections for grouped-query attention. A missing Q/K norm
/// disables that normalization; a present norm is shared by all corresponding
/// heads, as in Qwen3. Head count and head width need not multiply to model
/// width.
pub struct Attention<
    'a,
    const WIDTH: usize,
    const QUERIES: usize,
    const KEYS: usize,
    const HEAD: usize,
    Q,
    K = Q,
    V = Q,
    O = Q,
> {
    pub query: &'a Weights<'a, Q>,
    pub key: &'a Weights<'a, K>,
    pub value: &'a Weights<'a, V>,
    pub output: &'a Weights<'a, O>,
    pub query_norm: Option<&'a [f32; HEAD]>,
    pub key_norm: Option<&'a [f32; HEAD]>,
}

impl<
    const WIDTH: usize,
    const QUERIES: usize,
    const KEYS: usize,
    const HEAD: usize,
    Q: Encoding,
    K: Encoding,
    V: Encoding,
    O: Encoding,
> Attention<'_, WIDTH, QUERIES, KEYS, HEAD, Q, K, V, O>
{
    /// Appends exactly one successful token, at position `cache.len()`.
    /// Failure preserves output and the previously visible cache prefix. A
    /// failed append may change backing bytes beyond that prefix.
    pub fn forward<const BLOCK: usize, B, M: Math>(
        &self,
        input: &[f32; WIDTH],
        cache: &mut KvCache<KEYS, HEAD, f32, B>,
        output: &mut [f32; WIDTH],
        epsilon: f32,
        rope_base: f32,
        math: &mut M,
    ) -> Option<()>
    where
        B: AsRef<[KeyValue<KEYS, HEAD>]> + AsMut<[KeyValue<KEYS, HEAD>]>,
    {
        if WIDTH == ZERO
            || QUERIES == ZERO
            || KEYS == ZERO
            || HEAD == ZERO
            || QUERIES % KEYS != ZERO
            || cache.len() == cache.capacity()
            || input.iter().any(|value| !value.is_finite())
        {
            return None;
        }
        let position = cache.len();
        let mut query = [[F32_ZERO; HEAD]; QUERIES];
        let mut token = KeyValue {
            key: [[F32_ZERO; HEAD]; KEYS],
            value: [[F32_ZERO; HEAD]; KEYS],
        };
        linear::project_dynamic::<BLOCK, _>(
            self.query,
            input,
            None,
            query.as_flattened_mut(),
        )?;
        linear::project_dynamic::<BLOCK, _>(
            self.key,
            input,
            None,
            token.key.as_flattened_mut(),
        )?;
        linear::project_dynamic::<BLOCK, _>(
            self.value,
            input,
            None,
            token.value.as_flattened_mut(),
        )?;
        transform(
            &mut query,
            self.query_norm,
            position,
            epsilon,
            rope_base,
            math,
        )?;
        transform(
            &mut token.key,
            self.key_norm,
            position,
            epsilon,
            rope_base,
            math,
        )?;
        let scale = F32_ONE / math.sqrt(HEAD as f32);
        cache.push(token)?;
        let result = (|| {
            let attended = cache.attend(&query, scale, |x| math.exp(x))?;
            let mut result = [F32_ZERO; WIDTH];
            linear::project_dynamic::<BLOCK, _>(
                self.output,
                attended.as_flattened(),
                None,
                &mut result,
            )?;
            if result.iter().any(|value| !value.is_finite()) {
                return None;
            }
            Some(result)
        })();
        match result {
            Some(result) => {
                *output = result;
                Some(())
            }
            None => {
                cache.truncate(position)?;
                None
            }
        }
    }
}

fn transform<const HEADS: usize, const WIDTH: usize>(
    heads: &mut [[f32; WIDTH]; HEADS],
    norm: Option<&[f32; WIDTH]>,
    position: usize,
    epsilon: f32,
    base: f32,
    math: &mut impl Math,
) -> Option<()> {
    // The two callbacks borrow the same math policy successively. Compute
    // frequencies first so they never need simultaneous mutable borrows.
    let mut frequencies = [F32_ZERO; WIDTH];
    if WIDTH == ZERO
        || WIDTH % MATRIX_RANK != ZERO
        || !base.is_finite()
        || base <= F32_ZERO
    {
        return None;
    }
    let half = WIDTH / MATRIX_RANK;
    for (index, frequency) in frequencies[..half].iter_mut().enumerate() {
        *frequency = math.pow(base, -(index as f32) / half as f32);
    }
    for head in heads {
        let mut normalized = *head;
        if let Some(norm) = norm {
            rms_norm(head, Some(norm), &mut normalized, epsilon, |x| {
                math.sqrt(x)
            })?;
        }
        let mut index = ZERO;
        rotary(
            &normalized,
            head,
            position,
            base,
            |_, _| {
                let frequency = frequencies[index];
                index += ONE;
                frequency
            },
            |angle| math.sin_cos(angle),
        )?;
    }
    Some(())
}
