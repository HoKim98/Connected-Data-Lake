//! Pre-normalized decoder blocks with transactional one-token KV updates.

use super::{
    attention::{KeyValue, KvCache},
    consts::*,
    decoder::{Attention, Math},
    embedding::Vocabulary,
    feedforward::SwiGlu,
    linear,
    neural::silu,
    transformer::rms_norm,
    weights::{Encoding, Weights},
};

/// RMSNorm → attention → residual → RMSNorm → SwiGLU → residual.
/// Missing normalization weights mean unit scaling, not skipped normalization.
/// Every projection may select its own static or runtime encoding.
pub struct Block<
    'a,
    const WIDTH: usize,
    const HIDDEN: usize,
    const QUERIES: usize,
    const KEYS: usize,
    const HEAD: usize,
    Q,
    K = Q,
    V = Q,
    O = Q,
    G = Q,
    U = G,
    D = G,
> {
    pub attention: Attention<'a, WIDTH, QUERIES, KEYS, HEAD, Q, K, V, O>,
    pub feedforward: SwiGlu<'a, WIDTH, HIDDEN, G, U, D>,
    pub attention_norm: Option<&'a [f32; WIDTH]>,
    pub feedforward_norm: Option<&'a [f32; WIDTH]>,
}

impl<
    const WIDTH: usize,
    const HIDDEN: usize,
    const QUERIES: usize,
    const KEYS: usize,
    const HEAD: usize,
    Q: Encoding,
    K: Encoding,
    V: Encoding,
    O: Encoding,
    G: Encoding,
    U: Encoding,
    D: Encoding,
> Block<'_, WIDTH, HIDDEN, QUERIES, KEYS, HEAD, Q, K, V, O, G, U, D>
{
    /// A successful block commits one token and its output together. Any
    /// `None` result preserves output and rewinds the visible KV prefix to its
    /// entry length. Unused cache backing bytes are not erased on rollback.
    pub fn forward<const DECODE: usize, B, M: Math>(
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
        let position = cache.len();
        let result = (|| {
            let mut normalized = [F32_ZERO; WIDTH];
            rms_norm(
                input,
                self.attention_norm,
                &mut normalized,
                epsilon,
                |x| math.sqrt(x),
            )?;
            let mut residual = [F32_ZERO; WIDTH];
            self.attention.forward::<DECODE, _, _>(
                &normalized,
                cache,
                &mut residual,
                epsilon,
                rope_base,
                math,
            )?;
            for (value, input) in residual.iter_mut().zip(input) {
                *value += input;
            }
            rms_norm(
                &residual,
                self.feedforward_norm,
                &mut normalized,
                epsilon,
                |x| math.sqrt(x),
            )?;
            let mut gate = [F32_ZERO; HIDDEN];
            let mut up = [F32_ZERO; HIDDEN];
            let mut transformed = [F32_ZERO; WIDTH];
            self.feedforward.forward::<DECODE>(
                &normalized,
                &mut gate,
                &mut up,
                &mut transformed,
                |x| silu(x, |x| math.exp(x)),
            )?;
            for (value, residual) in transformed.iter_mut().zip(residual) {
                *value += residual;
                if !value.is_finite() {
                    return None;
                }
            }
            Some(transformed)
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

    /// Runs a runtime-sized stack; an array supplies a const layer count.
    /// All layer caches must begin at the same position and have spare
    /// capacity. Failure rewinds every layer, including layers that already
    /// succeeded.
    pub fn forward_stack<const DECODE: usize, B, M: Math>(
        layers: &[Self],
        input: &[f32; WIDTH],
        caches: &mut [KvCache<KEYS, HEAD, f32, B>],
        output: &mut [f32; WIDTH],
        epsilon: f32,
        rope_base: f32,
        math: &mut M,
    ) -> Option<()>
    where
        B: AsRef<[KeyValue<KEYS, HEAD>]> + AsMut<[KeyValue<KEYS, HEAD>]>,
    {
        let position = Self::position(layers.len(), caches)?;
        if input.iter().any(|x| !x.is_finite()) {
            return None;
        }
        let mut current = *input;
        let mut next = [F32_ZERO; WIDTH];
        for (layer, cache) in layers.iter().zip(caches.iter_mut()) {
            if layer
                .forward::<DECODE, _, _>(
                    &current, cache, &mut next, epsilon, rope_base, math,
                )
                .is_none()
            {
                for cache in caches {
                    cache.truncate(position)?;
                }
                return None;
            }
            core::mem::swap(&mut current, &mut next);
        }
        *output = current;
        Some(())
    }

    /// Embedding → complete decoder stack → final RMSNorm → vocabulary logits.
    /// Pass the embedding weights as `head` to tie the two matrices. A failed
    /// final norm or head projection rolls back every layer's new KV token.
    pub fn token<
        const VOCABULARY: usize,
        const DECODE: usize,
        B,
        M: Math,
        EMB: Encoding,
        OUT: Encoding,
    >(
        layers: &[Self],
        embedding: &Weights<'_, EMB>,
        head: &Weights<'_, OUT>,
        final_norm: Option<&[f32; WIDTH]>,
        token: usize,
        caches: &mut [KvCache<KEYS, HEAD, f32, B>],
        epsilon: f32,
        rope_base: f32,
        math: &mut M,
    ) -> Option<[f32; VOCABULARY]>
    where
        B: AsRef<[KeyValue<KEYS, HEAD>]> + AsMut<[KeyValue<KEYS, HEAD>]>,
    {
        let position = Self::position(layers.len(), caches)?;
        let embedding = Vocabulary::<VOCABULARY, WIDTH, _>::new(
            embedding,
            [VOCABULARY, WIDTH],
        )?;
        if head.len() != WIDTH.checked_mul(VOCABULARY)? {
            return None;
        }
        let result = (|| {
            let mut input = [F32_ZERO; WIDTH];
            embedding.lookup(token, &mut input)?;
            let mut hidden = [F32_ZERO; WIDTH];
            Self::forward_stack::<DECODE, _, _>(
                layers,
                &input,
                caches,
                &mut hidden,
                epsilon,
                rope_base,
                math,
            )?;
            rms_norm(&hidden, final_norm, &mut input, epsilon, |x| {
                math.sqrt(x)
            })?;
            let mut logits = [F32_ZERO; VOCABULARY];
            linear::project::<WIDTH, VOCABULARY, DECODE, _>(
                head,
                &input,
                None,
                &mut logits,
            )?;
            if logits.iter().any(|x| !x.is_finite()) {
                return None;
            }
            Some(logits)
        })();
        if result.is_none() {
            for cache in caches {
                cache.truncate(position)?;
            }
        }
        result
    }

    fn position<B>(
        layers: usize,
        caches: &[KvCache<KEYS, HEAD, f32, B>],
    ) -> Option<usize>
    where
        B: AsRef<[KeyValue<KEYS, HEAD>]>,
    {
        if layers != caches.len() {
            return None;
        }
        let position = caches.first().map_or(ZERO, KvCache::len);
        caches
            .iter()
            .all(|cache| {
                cache.len() == position && cache.len() < cache.capacity()
            })
            .then_some(position)
    }
}
