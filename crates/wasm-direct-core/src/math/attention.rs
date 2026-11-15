//! Grouped-query decoding with bounded, caller-owned key/value storage.
//!
//! [`KvCache`] holds one layer's prefix and [`KvCache::attend`] walks it with
//! an online softmax. [`softmax_with_sink`] is the other shape the
//! open-weight releases use, where a learned per-head logit joins the
//! softmax and then keeps its share of the probability mass.

use core::marker::PhantomData;

use super::consts::{F32_ONE, F32_ZERO, ONE, ZERO};

/// A portable bfloat16 cache element. Computation still uses binary32 values.
#[repr(transparent)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Bfloat16(pub u16);

impl Bfloat16 {
    pub fn from_f32(value: f32) -> Option<Self> {
        if !value.is_finite() {
            return None;
        }
        let bits = value.to_bits();
        let rounded = bits.wrapping_add(0x7fff + ((bits >> 16) & 1));
        let mut result = (rounded >> 16) as u16;
        if result & 0x7f80 == 0x7f80 {
            return None;
        }
        if result & 0x7f80 == 0 {
            result &= 0x8000;
        }
        Some(Self(result))
    }

    pub fn to_f32(self) -> f32 {
        f32::from_bits(u32::from(self.0) << 16)
    }
}

/// Scalar representation used by a decoder cache.
pub trait CacheScalar: Copy {
    fn to_f32(self) -> f32;

    /// Answers the values of `tokens` in their order as binary32 values,
    /// where the cache holds binary32 values.
    fn binary32<const HEADS: usize, const WIDTH: usize>(
        _tokens: &[KeyValue<HEADS, WIDTH, Self>],
    ) -> Option<&[f32]> {
        None
    }
}

impl CacheScalar for f32 {
    fn to_f32(self) -> f32 {
        self
    }

    fn binary32<const HEADS: usize, const WIDTH: usize>(
        tokens: &[KeyValue<HEADS, WIDTH, Self>],
    ) -> Option<&[f32]> {
        let count = size_of_val(tokens) / size_of::<f32>();
        // SAFETY: a token is `repr(C)` and holds two arrays of `f32` alone,
        // so `tokens` is `count` values of `f32` with no padding, aligned for
        // `f32`.
        Some(unsafe {
            ::core::slice::from_raw_parts(tokens.as_ptr().cast(), count)
        })
    }
}

impl CacheScalar for Bfloat16 {
    fn to_f32(self) -> f32 {
        self.to_f32()
    }
}

/// One token's key/value heads; keys have already been normalized and rotated.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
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

    /// Copies one token through scalar stores into the caller-owned cache.
    pub fn push_from(
        &mut self,
        token: &KeyValue<HEADS, WIDTH, T>,
    ) -> Option<usize>
    where
        T: Copy,
    {
        let position = self.len;
        let next = position.checked_add(ONE)?;
        let slot = self.storage.as_mut().get_mut(position)?;
        for (target, source) in slot.key.iter_mut().zip(&token.key) {
            for (target, source) in target.iter_mut().zip(source) {
                *target = *source;
            }
        }
        for (target, source) in slot.value.iter_mut().zip(&token.value) {
            for (target, source) in target.iter_mut().zip(source) {
                *target = *source;
            }
        }
        self.len = next;
        Some(position)
    }
}

impl<const HEADS: usize, const WIDTH: usize, B>
    KvCache<HEADS, WIDTH, Bfloat16, B>
where
    B: AsRef<[KeyValue<HEADS, WIDTH, Bfloat16>]>
        + AsMut<[KeyValue<HEADS, WIDTH, Bfloat16>]>,
{
    /// Appends one binary32 token while storing each component as bfloat16.
    /// A rejected component leaves the cache and its visible length intact.
    pub fn push_from_f32(
        &mut self,
        token: &KeyValue<HEADS, WIDTH>,
    ) -> Option<usize> {
        let position = self.len;
        let next = position.checked_add(ONE)?;
        self.storage.as_ref().get(position)?;
        for (&key, &value) in token
            .key
            .as_flattened()
            .iter()
            .zip(token.value.as_flattened())
        {
            Bfloat16::from_f32(key)?;
            Bfloat16::from_f32(value)?;
        }
        let slot = self.storage.as_mut().get_mut(position)?;
        for (target, source) in slot
            .key
            .as_flattened_mut()
            .iter_mut()
            .zip(token.key.as_flattened())
        {
            *target = Bfloat16::from_f32(*source)?;
        }
        for (target, source) in slot
            .value
            .as_flattened_mut()
            .iter_mut()
            .zip(token.value.as_flattened())
        {
            *target = Bfloat16::from_f32(*source)?;
        }
        self.len = next;
        Some(position)
    }
}

impl<const HEADS: usize, const WIDTH: usize, T, B> KvCache<HEADS, WIDTH, T, B>
where
    T: CacheScalar,
    B: AsRef<[KeyValue<HEADS, WIDTH, T>]>,
{
    /// Attends one query token to the initialized prefix. Append the current
    /// token first for causal decoding; future capacity is never observed.
    /// Consecutive groups of query heads share one KV head.
    ///
    /// Online softmax rescales the sum and weighted values whenever its maximum
    /// changes, using O(query-heads * head-width) output storage and no score
    /// matrix. Exponential arguments are non-positive. Non-finite arithmetic,
    /// invalid head ratios and empty prefixes return `None`.
    pub fn attend_into<const QUERIES: usize>(
        &self,
        query: &[[f32; WIDTH]; QUERIES],
        scale: f32,
        output: &mut [[f32; WIDTH]; QUERIES],
        exp: impl FnMut(f32) -> f32,
    ) -> Option<()> {
        let tokens = self.tokens();
        cfg_select! {
            all(
                not(feature = "polyasm-portable-math"),
                target_abi = "polyasm"
            ) => {
                if let Some(cache) = T::binary32(tokens)
                    && tokens.len() > ONE
                {
                    return attend_blocks::<HEADS, WIDTH, QUERIES>(
                        tokens.len(),
                        query,
                        scale,
                        output,
                        exp,
                        Some(cache),
                        |index, head, column| {
                            tokens[index].key[head][column].to_f32()
                        },
                        |index, head, column| {
                            tokens[index].value[head][column].to_f32()
                        },
                    );
                }
            }
            _ => {}
        }
        attend_cache_into::<HEADS, WIDTH, QUERIES>(
            tokens.len(),
            query,
            scale,
            output,
            exp,
            |index, head, column| tokens[index].key[head][column].to_f32(),
            |index, head, column| tokens[index].value[head][column].to_f32(),
        )
    }

    /// Answers one causal query with an owned result array.
    pub fn attend<const QUERIES: usize>(
        &self,
        query: &[[f32; WIDTH]; QUERIES],
        scale: f32,
        exp: impl FnMut(f32) -> f32,
    ) -> Option<[[f32; WIDTH]; QUERIES]> {
        let mut output = [[F32_ZERO; WIDTH]; QUERIES];
        self.attend_into(query, scale, &mut output, exp)?;
        Some(output)
    }
}

fn attend_cache_into<
    const HEADS: usize,
    const WIDTH: usize,
    const QUERIES: usize,
>(
    length: usize,
    query: &[[f32; WIDTH]; QUERIES],
    scale: f32,
    output: &mut [[f32; WIDTH]; QUERIES],
    mut exp: impl FnMut(f32) -> f32,
    mut key: impl FnMut(usize, usize, usize) -> f32,
    mut value: impl FnMut(usize, usize, usize) -> f32,
) -> Option<()> {
    if HEADS == ZERO
        || WIDTH == ZERO
        || QUERIES == ZERO
        || QUERIES % HEADS != ZERO
        || length == ZERO
        || !scale.is_finite()
        || scale <= F32_ZERO
    {
        return None;
    }
    cfg_select! {
        all(
            not(feature = "polyasm-portable-math"),
            target_abi = "polyasm"
        ) => {
            if length > ONE {
                return attend_blocks::<HEADS, WIDTH, QUERIES>(
                    length, query, scale, output, exp, None, key, value,
                );
            }
            if length == ONE {
                return attend_one::<HEADS, WIDTH, QUERIES>(
                    query, scale, output, exp, key, value,
                );
            }
        }
        _ => {}
    }
    let group = QUERIES / HEADS;
    for row in output.iter_mut() {
        row.fill(F32_ZERO);
    }
    for (head, query) in query.iter().enumerate() {
        if query.iter().any(|value| !value.is_finite()) {
            return None;
        }
        let kv = head / group;
        let mut maximum: Option<f32> = None;
        let mut sum = F32_ZERO;
        for token in 0..length {
            let mut score = F32_ZERO;
            for (column, &query) in query.iter().enumerate() {
                score += query * key(token, kv, column);
            }
            score *= scale;
            if !score.is_finite() {
                return None;
            }
            let next = maximum.map_or(score, |value| value.max(score));
            let previous = maximum.map_or(F32_ZERO, |value| exp(value - next));
            let weight = exp(score - next);
            if !previous.is_finite()
                || !weight.is_finite()
                || previous < F32_ZERO
                || weight < F32_ZERO
            {
                return None;
            }
            sum = sum * previous + weight;
            for (column, answer) in output[head].iter_mut().enumerate() {
                *answer =
                    *answer * previous + weight * value(token, kv, column);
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
        for answer in &mut output[head] {
            *answer *= reciprocal;
            if !answer.is_finite() {
                return None;
            }
        }
    }
    Some(())
}

/// Carries [`attend_cache_into`] on PolyASM over two tokens or more: the
/// tokens of each query head run in blocks of `ATTENTION_TOKENS`, whose
/// scores and weighted values are products of the matrix extension set, over
/// the key and value rows of `cache` in place where it holds the values of a
/// binary32 cache, and whose exponentials run in one loop, the scores of a
/// block of `ATTENTION_TOKENS` or `ATTENTION_PART` tokens through
/// [`soften`] over that fixed count.
#[cfg(all(not(feature = "polyasm-portable-math"), target_abi = "polyasm"))]
fn attend_blocks<
    const HEADS: usize,
    const WIDTH: usize,
    const QUERIES: usize,
>(
    length: usize,
    query: &[[f32; WIDTH]; QUERIES],
    scale: f32,
    output: &mut [[f32; WIDTH]; QUERIES],
    mut exp: impl FnMut(f32) -> f32,
    cache: Option<&[f32]>,
    mut key: impl FnMut(usize, usize, usize) -> f32,
    mut value: impl FnMut(usize, usize, usize) -> f32,
) -> Option<()> {
    let group = QUERIES / HEADS;
    let stride = cache.map_or(ZERO, |cache| cache.len() / length);
    let mut block = [F32_ZERO; super::consts::ATTENTION_TOKENS];
    let mut rows = [[F32_ZERO; WIDTH]; super::consts::ATTENTION_TOKENS];
    let mut sums = [F32_ZERO; WIDTH];
    for row in output.iter_mut() {
        row.fill(F32_ZERO);
    }
    for (head, query) in query.iter().enumerate() {
        let finite = query.iter().fold(true, |all, x| all & x.is_finite());
        if !finite {
            return None;
        }
        let kv = head / group;
        let mut maximum: Option<f32> = None;
        let mut sum = F32_ZERO;
        for first in (ZERO..length).step_by(block.len()) {
            let count = block.len().min(length - first);
            let scores = &mut block[..count];
            let lines = &mut rows[..count];
            let span = (count - ONE) * stride + WIDTH;
            let (keys, across) = match cache {
                Some(cache) => {
                    let start = first * stride + kv * WIDTH;
                    (&cache[start..][..span], stride)
                }
                None => {
                    for (token, row) in (first..).zip(lines.iter_mut()) {
                        *row = core::array::from_fn(|at| key(token, kv, at));
                    }
                    (lines.as_flattened(), WIDTH)
                }
            };
            let shape = polyasm_plugin_matrix::Shape {
                rows: count,
                columns: ONE,
                depth: WIDTH,
                strides: [across, ONE, ONE],
            };
            polyasm_plugin_matrix::__gemm_f32(shape, keys, query, scores);
            let (next, previous) = if count == super::consts::ATTENTION_TOKENS {
                let whole = &mut scores[..super::consts::ATTENTION_TOKENS];
                soften(whole, scale, maximum, &mut sum, &mut exp)?
            } else if count == super::consts::ATTENTION_PART {
                let part = &mut scores[..super::consts::ATTENTION_PART];
                soften(part, scale, maximum, &mut sum, &mut exp)?
            } else {
                for score in scores.iter_mut() {
                    *score *= scale;
                }
                let finite =
                    scores.iter().fold(true, |all, x| all & x.is_finite());
                if !finite {
                    return None;
                }
                let lowest = maximum.unwrap_or(f32::NEG_INFINITY);
                let next = scores
                    .iter()
                    .fold(lowest, |best, &x| if x > best { x } else { best });
                let previous =
                    maximum.map_or(F32_ZERO, |value| exp(value - next));
                for score in scores.iter_mut() {
                    *score = exp(*score - next);
                }
                let kept = scores.iter().fold(true, |all, weight| {
                    all & weight.is_finite() & (*weight >= F32_ZERO)
                });
                if !kept || !previous.is_finite() || previous < F32_ZERO {
                    return None;
                }
                sum = scores
                    .iter()
                    .fold(sum * previous, |total, weight| total + weight);
                (next, previous)
            };
            let (values, down) = match cache {
                Some(cache) => {
                    let start = first * stride + (HEADS + kv) * WIDTH;
                    (&cache[start..][..span], stride)
                }
                None => {
                    for (token, row) in (first..).zip(lines.iter_mut()) {
                        *row = core::array::from_fn(|at| value(token, kv, at));
                    }
                    (lines.as_flattened(), WIDTH)
                }
            };
            let shape = polyasm_plugin_matrix::Shape {
                rows: ONE,
                columns: WIDTH,
                depth: count,
                strides: [count, down, WIDTH],
            };
            polyasm_plugin_matrix::__gemm_f32(shape, scores, values, &mut sums);
            for (answer, &part) in output[head].iter_mut().zip(&sums) {
                *answer = *answer * previous + part;
            }
            let answers = output[head].iter();
            if !answers.fold(true, |all, answer| all & answer.is_finite()) {
                return None;
            }
            maximum = Some(next);
        }
        if !sum.is_finite() || sum <= F32_ZERO {
            return None;
        }
        let reciprocal = F32_ONE / sum;
        for answer in &mut output[head] {
            *answer *= reciprocal;
        }
        let answers = output[head].iter();
        if !answers.fold(true, |all, answer| all & answer.is_finite()) {
            return None;
        }
    }
    Some(())
}

/// Takes one block of [`attend_blocks`] over `scores`: scales each score,
/// checks them and takes their peak past `maximum` in one loop, then replaces
/// each score with its exponential past the peak, checks it and adds it into
/// `sum`, rescaled by the exponential of `maximum` past the peak, in another;
/// answers the peak and that exponential.
#[cfg(all(not(feature = "polyasm-portable-math"), target_abi = "polyasm"))]
#[inline(always)]
fn soften(
    scores: &mut [f32],
    scale: f32,
    maximum: Option<f32>,
    sum: &mut f32,
    exp: &mut impl FnMut(f32) -> f32,
) -> Option<(f32, f32)> {
    let mut finite = true;
    let mut next = maximum.unwrap_or(f32::NEG_INFINITY);
    for score in scores.iter_mut() {
        *score *= scale;
        finite &= score.is_finite();
        next = if *score > next { *score } else { next };
    }
    if !finite {
        return None;
    }
    let previous = maximum.map_or(F32_ZERO, |value| exp(value - next));
    let mut kept = true;
    *sum *= previous;
    for score in scores.iter_mut() {
        *score = exp(*score - next);
        kept &= score.is_finite() & (*score >= F32_ZERO);
        *sum += *score;
    }
    if !kept || !previous.is_finite() || previous < F32_ZERO {
        return None;
    }
    Some((next, previous))
}

/// Carries [`attend_cache_into`] on PolyASM over one token: the scores of
/// the query heads sum their products side by side, column after column,
/// each in the order of its columns, and the answers of each head take their
/// checks in one fold.
#[cfg(all(not(feature = "polyasm-portable-math"), target_abi = "polyasm"))]
fn attend_one<const HEADS: usize, const WIDTH: usize, const QUERIES: usize>(
    query: &[[f32; WIDTH]; QUERIES],
    scale: f32,
    output: &mut [[f32; WIDTH]; QUERIES],
    mut exp: impl FnMut(f32) -> f32,
    mut key: impl FnMut(usize, usize, usize) -> f32,
    mut value: impl FnMut(usize, usize, usize) -> f32,
) -> Option<()> {
    let group = QUERIES / HEADS;
    for row in output.iter_mut() {
        row.fill(F32_ZERO);
    }
    let queries = query.as_flattened().iter();
    if !queries.fold(true, |all, x| all & x.is_finite()) {
        return None;
    }
    let mut scores = [F32_ZERO; QUERIES];
    for column in ZERO..WIDTH {
        for (head, score) in scores.iter_mut().enumerate() {
            *score += query[head][column] * key(ZERO, head / group, column);
        }
    }
    for (head, mut score) in scores.into_iter().enumerate() {
        score *= scale;
        if !score.is_finite() {
            return None;
        }
        let previous = F32_ZERO;
        let weight = exp(score - score);
        if !weight.is_finite() || weight < F32_ZERO {
            return None;
        }
        let sum = F32_ZERO * previous + weight;
        let mut finite = true;
        for (column, answer) in output[head].iter_mut().enumerate() {
            *answer =
                *answer * previous + weight * value(ZERO, head / group, column);
            finite &= answer.is_finite();
        }
        if !finite || !sum.is_finite() || sum <= F32_ZERO {
            return None;
        }
        let reciprocal = F32_ONE / sum;
        for answer in &mut output[head] {
            *answer *= reciprocal;
            finite &= answer.is_finite();
        }
        if !finite {
            return None;
        }
    }
    Some(())
}

/// Key and value arrays with distinct backing storage and one shared prefix.
/// Both arrays keep their token positions stable across append and rewind.
#[derive(Debug)]
pub struct SplitKvCache<const HEADS: usize, const WIDTH: usize, T, B> {
    keys: B,
    values: B,
    len: usize,
    element: PhantomData<T>,
}

impl<const HEADS: usize, const WIDTH: usize, T, B>
    SplitKvCache<HEADS, WIDTH, T, B>
where
    B: AsRef<[[[T; WIDTH]; HEADS]]>,
{
    pub fn new(keys: B, values: B) -> Option<Self> {
        if keys.as_ref().len() != values.as_ref().len() {
            return None;
        }
        Some(Self {
            keys,
            values,
            len: ZERO,
            element: PhantomData,
        })
    }

    pub fn capacity(&self) -> usize {
        self.keys.as_ref().len()
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == ZERO
    }

    pub fn clear(&mut self) {
        self.len = ZERO;
    }

    pub fn truncate(&mut self, len: usize) -> Option<()> {
        if len > self.len {
            return None;
        }
        self.len = len;
        Some(())
    }

    pub fn keys(&self) -> &[[[T; WIDTH]; HEADS]] {
        &self.keys.as_ref()[..self.len]
    }

    pub fn values(&self) -> &[[[T; WIDTH]; HEADS]] {
        &self.values.as_ref()[..self.len]
    }
}

impl<const HEADS: usize, const WIDTH: usize, T, B>
    SplitKvCache<HEADS, WIDTH, T, B>
where
    T: Copy,
    B: AsRef<[[[T; WIDTH]; HEADS]]> + AsMut<[[[T; WIDTH]; HEADS]]>,
{
    pub fn push(
        &mut self,
        key: &[[T; WIDTH]; HEADS],
        value: &[[T; WIDTH]; HEADS],
    ) -> Option<usize> {
        let position = self.len;
        let next = position.checked_add(ONE)?;
        *self.keys.as_mut().get_mut(position)? = *key;
        *self.values.as_mut().get_mut(position)? = *value;
        self.len = next;
        Some(position)
    }
}

impl<const HEADS: usize, const WIDTH: usize, B>
    SplitKvCache<HEADS, WIDTH, Bfloat16, B>
where
    B: AsRef<[[[Bfloat16; WIDTH]; HEADS]]>
        + AsMut<[[[Bfloat16; WIDTH]; HEADS]]>,
{
    pub fn push_from_f32(
        &mut self,
        token: &KeyValue<HEADS, WIDTH>,
    ) -> Option<usize> {
        let position = self.len;
        let next = position.checked_add(ONE)?;
        self.keys.as_ref().get(position)?;
        self.values.as_ref().get(position)?;
        for (&key, &value) in token
            .key
            .as_flattened()
            .iter()
            .zip(token.value.as_flattened())
        {
            Bfloat16::from_f32(key)?;
            Bfloat16::from_f32(value)?;
        }
        let keys = self.keys.as_mut().get_mut(position)?;
        let values = self.values.as_mut().get_mut(position)?;
        for (target, source) in keys
            .as_flattened_mut()
            .iter_mut()
            .zip(token.key.as_flattened())
        {
            *target = Bfloat16::from_f32(*source)?;
        }
        for (target, source) in values
            .as_flattened_mut()
            .iter_mut()
            .zip(token.value.as_flattened())
        {
            *target = Bfloat16::from_f32(*source)?;
        }
        self.len = next;
        Some(position)
    }
}

impl<const HEADS: usize, const WIDTH: usize, T, B>
    SplitKvCache<HEADS, WIDTH, T, B>
where
    T: CacheScalar,
    B: AsRef<[[[T; WIDTH]; HEADS]]>,
{
    pub fn attend_into<const QUERIES: usize>(
        &self,
        query: &[[f32; WIDTH]; QUERIES],
        scale: f32,
        output: &mut [[f32; WIDTH]; QUERIES],
        exp: impl FnMut(f32) -> f32,
    ) -> Option<()> {
        let keys = self.keys();
        let values = self.values();
        attend_cache_into::<HEADS, WIDTH, QUERIES>(
            self.len,
            query,
            scale,
            output,
            exp,
            |index, head, column| keys[index][head][column].to_f32(),
            |index, head, column| values[index][head][column].to_f32(),
        )
    }

    pub fn attend<const QUERIES: usize>(
        &self,
        query: &[[f32; WIDTH]; QUERIES],
        scale: f32,
        exp: impl FnMut(f32) -> f32,
    ) -> Option<[[f32; WIDTH]; QUERIES]> {
        let mut output = [[F32_ZERO; WIDTH]; QUERIES];
        self.attend_into(query, scale, &mut output, exp)?;
        Some(output)
    }
}

/// Turns one query head's attention logits into the probabilities a learned
/// sink leaves them.
///
/// The sink is one more logit in the same softmax and its share of the mass
/// is dropped rather than spread, so what this writes sums to one less the
/// sink's share. That is the released behaviour: a head whose sink outweighs
/// every key attends weakly to all of them instead of being forced to spend
/// its whole attention somewhere. Subtracting the largest of the logits and
/// the sink before exponentiating keeps every argument non-positive, so no
/// intermediate overflows.
///
/// An empty `scores` is an ordinary answer: the sink then holds the whole
/// mass and there is nothing to write.
///
/// Accuracy: each probability is `exp(logit - peak) / total` evaluated in
/// binary32, so its relative error is the supplied exponential's error plus
/// the rounding of one sum of `scores.len() + 1` terms and one division.
///
/// A non-finite logit or sink answers `None` with `scores` untouched. A
/// supplied exponential that answers a negative or non-finite value, or a
/// total that is not positive and finite, answers `None` after `scores` has
/// taken the exponentials that exponential produced.
pub fn softmax_with_sink(
    scores: &mut [f32],
    sink: f32,
    mut exp: impl FnMut(f32) -> f32,
) -> Option<()> {
    if !sink.is_finite() || scores.iter().any(|value| !value.is_finite()) {
        return None;
    }
    let peak = scores.iter().fold(sink, |best, value| best.max(*value));
    let mut total = exp(sink - peak);
    if !total.is_finite() || total < F32_ZERO {
        return None;
    }
    for score in scores.iter_mut() {
        *score = exp(*score - peak);
        if !score.is_finite() || *score < F32_ZERO {
            return None;
        }
        total += *score;
    }
    if !total.is_finite() || total <= F32_ZERO {
        return None;
    }
    for score in scores.iter_mut() {
        *score /= total;
        if !score.is_finite() {
            return None;
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::{
        super::{approx::ulps, decoder::Math, elementary::Portable},
        *,
    };

    #[test]
    fn a_sink_keeps_its_share_of_the_attention() {
        // Source: the softmax of `eager_attention_forward` in transformers
        // 5.17.0, which concatenates the sink logit, subtracts the row
        // maximum, takes the softmax and drops the sink column. Evaluated
        // in float64 under torch 2.14.0 at
        // `/mnt/build/polytime-npu-work/math-stream/reference.py`,
        // section 7.
        const EXPECTED: [f64; 4] = [
            0.18043828921851418,
            0.0089834934415025745,
            0.040261224370235771,
            0.62979151203030392,
        ];
        let mut scores = [2.0_f32, -1.0, 0.5, 3.25];
        let mut math = Portable;
        softmax_with_sink(&mut scores, 1.75, |value| math.exp(value))
            .expect("four finite logits and a finite sink");
        let mut total = F32_ZERO;
        for (index, (answer, expected)) in
            scores.iter().zip(&EXPECTED).enumerate()
        {
            let expected = *expected as f32;
            let distance = ulps(*answer, expected);
            assert!(
                distance.is_some_and(|distance| distance <= 1),
                "probability {index}: answered {answer:e} against \
{expected:e}, {distance:?} representable values apart"
            );
            total += *answer;
        }
        // The sink keeps the rest, so the written probabilities sum to
        // one less the sink's share.
        assert!(total < F32_ONE, "the kept probabilities sum to {total}");
        assert!(total > 0.85, "the kept probabilities sum to {total}");
    }

    #[test]
    fn a_sink_that_outweighs_every_key_leaves_the_keys_little() {
        let mut scores = [0.0_f32; 3];
        let mut math = Portable;
        softmax_with_sink(&mut scores, 40.0, |value| math.exp(value))
            .expect("three finite logits and a finite sink");
        for probability in scores {
            assert!(
                probability < 1.0e-16,
                "a key held {probability} against a sink of forty"
            );
        }
    }

    #[test]
    fn an_empty_prefix_leaves_the_whole_attention_with_the_sink() {
        let mut math = Portable;
        assert_eq!(
            softmax_with_sink(&mut [], 1.0, |value| math.exp(value)),
            Some(())
        );
    }

    #[test]
    fn a_logit_that_is_not_a_number_answers_nothing() {
        let mut math = Portable;
        for poison in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            let mut scores = [1.0_f32, poison];
            assert_eq!(
                softmax_with_sink(&mut scores, 0.0, |value| math.exp(value)),
                None,
                "a logit of {poison}"
            );
            assert_eq!(scores[ZERO], 1.0);
            let mut scores = [1.0_f32, 2.0];
            assert_eq!(
                softmax_with_sink(&mut scores, poison, |value| math.exp(value)),
                None,
                "a sink of {poison}"
            );
            assert_eq!(scores, [1.0, 2.0]);
        }
    }
}
