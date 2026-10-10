//! Token probability reporting over the selected model logit row, and the
//! draw of a sampled token.

use alloc::{vec, vec::Vec};

use wasm_direct_core::{
    math::elementary::{exp, ln},
    primitive::Primitive,
};

use crate::{
    consts::sampling::{
        BLOCK, GREEDY_BELOW, LANES, PATTERNS, SPLITMIX_FIRST, SPLITMIX_GAMMA,
        SPLITMIX_SECOND, UNIT_BITS,
    },
    request::Sampling,
};

/// The SplitMix64 sequence of one generation's draws.
#[derive(Clone, Debug)]
pub struct Draws(u64);

impl Draws {
    /// The sequence `seed` starts.
    pub const fn new(seed: u64) -> Self {
        Self(seed)
    }

    /// The next 64 bits.
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(SPLITMIX_GAMMA);
        let mut value = self.0;
        value = (value ^ (value >> 30)).wrapping_mul(SPLITMIX_FIRST);
        value = (value ^ (value >> 27)).wrapping_mul(SPLITMIX_SECOND);
        value ^ (value >> 31)
    }

    /// One uniform draw in `[0, 1)`.
    fn unit(&mut self) -> f32 {
        let bits = self.next() >> (u64::BITS - UNIT_BITS);
        bits.to_f32_rounded() / (1_u64 << UNIT_BITS).to_f32_rounded()
    }
}

/// The BF16 pattern `bits` as `f32`.
pub fn widened(bits: u16) -> f32 {
    f32::from_bits(u32::from(bits) << 16)
}

/// Whether `sampling` takes the likeliest token.
pub fn greedy(sampling: &Sampling) -> bool {
    sampling.temperature < GREEDY_BELOW
}

/// The token `sampling` takes from `scores`, one score per token, where
/// negative infinity leaves a token out: the first likeliest at zero
/// temperature (`torch.argmax`); else one draw from the softmax of the
/// scores over the temperature, kept to the `top_k` likeliest tokens, then
/// to the likeliest of them that hold `top_p` of their mass, then to those
/// at `min_p` of the likeliest probability or above.
pub fn draw(
    scores: &[f32],
    sampling: &Sampling,
    draws: &mut Draws,
) -> Option<usize> {
    if greedy(sampling) {
        let mut best: Option<(usize, f32)> = None;
        for (index, &score) in scores.iter().enumerate() {
            if score.is_nan() {
                return None;
            }
            if best.is_none_or(|(_, held)| score > held) {
                best = Some((index, score));
            }
        }
        return best.map(|(index, _)| index);
    }
    let mut kept = scores
        .iter()
        .enumerate()
        .filter(|(_, score)| **score > f32::NEG_INFINITY)
        .map(|(index, &score)| (index, score / sampling.temperature))
        .collect::<Vec<_>>();
    if kept.iter().any(|(_, score)| score.is_nan()) {
        return None;
    }
    let descending = |left: &(usize, f32), right: &(usize, f32)| {
        right.1.total_cmp(&left.1).then(left.0.cmp(&right.0))
    };
    if sampling.top_k > 0 && sampling.top_k < kept.len() {
        kept.select_nth_unstable_by(sampling.top_k - 1, descending);
        kept.truncate(sampling.top_k);
    }
    if sampling.top_p < 1.0 {
        kept.sort_unstable_by(descending);
    }
    let maximum = kept
        .iter()
        .map(|&(_, score)| score)
        .fold(f32::NEG_INFINITY, f32::max);
    for entry in &mut kept {
        entry.1 = exp(entry.1 - maximum);
    }
    if sampling.top_p < 1.0 {
        let bound = sampling.top_p * kept.iter().map(|&(_, p)| p).sum::<f32>();
        let mut mass = 0.0_f32;
        let end = kept
            .iter()
            .position(|&(_, weight)| {
                mass += weight;
                mass >= bound
            })
            .map_or(kept.len(), |at| at + 1);
        kept.truncate(end);
    }
    // The likeliest token weighs one after the shift by the maximum.
    if sampling.min_p > 0.0 {
        kept.retain(|&(_, weight)| weight >= sampling.min_p);
    }
    let total = kept.iter().map(|&(_, weight)| weight).sum::<f32>();
    let mut target = draws.unit() * total;
    for &(index, weight) in &kept {
        if target < weight {
            return Some(index);
        }
        target -= weight;
    }
    kept.last().map(|&(index, _)| index)
}

/// The report of one selected token.
#[derive(Clone)]
pub struct Sample {
    /// The selected token.
    pub token: usize,
    /// The log probability of [`Sample::token`].
    pub logprob: f32,
    /// The ranked alternatives and their log probabilities.
    pub top: Vec<(usize, f32)>,
}

/// Rounds `value` to the nearest BF16, ties to even.
fn rounded_bf16(value: f32) -> f32 {
    let raw = value.to_bits();
    f32::from_bits(raw.wrapping_add(0x7fff + ((raw >> 16) & 1)) & 0xffff0000)
}

/// The key of a BF16 pattern whose unsigned order is the value order.
fn ordered_bf16(bits: u16) -> u16 {
    let sign = 0_u16.wrapping_sub(bits >> 15);
    ((bits & 0x7fff) ^ sign)
        .wrapping_sub(sign)
        .wrapping_add(0x8000)
}

/// The largest of `start` and the BF16 patterns of `logits`; a NaN pattern
/// in `logits` stops the scan with `None`.
fn maximum_bf16(start: u16, logits: &[u16]) -> Option<f32> {
    let mut maximum_bits = start;
    let mut maximum_key = ordered_bf16(start);
    for &bits in logits {
        if bits & 0x7fff > 0x7f80 {
            return None;
        }
        let key = ordered_bf16(bits);
        if key > maximum_key {
            maximum_key = key;
            maximum_bits = bits;
        }
    }
    Some(f32::from_bits(u32::from(maximum_bits) << 16))
}

/// Restores the min-heap order of `values` below `parent`.
fn sift_min(values: &mut [(usize, u32)], mut parent: usize) {
    loop {
        let left = parent * 2 + 1;
        if left >= values.len() {
            break;
        }
        let right = left + 1;
        let child = if right < values.len() && values[right].1 < values[left].1
        {
            right
        } else {
            left
        };
        if values[child].1 >= values[parent].1 {
            break;
        }
        values.swap(parent, child);
        parent = child;
    }
}

/// Reusable report state: one value and one mark byte per BF16 pattern and
/// the patterns the current report set. A decoder keeps one across tokens,
/// so each report touches only the patterns its logits hold.
#[derive(Default)]
pub struct Bf16Table {
    values: Vec<u32>,
    seen: Vec<u8>,
    used: Vec<u16>,
    heap: Vec<(usize, u32)>,
    /// Selected token, its log probability and the answer length of the
    /// ranked report `take` answers.
    ranked: Option<(usize, f32, usize)>,
}

impl Bf16Table {
    /// A table whose passes write only buffers it already holds: the heap
    /// takes `top` entries. The buffers come in heap, list, mark and value
    /// order.
    pub fn allocated(top: usize) -> Self {
        let heap = Vec::with_capacity(top);
        let used = Vec::with_capacity(PATTERNS);
        let seen = vec![0u8; PATTERNS];
        let values = vec![0u32; PATTERNS];
        Self {
            values,
            seen,
            used,
            heap,
            ranked: None,
        }
    }

    /// Reports the BF16 host-softmax boundary independently of greedy
    /// selection.
    pub fn report(
        &mut self,
        logits: &[u16],
        selected: usize,
        count: usize,
    ) -> Option<Sample> {
        self.ranked = None;
        let maximum = maximum_bf16(0xff80, logits)?;
        self.with_maximum(logits, selected, count, maximum)?;
        self.take()
    }

    /// Reports the BF16 softmax of `logits` around `selected`, a greedy pick
    /// over `logits[..selection_extent]`.
    pub fn greedy(
        &mut self,
        logits: &[u16],
        selected: usize,
        count: usize,
        selection_extent: usize,
    ) -> Option<Sample> {
        self.rank(logits, selected, count, selection_extent)?;
        self.take()
    }

    /// The passes of [`Bf16Table::greedy`] over `logits`: probabilities and
    /// the ranked heap stay in this table until [`Bf16Table::take`].
    pub fn rank(
        &mut self,
        logits: &[u16],
        selected: usize,
        count: usize,
        selection_extent: usize,
    ) -> Option<()> {
        self.ranked = None;
        if selected >= selection_extent || selection_extent > logits.len() {
            return None;
        }
        let maximum =
            maximum_bf16(*logits.get(selected)?, &logits[selection_extent..])?;
        self.with_maximum(logits, selected, count, maximum)
    }

    /// The report the latest [`Bf16Table::rank`] holds.
    pub fn take(&mut self) -> Option<Sample> {
        let (selected, logprob, count) = self.ranked.take()?;
        let mut top = Vec::with_capacity(count);
        if count > 0 {
            top.push((selected, logprob));
        }
        for &(index, value) in self.heap.iter() {
            if top.len() == count {
                break;
            }
            if index != selected {
                top.push((index, ln(f32::from_bits(value))));
            }
        }
        Some(Sample {
            token: selected,
            logprob,
            top,
        })
    }

    /// Runs [`Bf16Table::fill`] around `maximum` and clears the values it
    /// set.
    fn with_maximum(
        &mut self,
        logits: &[u16],
        selected: usize,
        count: usize,
        maximum: f32,
    ) -> Option<()> {
        if !maximum.is_finite() {
            return None;
        }
        if self.values.len() < PATTERNS {
            self.values = vec![0u32; PATTERNS];
        }
        if self.seen.len() < PATTERNS {
            self.seen = vec![0u8; PATTERNS];
        }
        let sample = self.fill(logits, selected, count, maximum);
        for &bits in &self.used {
            self.values[usize::from(bits)] = 0;
        }
        self.used.clear();
        sample
    }

    /// The exponential of every pattern the logits hold, then the lane sums
    /// in element order and the BF16 probabilities.
    fn fill(
        &mut self,
        logits: &[u16],
        selected: usize,
        count: usize,
        maximum: f32,
    ) -> Option<()> {
        let count = count.min(logits.len());
        let Self {
            values,
            seen,
            used,
            heap,
            ranked,
        } = self;
        // One mark byte per pattern the logits hold; the pattern list comes
        // from the marked blocks, and the scan leaves every mark at zero.
        for &bits in logits {
            seen[usize::from(bits)] = 1;
        }
        for (block_index, block) in
            seen.as_chunks_mut::<BLOCK>().0.iter_mut().enumerate()
        {
            if block.iter().fold(0, |any, &mark| any | mark) == 0 {
                continue;
            }
            for (offset, mark) in block.iter_mut().enumerate() {
                if *mark != 0 {
                    *mark = 0;
                    used.push(
                        u16::try_from(block_index * BLOCK + offset).ok()?,
                    );
                }
            }
        }
        for &bits in used.iter() {
            values[usize::from(bits)] =
                exp(f32::from_bits(u32::from(bits) << 16) - maximum).to_bits();
        }
        let mut partial = [0.0_f32; LANES];
        let (chunks, remainder) = logits.as_chunks::<LANES>();
        for chunk in chunks {
            for (lane, &bits) in partial.iter_mut().zip(chunk) {
                *lane += f32::from_bits(values[usize::from(bits)]);
            }
        }
        let mut sum = partial[0];
        for &lane in &partial[1..] {
            sum += lane;
        }
        let mut tail = 0.0_f32;
        for &bits in remainder {
            tail += f32::from_bits(values[usize::from(bits)]);
        }
        sum += tail;
        if !sum.is_finite() || sum <= 0.0 {
            return None;
        }
        for &bits in used.iter() {
            let value = &mut values[usize::from(bits)];
            *value = rounded_bf16(rounded_bf16(f32::from_bits(*value)) / sum)
                .to_bits();
        }
        let values = &*values;
        let logprob =
            ln(f32::from_bits(values[usize::from(*logits.get(selected)?)]));
        heap.clear();
        heap.extend(
            logits[..count]
                .iter()
                .enumerate()
                .map(|(index, &bits)| (index, values[usize::from(bits)])),
        );
        if count > 0 {
            for parent in (0..=count / 2).rev() {
                sift_min(heap, parent);
            }
            // A probability grows with the ordered key of its pattern or
            // stays equal: every value of a block whose keys stay at or below
            // the key of the heap minimum stays at or below that minimum, and
            // the element scan runs in the other blocks.
            let (blocks, remainder) = logits[count..].as_chunks::<BLOCK>();
            let mut start = count;
            for block in blocks {
                let floor = ordered_bf16(logits[heap[0].0]);
                if block.iter().fold(false, |any, &bits| {
                    any | (ordered_bf16(bits) > floor)
                }) {
                    for (offset, &bits) in block.iter().enumerate() {
                        let value = values[usize::from(bits)];
                        if value > heap[0].1 {
                            heap[0] = (start + offset, value);
                            sift_min(heap, 0);
                        }
                    }
                }
                start += BLOCK;
            }
            for (offset, &bits) in remainder.iter().enumerate() {
                let value = values[usize::from(bits)];
                if value > heap[0].1 {
                    heap[0] = (start + offset, value);
                    sift_min(heap, 0);
                }
            }
            for end in (1..count).rev() {
                heap.swap(0, end);
                sift_min(&mut heap[..end], 0);
            }
        }
        *ranked = Some((selected, logprob, count));
        Some(())
    }
}

/// Reports the BF16 host-softmax boundary independently of greedy selection.
pub fn bf16(logits: &[u16], selected: usize, count: usize) -> Option<Sample> {
    Bf16Table::default().report(logits, selected, count)
}
