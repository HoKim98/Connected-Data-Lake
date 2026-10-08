//! Token probability reporting over the selected model logit row.

use alloc::{vec, vec::Vec};

use wasm_direct_core::math::elementary::{exp, ln};

use crate::consts::sampling::{BLOCK, LANES, PATTERNS};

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
