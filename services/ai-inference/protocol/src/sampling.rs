//! Token probability reporting over the selected model logit row.

use alloc::{vec, vec::Vec};
use wasm_direct_core::math::elementary::{exp, ln};

#[derive(Clone)]
pub struct Sample {
    pub token: usize,
    pub logprob: f32,
    pub top: Vec<(usize, f32)>,
}

fn rounded_bf16(value: f32) -> f32 {
    let raw = value.to_bits();
    f32::from_bits(raw.wrapping_add(0x7fff + ((raw >> 16) & 1)) & 0xffff0000)
}

fn ordered_bf16(bits: u16) -> u16 {
    let sign = ((bits as i16) >> 15) as u16;
    ((bits & 0x7fff) ^ sign).wrapping_sub(sign).wrapping_add(0x8000)
}

pub fn greedy_bf16(logits: &[u16]) -> Option<usize> {
    if logits.is_empty() { return None; }
    // Two plain reductions over the row: NaN and infinity patterns reach
    // 0x7f80 in magnitude, every other pattern orders by its key.
    let mut magnitude_bits = 0;
    let mut maximum = 0;
    for &bits in logits {
        magnitude_bits = magnitude_bits.max(bits & 0x7fff);
        maximum = maximum.max(ordered_bf16(bits));
    }
    if magnitude_bits >= 0x7f80 { return None; }
    let magnitude = maximum.wrapping_sub(0x8000) as i16;
    if magnitude == 0 { first_index(logits, |bits| bits & 0x7fff == 0) }
    else {
        let encoded = if magnitude < 0 { (-magnitude) as u16 | 0x8000 } else { magnitude as u16 };
        first_index(logits, |bits| bits == encoded)
    }
}

/// The first index whose element meets `hit`. Each block answers with one
/// OR of its matches; the scan inside runs in the block that holds the first
/// match.
fn first_index(values: &[u16], hit: impl Fn(u16) -> bool) -> Option<usize> {
    let mut blocks = values.chunks_exact(BLOCK);
    let mut start = 0;
    for block in &mut blocks {
        if block.iter().fold(false, |any, &bits| any | hit(bits)) {
            return block.iter().position(|&bits| hit(bits)).map(|at| start + at);
        }
        start += BLOCK;
    }
    blocks.remainder().iter().position(|&bits| hit(bits)).map(|at| start + at)
}

fn sift_min(values: &mut [(usize, u32)], mut parent: usize) {
    loop {
        let left = parent * 2 + 1;
        if left >= values.len() { break; }
        let right = left + 1;
        let child = if right < values.len() && values[right].1 < values[left].1 {
            right
        } else { left };
        if values[child].1 >= values[parent].1 { break; }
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

/// Elements one block of the mark scan and the top-k scan covers.
const BLOCK: usize = 64;

impl Bf16Table {
    /// A table whose passes write only buffers it already holds: the heap
    /// takes `top` entries. The buffers come in heap, list, mark and value
    /// order.
    pub fn allocated(top: usize) -> Self {
        let heap = Vec::with_capacity(top);
        let used = Vec::with_capacity(usize::from(u16::MAX) + 1);
        let seen = vec![0u8; usize::from(u16::MAX) + 1];
        let values = vec![0u32; usize::from(u16::MAX) + 1];
        Self { values, seen, used, heap, ranked: None }
    }

    /// Reports the BF16 host-softmax boundary independently of greedy selection.
    pub fn report(&mut self, logits: &[u16], selected: usize, count: usize) -> Option<Sample> {
        let mut maximum_bits = 0xff80;
        let mut maximum_key = ordered_bf16(maximum_bits);
        for &bits in logits {
            if bits & 0x7fff > 0x7f80 { return None; }
            let key = ordered_bf16(bits);
            if key > maximum_key { maximum_key = key; maximum_bits = bits; }
        }
        let maximum = f32::from_bits(u32::from(maximum_bits) << 16);
        self.ranked = None;
        self.with_maximum(logits, selected, count, maximum)?;
        self.take()
    }

    /// `selected` comes from greedy_bf16 over logits[..selection_extent].
    pub fn greedy(&mut self, logits: &[u16], selected: usize, count: usize,
        selection_extent: usize) -> Option<Sample>
    {
        self.rank(logits, selected, count, selection_extent)?;
        self.take()
    }

    /// The passes of [`Bf16Table::greedy`] over `logits`: probabilities and
    /// the ranked heap stay in this table until [`Bf16Table::take`].
    pub fn rank(&mut self, logits: &[u16], selected: usize, count: usize,
        selection_extent: usize) -> Option<()>
    {
        self.ranked = None;
        if selected >= selection_extent || selection_extent > logits.len() { return None; }
        let mut maximum_bits = *logits.get(selected)?;
        let mut maximum_key = ordered_bf16(maximum_bits);
        for &bits in &logits[selection_extent..] {
            if bits & 0x7fff > 0x7f80 { return None; }
            let key = ordered_bf16(bits);
            if key > maximum_key { maximum_key = key; maximum_bits = bits; }
        }
        self.with_maximum(logits, selected, count, f32::from_bits(u32::from(maximum_bits) << 16))
    }

    /// The report the latest [`Bf16Table::rank`] holds.
    pub fn take(&mut self) -> Option<Sample> {
        let (selected, logprob, count) = self.ranked.take()?;
        let mut top = Vec::with_capacity(count);
        if count > 0 { top.push((selected, logprob)); }
        for &(index, value) in self.heap.iter() {
            if top.len() == count { break; }
            if index != selected { top.push((index, ln(f32::from_bits(value)))); }
        }
        Some(Sample { token: selected, logprob, top })
    }

    fn with_maximum(&mut self, logits: &[u16], selected: usize, count: usize,
        maximum: f32) -> Option<()>
    {
        if !maximum.is_finite() { return None; }
        if self.values.len() <= usize::from(u16::MAX) { self.values = vec![0u32; usize::from(u16::MAX) + 1]; }
        if self.seen.len() <= usize::from(u16::MAX) { self.seen = vec![0u8; usize::from(u16::MAX) + 1]; }
        let sample = self.fill(logits, selected, count, maximum);
        for &bits in &self.used { self.values[usize::from(bits)] = 0; }
        self.used.clear();
        sample
    }

    /// The exponential of every pattern the logits hold, then the lane sums
    /// in element order and the BF16 probabilities.
    fn fill(&mut self, logits: &[u16], selected: usize, count: usize, maximum: f32) -> Option<()> {
        let count = count.min(logits.len());
        let Self { values, seen, used, heap, ranked } = self;
        // One mark byte per pattern the logits hold; the pattern list comes
        // from the marked blocks, and the scan leaves every mark at zero.
        for &bits in logits { seen[usize::from(bits)] = 1; }
        for (block_index, block) in seen.chunks_exact_mut(BLOCK).enumerate() {
            if block.iter().fold(0, |any, &mark| any | mark) == 0 { continue; }
            for (offset, mark) in block.iter_mut().enumerate() {
                if *mark != 0 {
                    *mark = 0;
                    used.push((block_index * BLOCK + offset) as u16);
                }
            }
        }
        for &bits in used.iter() {
            values[usize::from(bits)] = exp(f32::from_bits(u32::from(bits) << 16) - maximum).to_bits();
        }
        let mut partial = [0.0_f32; 16];
        let mut chunks = logits.chunks_exact(16);
        for chunk in &mut chunks {
            for (lane, &bits) in partial.iter_mut().zip(chunk) {
                *lane += f32::from_bits(values[usize::from(bits)]);
            }
        }
        let mut sum = partial[0];
        for &lane in &partial[1..] { sum += lane; }
        let mut tail = 0.0_f32;
        for &bits in chunks.remainder() {
            tail += f32::from_bits(values[usize::from(bits)]);
        }
        sum += tail;
        if !sum.is_finite() || sum <= 0.0 { return None; }
        for &bits in used.iter() {
            let value = &mut values[usize::from(bits)];
            *value = rounded_bf16(rounded_bf16(f32::from_bits(*value)) / sum).to_bits();
        }
        let values = &*values;
        let logprob = ln(f32::from_bits(values[usize::from(*logits.get(selected)?)]));
        heap.clear();
        heap.extend(logits[..count].iter().enumerate().map(|(index, &bits)| (index, values[usize::from(bits)])));
        if count > 0 {
            for parent in (0..=count / 2).rev() { sift_min(heap, parent); }
            // A probability grows with the ordered key of its pattern or
            // stays equal: every value of a block whose keys stay at or below
            // the key of the heap minimum stays at or below that minimum, and
            // the element scan runs in the other blocks.
            let mut blocks = logits[count..].chunks_exact(BLOCK);
            let mut start = count;
            for block in &mut blocks {
                let floor = ordered_bf16(logits[heap[0].0]);
                if block.iter().fold(false, |any, &bits| any | (ordered_bf16(bits) > floor)) {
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
            for (offset, &bits) in blocks.remainder().iter().enumerate() {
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

/// `selected` comes from greedy_bf16 over logits[..selection_extent].
pub fn bf16_greedy(logits: &[u16], selected: usize, count: usize,
    selection_extent: usize) -> Option<Sample>
{
    Bf16Table::default().greedy(logits, selected, count, selection_extent)
}
