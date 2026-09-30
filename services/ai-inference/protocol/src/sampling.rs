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
    let mut maximum = 0;
    for &bits in logits {
        if bits & 0x7fff >= 0x7f80 { return None; }
        maximum = maximum.max(ordered_bf16(bits));
    }
    let magnitude = maximum.wrapping_sub(0x8000) as i16;
    if magnitude == 0 { logits.iter().position(|bits| bits & 0x7fff == 0) }
    else {
        let encoded = if magnitude < 0 { (-magnitude) as u16 | 0x8000 } else { magnitude as u16 };
        logits.iter().position(|&bits| bits == encoded)
    }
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

/// Reports the BF16 host-softmax boundary independently of greedy selection.
pub fn bf16(logits: &[u16], selected: usize, count: usize) -> Option<Sample> {
    let mut maximum_bits = 0xff80;
    let mut maximum_key = ordered_bf16(maximum_bits);
    for &bits in logits {
        if bits & 0x7fff > 0x7f80 { return None; }
        let key = ordered_bf16(bits);
        if key > maximum_key { maximum_key = key; maximum_bits = bits; }
    }
    let maximum = f32::from_bits(u32::from(maximum_bits) << 16);
    bf16_with_maximum(logits, selected, count, maximum)
}

/// `selected` comes from greedy_bf16 over logits[..selection_extent].
pub fn bf16_greedy(logits: &[u16], selected: usize, count: usize,
    selection_extent: usize) -> Option<Sample>
{
    if selected >= selection_extent || selection_extent > logits.len() { return None; }
    let mut maximum_bits = *logits.get(selected)?;
    let mut maximum_key = ordered_bf16(maximum_bits);
    for &bits in &logits[selection_extent..] {
        if bits & 0x7fff > 0x7f80 { return None; }
        let key = ordered_bf16(bits);
        if key > maximum_key { maximum_key = key; maximum_bits = bits; }
    }
    bf16_with_maximum(logits, selected, count, f32::from_bits(u32::from(maximum_bits) << 16))
}

fn bf16_with_maximum(logits: &[u16], selected: usize, count: usize,
    maximum: f32) -> Option<Sample>
{
    let count = count.min(logits.len());
    if !maximum.is_finite() { return None; }
    let mut exponentials = vec![0u32; usize::from(u16::MAX) + 1];
    let mut used = Vec::new();
    for &bits in logits {
        let value = &mut exponentials[usize::from(bits)];
        if *value == 0 { *value = 1; used.push(bits); }
    }
    for &bits in &used {
        exponentials[usize::from(bits)] = exp(f32::from_bits(u32::from(bits) << 16) - maximum).to_bits();
    }
    let mut partial = [0.0_f32; 16];
    let mut chunks = logits.chunks_exact(16);
    for chunk in &mut chunks {
        for (lane, &bits) in partial.iter_mut().zip(chunk) {
            *lane += f32::from_bits(exponentials[usize::from(bits)]);
        }
    }
    let mut sum = partial[0];
    for &lane in &partial[1..] { sum += lane; }
    let mut tail = 0.0_f32;
    for &bits in chunks.remainder() {
        tail += f32::from_bits(exponentials[usize::from(bits)]);
    }
    sum += tail;
    if !sum.is_finite() || sum <= 0.0 { return None; }
    for bits in used {
        let value = &mut exponentials[usize::from(bits)];
        *value = rounded_bf16(rounded_bf16(f32::from_bits(*value)) / sum).to_bits();
    }
    let logprob = ln(f32::from_bits(exponentials[usize::from(*logits.get(selected)?)]));
    let mut heap = logits[..count].iter().enumerate()
        .map(|(index, &bits)| (index, exponentials[usize::from(bits)])).collect::<Vec<_>>();
    if count > 0 {
        for parent in (0..=count / 2).rev() { sift_min(&mut heap, parent); }
        for (index, &bits) in logits.iter().enumerate().skip(count) {
            let value = exponentials[usize::from(bits)];
            if value > heap[0].1 {
                heap[0] = (index, value);
                sift_min(&mut heap, 0);
            }
        }
        for end in (1..count).rev() {
            heap.swap(0, end);
            sift_min(&mut heap[..end], 0);
        }
    }
    let mut top = Vec::with_capacity(count);
    if count > 0 { top.push((selected, logprob)); }
    for (index, value) in heap {
        if top.len() == count { break; }
        if index != selected { top.push((index, ln(f32::from_bits(value)))); }
    }
    Some(Sample { token: selected, logprob, top })
}
