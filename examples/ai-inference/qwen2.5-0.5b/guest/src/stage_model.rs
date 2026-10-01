//! Portable stage scheduling over checkpoint tensors and persistent KV arrays.

use alloc::{vec, vec::Vec};
use core::mem::MaybeUninit;
use polyasm::property::{Accelerator, arch, marker};

use super::{CONTEXT, EPSILON, HEAD, HIDDEN, K_HEADS, LAYERS, Model, Q_HEADS,
    VOCAB, WIDTH, Weight};
use crate::{serving, tokenizer::OfficialTokenizer};

const KV_WIDTH: usize = K_HEADS * HEAD;

struct LayerCache {
    key: Vec<u16>,
    value: Vec<u16>,
}

#[derive(Default)]
struct Tensors {
    ids: Vec<i32>,
    positions: Vec<i32>,
    scatter: Vec<i32>,
    gather: Vec<i32>,
    mask: Vec<u8>,
    query: Vec<u16>,
    key: Vec<u16>,
    value: Vec<u16>,
    hidden: [Vec<u16>; 2],
    attended: Vec<u16>,
    normalized: Vec<u16>,
    residual: Vec<u16>,
    activated: Vec<u32>,
    projection: Vec<f32>,
    logits: Vec<MaybeUninit<u16>>,
    attention: Vec<u64>,
}

impl Tensors {
    fn resize(&mut self, rows: usize, attention_size: usize, prefill: bool) -> Option<()> {
        let hidden = rows.checked_mul(WIDTH)?;
        let kv = rows.checked_mul(KV_WIDTH)?;
        let intermediate = rows.checked_mul(HIDDEN)?;
        self.ids.resize(rows, 0);
        self.positions.resize(rows, 0);
        self.scatter.resize(rows, 0);
        self.query.resize(hidden, 0);
        self.key.resize(kv, 0);
        self.value.resize(kv, 0);
        for buffer in &mut self.hidden { buffer.resize(hidden, 0); }
        self.attended.resize(hidden, 0);
        self.normalized.resize(hidden, 0);
        self.residual.resize(hidden, 0);
        self.activated.resize(intermediate.checked_mul(3)?.div_ceil(2), 0);
        self.projection.resize(hidden, 0.0);
        let logits = rows.checked_mul(VOCAB)?;
        if self.logits.len() < logits { self.logits.resize_with(logits, MaybeUninit::uninit); }
        let mask_bytes = rows.checked_mul(attention_size)?;
        self.mask.resize(mask_bytes, 0);
        self.mask.fill(0);
        if prefill {
            self.gather.clear();
            for row in 0..rows {
                self.mask[row * attention_size..row * attention_size + row + 1].fill(1);
            }
        } else {
            self.gather.resize(attention_size.checked_sub(1)?, 0);
            for (slot, index) in self.gather.iter_mut().enumerate() { *index = slot as i32; }
            self.mask.fill(1);
        }
        let group = Q_HEADS / K_HEADS;
        let scores = group.checked_mul(attention_size)?;
        let align = |bytes: usize| bytes.checked_add(63).map(|value| value & !63);
        let keys = align(scores.checked_mul(4)?)?;
        let values = align(keys.checked_add(attention_size.checked_mul(HEAD)?.checked_mul(2)?)?)?;
        let probabilities = align(values.checked_add(attention_size.checked_mul(HEAD)?.checked_mul(2)?)?)?;
        let comparison = align(probabilities.checked_add(scores.checked_mul(2)?)?)?;
        self.attention.resize(align(comparison.checked_add(scores)?)?.div_ceil(8), 0);
        Some(())
    }
}

pub(super) struct StageState {
    capacity: usize,
    position: usize,
    prepared: Option<usize>,
    caches: Vec<LayerCache>,
    tensors: Tensors,
    logits: Vec<u16>,
}

fn tensor(weight: &Weight) -> Option<u64> {
    Some(weight.bf16_bytes()?.as_ptr() as usize as u64)
}

fn pointer<T>(values: &[T]) -> u64 { values.as_ptr() as usize as u64 }
fn output<T>(values: &mut [T]) -> u64 { values.as_mut_ptr() as usize as u64 }

impl StageState {
    pub(super) fn new(capacity: usize) -> Option<Self> {
        if capacity == 0 || capacity > CONTEXT { return None; }
        let cache_elements = capacity.checked_mul(KV_WIDTH)?;
        let caches = (0..LAYERS).map(|_| LayerCache {
            key: vec![0; cache_elements], value: vec![0; cache_elements],
        }).collect();
        Some(Self { capacity, position: 0, prepared: None, caches,
            tensors: Tensors::default(), logits: vec![0; VOCAB] })
    }

    #[cfg(feature = "repeat-prefix-cache")]
    pub(super) fn copy_prefix(&self, capacity: usize) -> Option<Self> {
        if self.position > capacity { return None; }
        let mut state = Self::new(capacity)?;
        let elements = self.position.checked_mul(KV_WIDTH)?;
        for (destination, source) in state.caches.iter_mut().zip(&self.caches) {
            destination.key[..elements].copy_from_slice(&source.key[..elements]);
            destination.value[..elements].copy_from_slice(&source.value[..elements]);
        }
        state.position = self.position;
        state.prepared = self.prepared;
        state.logits.copy_from_slice(&self.logits);
        Some(state)
    }

    pub(super) fn prefill(&mut self, model: &Model, tokens: &[usize]) -> Option<()> {
        if tokens.is_empty() { return Some(()); }
        if self.position == 0 {
            self.run(model, tokens, true)?;
        } else {
            for &token in tokens { self.run(model, core::slice::from_ref(&token), false)?; }
        }
        self.prepared = tokens.last().copied();
        Some(())
    }

    pub(super) fn forward_logits(&mut self, model: &Model, token: usize) -> Option<()> {
        if self.prepared.take() == Some(token) { return Some(()); }
        self.run(model, core::slice::from_ref(&token), false)
    }

    pub(super) fn select_token(&self) -> Option<usize> {
        wasm_direct_service_ai_inference_protocol::sampling::greedy_bf16(
            &self.logits[..OfficialTokenizer::token_count()])
    }

    pub(super) fn sample(&self, selected: usize, count: usize)
        -> Option<wasm_direct_service_ai_inference_protocol::sampling::Sample> {
        wasm_direct_service_ai_inference_protocol::sampling::bf16_greedy(
            &self.logits, selected, count, OfficialTokenizer::token_count())
    }

    fn run(&mut self, model: &Model, tokens: &[usize], prefill: bool) -> Option<()> {
        let rows = tokens.len();
        let end = self.position.checked_add(rows)?;
        if rows == 0 || end > self.capacity { return None; }
        if tokens.iter().any(|&token| token >= OfficialTokenizer::token_count()) { return None; }
        let attention_size = if prefill { rows } else { end };
        self.tensors.resize(rows, attention_size, prefill)?;
        for (row, &token) in tokens.iter().enumerate() {
            self.tensors.ids[row] = token as i32;
            self.tensors.positions[row] = (self.position + row) as i32;
            self.tensors.scatter[row] = (self.position + row) as i32;
        }
        let buffers = &mut self.tensors;
        let first = model.layers.first()?;
        let first_words = [tensor(&model.embedding)?, pointer(&buffers.ids),
            tensor(&first.input_norm)?, tensor(&first.query)?, tensor(&first.query_bias)?,
            tensor(&first.key)?, tensor(&first.value)?, tensor(&first.rotary)?,
            pointer(&buffers.positions), output(&mut buffers.query), output(&mut buffers.key),
            output(&mut buffers.value), output(&mut buffers.hidden[0]),
            tensor(&first.key_bias)?, tensor(&first.value_bias)?, output(&mut buffers.normalized),
            output(&mut buffers.projection), rows as u64, WIDTH as u64, Q_HEADS as u64,
            K_HEADS as u64, HEAD as u64, EPSILON.to_bits() as u64];
        marker::<Accelerator, arch::Npu, _>(serving::first_tokenwise_separate)(first_words.as_ptr());
        let mut hidden = 0;
        for layer_index in 0..LAYERS {
            let cache = self.caches.get_mut(layer_index)?;
            if prefill {
                let words = [pointer(&buffers.query), pointer(&buffers.key), pointer(&buffers.value),
                    pointer(&buffers.scatter), output(&mut cache.key), pointer(&buffers.scatter),
                    output(&mut cache.value), pointer(&buffers.mask), output(&mut buffers.attended),
                    output(&mut buffers.attention), 1, rows as u64, Q_HEADS as u64,
                    K_HEADS as u64, HEAD as u64, 0.125_f32.to_bits() as u64, 1, 0];
                marker::<Accelerator, arch::Npu, _>(serving::prefill_attention)(words.as_ptr());
            } else {
                let words = [pointer(&buffers.query), pointer(&buffers.key), pointer(&buffers.value),
                    pointer(&buffers.gather), output(&mut cache.key), pointer(&buffers.gather),
                    output(&mut cache.value), pointer(&buffers.scatter), pointer(&buffers.scatter),
                    pointer(&buffers.mask), output(&mut buffers.attended), output(&mut buffers.attention),
                    rows as u64, attention_size as u64, Q_HEADS as u64, K_HEADS as u64,
                    HEAD as u64, 0.125_f32.to_bits() as u64, 1];
                marker::<Accelerator, arch::Npu, _>(serving::decode_attention)(words.as_ptr());
            }
            let layer = model.layers.get(layer_index)?;
            let next_hidden = hidden ^ 1;
            if let Some(next) = model.layers.get(layer_index + 1) {
                let words = [pointer(&buffers.attended), tensor(&layer.output)?,
                    pointer(&buffers.hidden[hidden]), tensor(&layer.post_norm)?, tensor(&layer.gate)?,
                    tensor(&layer.up)?, tensor(&layer.down)?, tensor(&next.input_norm)?,
                    tensor(&next.query)?, tensor(&next.query_bias)?, tensor(&next.key)?,
                    tensor(&next.key_bias)?, tensor(&next.value)?, tensor(&next.value_bias)?,
                    tensor(&next.rotary)?, pointer(&buffers.positions), output(&mut buffers.query),
                    output(&mut buffers.key), output(&mut buffers.value), output(&mut buffers.hidden[next_hidden]),
                    output(&mut buffers.residual), output(&mut buffers.normalized), output(&mut buffers.activated),
                    output(&mut buffers.projection), rows as u64, WIDTH as u64, HIDDEN as u64,
                    Q_HEADS as u64, K_HEADS as u64, HEAD as u64, EPSILON.to_bits() as u64];
                marker::<Accelerator, arch::Npu, _>(serving::mid_tokenwise_separate)(words.as_ptr());
                hidden = next_hidden;
            } else {
                let words = [pointer(&buffers.attended), tensor(&layer.output)?,
                    pointer(&buffers.hidden[hidden]), tensor(&layer.post_norm)?, tensor(&layer.gate)?,
                    tensor(&layer.up)?, tensor(&layer.down)?, tensor(&model.final_norm)?, tensor(&model.head)?,
                    output(&mut buffers.logits), output(&mut buffers.hidden[next_hidden]),
                    output(&mut buffers.normalized), output(&mut buffers.activated), output(&mut buffers.residual),
                    rows as u64, WIDTH as u64, HIDDEN as u64, WIDTH as u64, VOCAB as u64,
                    EPSILON.to_bits() as u64];
                marker::<Accelerator, arch::Npu, _>(serving::last_tokenwise_separate)(words.as_ptr());
            }
        }
        let offset = rows.checked_sub(1)?.checked_mul(VOCAB)?;
        // The completed final stage writes every vocabulary element of this row.
        let row = unsafe { core::slice::from_raw_parts(buffers.logits.as_ptr().add(offset).cast::<u16>(), VOCAB) };
        self.logits.copy_from_slice(row);
        self.position = end;
        Some(())
    }
}
