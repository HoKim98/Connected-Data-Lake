//! Portable GPT stages over persistent encoded parameters and KV tensors.

use alloc::{boxed::Box, vec, vec::Vec};
use core::{ptr, sync::atomic::{AtomicPtr, Ordering}};
use polyasm::property::{Accelerator, arch, marker};
use wasm_direct_core::math::{decoder::Math, elementary::{Portable, ln}};
use wasm_direct_service_ai_inference_protocol::response::Finish;

use crate::{checkpoint::assets::{AssetError, Inventory}, config::*,
    stage_functions, tokenizer::OfficialTokenizer};

const QUERY_WIDTH: usize = QUERY_HEADS * HEAD;
const KV_WIDTH: usize = KEY_HEADS * HEAD;
const BLOCK: usize = 32;

fn bits(value: f32) -> u16 {
    let value = value.to_bits();
    (value.wrapping_add(0x7fff + ((value >> 16) & 1)) >> 16) as u16
}

fn bf16(bytes: Vec<u8>) -> Vec<u16> {
    bytes.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect()
}

fn encoded(values: Vec<f32>) -> Vec<u16> { values.into_iter().map(bits).collect() }
fn pointer<T>(values: &[T]) -> u64 { values.as_ptr() as usize as u64 }
fn output<T>(values: &mut [T]) -> u64 { values.as_mut_ptr() as usize as u64 }

struct Layer {
    input_norm: Vec<u16>, post_norm: Vec<u16>,
    query: Vec<u16>, key: Vec<u16>, value: Vec<u16>, output: Vec<u16>,
    query_bias: Vec<u16>, key_bias: Vec<u16>, value_bias: Vec<u16>, output_bias: Vec<u16>,
    sinks: Vec<u16>, router: Vec<u16>, router_bias: Vec<u16>,
    up_blocks: Vec<u8>, up_scales: Vec<u8>, up_bias: Vec<u16>,
    gate_blocks: Vec<u8>, gate_scales: Vec<u8>, gate_bias: Vec<u16>,
    down_blocks: Vec<u8>, down_scales: Vec<u8>, down_bias: Vec<u16>,
}

impl Layer {
    async fn load(inventory: &Inventory, index: usize) -> Result<Self, AssetError> {
        let base = inventory.read_layer_base(index).await?;
        let mut layer = Self {
            input_norm: encoded(base.input_norm), post_norm: encoded(base.post_attention_norm),
            query: bf16(base.query), key: bf16(base.key), value: bf16(base.value), output: bf16(base.output),
            query_bias: encoded(base.query_bias), key_bias: encoded(base.key_bias),
            value_bias: encoded(base.value_bias), output_bias: encoded(base.output_bias),
            sinks: encoded(base.sinks), router: bf16(base.router), router_bias: encoded(base.router_bias),
            up_blocks: Vec::new(), up_scales: Vec::new(), up_bias: Vec::new(),
            gate_blocks: Vec::new(), gate_scales: Vec::new(), gate_bias: Vec::new(),
            down_blocks: Vec::new(), down_scales: Vec::new(), down_bias: Vec::new(),
        };
        let plane = EXPERTS.checked_mul(EXPERT_HIDDEN).and_then(|rows| rows.checked_mul(WIDTH))
            .ok_or(AssetError::Capacity)?;
        for blocks in [&mut layer.up_blocks, &mut layer.gate_blocks, &mut layer.down_blocks] {
            blocks.try_reserve_exact(plane / 2).map_err(|_| AssetError::Capacity)?;
        }
        for scales in [&mut layer.up_scales, &mut layer.gate_scales, &mut layer.down_scales] {
            scales.try_reserve_exact(plane / BLOCK).map_err(|_| AssetError::Capacity)?;
        }
        for bias in [&mut layer.up_bias, &mut layer.gate_bias, &mut layer.down_bias] {
            bias.try_reserve_exact(EXPERTS * EXPERT_HIDDEN).map_err(|_| AssetError::Capacity)?;
        }
        let row_blocks = WIDTH / 2;
        let row_scales = WIDTH / BLOCK;
        for expert in 0..EXPERTS {
            let owner = inventory.read_expert(index, expert).await?;
            for pair in owner.gate_up_blocks.chunks_exact(row_blocks * 2) {
                layer.gate_blocks.extend_from_slice(&pair[..row_blocks]);
                layer.up_blocks.extend_from_slice(&pair[row_blocks..]);
            }
            for pair in owner.gate_up_scales.chunks_exact(row_scales * 2) {
                layer.gate_scales.extend_from_slice(&pair[..row_scales]);
                layer.up_scales.extend_from_slice(&pair[row_scales..]);
            }
            layer.down_blocks.extend_from_slice(&owner.down_blocks);
            layer.down_scales.extend_from_slice(&owner.down_scales);
            layer.gate_bias.extend(owner.gate_bias.into_iter().map(bits));
            layer.up_bias.extend(owner.up_bias.into_iter().map(bits));
            layer.down_bias.extend(owner.down_bias.into_iter().map(bits));
        }
        Ok(layer)
    }

    fn post_inputs(&self, attended: u64, hidden: u64) -> [u64; 16] {
        [attended, hidden, pointer(&self.output), pointer(&self.output_bias), pointer(&self.post_norm),
            pointer(&self.router), pointer(&self.router_bias), pointer(&self.up_blocks),
            pointer(&self.up_scales), pointer(&self.up_bias), pointer(&self.gate_blocks),
            pointer(&self.gate_scales), pointer(&self.gate_bias), pointer(&self.down_blocks),
            pointer(&self.down_scales), pointer(&self.down_bias)]
    }
}

pub struct Model {
    embedding: Vec<u16>, head: Vec<u16>, final_norm: Vec<u16>,
    rope: Vec<u16>, layers: Vec<Layer>,
    cached_decode: AtomicPtr<Decode>,
}

impl Drop for Model {
    fn drop(&mut self) {
        let cached = *self.cached_decode.get_mut();
        if !cached.is_null() {
            // Exclusive model ownership also owns its idle decode allocation.
            unsafe { drop(Box::from_raw(cached)); }
        }
    }
}

impl Model {
    pub(crate) async fn load(inventory: &Inventory) -> Result<Self, AssetError> {
        let embedding = bf16(inventory.read_full_table("model.embed_tokens.weight").await?);
        let head = bf16(inventory.read_full_table("lm_head.weight").await?);
        let final_norm = encoded(inventory.read_final_norm().await?);
        let mut layers = Vec::with_capacity(LAYERS);
        for layer in 0..LAYERS { layers.push(Layer::load(inventory, layer).await?); }
        let mut math = Portable;
        let correction = |rotations: f32| HEAD as f32
            * ln(ROPE_ORIGINAL_CONTEXT / (rotations * 2.0 * core::f32::consts::PI))
            / (2.0 * ln(ROPE_THETA));
        let low = correction(ROPE_BETA_FAST).max(0.0);
        let mut high = correction(ROPE_BETA_SLOW).min((HEAD - 1) as f32);
        if low == high { high += 0.001; }
        let magnitude = 1.0 + 0.1 * ln(ROPE_FACTOR);
        let mut frequencies = [0.0_f32; HEAD / 2];
        for (pair, frequency) in frequencies.iter_mut().enumerate() {
            let base = math.pow(ROPE_THETA, 2.0 * pair as f32 / HEAD as f32);
            let ramp = ((pair as f32 - low) / (high - low)).clamp(0.0, 1.0);
            let mask = 1.0 - ramp;
            *frequency = (1.0 / (ROPE_FACTOR * base)) * (1.0 - mask)
                + (1.0 / base) * mask;
        }
        let mut rope = Vec::with_capacity(MAX_POSITIONS * HEAD * 2);
        for position in 0..MAX_POSITIONS {
            for &frequency in &frequencies {
                let (sin, cos) = math.sin_cos(position as f32 * frequency);
                let (sin, cos) = (sin * magnitude, cos * magnitude);
                rope.extend([bits(cos), bits(-sin), bits(sin), bits(cos)]);
            }
        }
        Ok(Self { embedding, head, final_norm, rope, layers,
            cached_decode: AtomicPtr::new(ptr::null_mut()) })
    }
}

struct Cache { key: Vec<u16>, value: Vec<u16> }

#[derive(Default)]
struct Tensors {
    ids: Vec<i32>, positions: Vec<i32>, scatter: Vec<i32>, gather: Vec<i32>, mask: Vec<u8>,
    query: Vec<u16>, hidden: [Vec<u16>; 2], attended: Vec<u16>, logits: Vec<u16>,
    qkv: Vec<u64>, mixture: Vec<u64>, norm: Vec<u16>, scores: Vec<f32>,
}

impl Tensors {
    fn resize(&mut self, rows: usize, attention: usize) -> Option<()> {
        self.ids.resize(rows, 0); self.positions.resize(rows, 0); self.scatter.resize(rows, 0);
        self.gather.resize(attention, 0);
        for (slot, index) in self.gather.iter_mut().enumerate() { *index = slot as i32; }
        self.mask.resize(rows.checked_mul(attention)?, 0);
        self.query.resize(rows.checked_mul(QUERY_WIDTH)?, 0);
        for hidden in &mut self.hidden { hidden.resize(rows.checked_mul(WIDTH)?, 0); }
        self.attended.resize(rows.checked_mul(QUERY_WIDTH)?, 0);
        self.logits.resize(rows.checked_mul(VOCAB)?, 0);
        self.qkv.resize(((WIDTH + 2 * KV_WIDTH) * 2).div_ceil(8), 0);
        let mixture_bytes = 4 * WIDTH + 4 * EXPERTS + 10 * EXPERT_HIDDEN
            + 8 * WIDTH + 12 * ACTIVE_EXPERTS + 32;
        self.mixture.resize(mixture_bytes.div_ceil(8), 0);
        self.norm.resize(WIDTH, 0);
        self.scores.resize(attention, 0.0);
        Some(())
    }
}

pub struct Decode {
    capacity: usize, position: usize, prepared: Option<usize>,
    caches: Vec<Cache>, tensors: Tensors, logits: Vec<u16>,
    prompt: Vec<usize>, prompt_logits: Vec<u16>,
}

impl Decode {
    pub fn new(capacity: usize) -> Option<Self> {
        if capacity == 0 || capacity > MAX_POSITIONS { return None; }
        let elements = capacity.checked_mul(KV_WIDTH)?;
        let caches = (0..LAYERS).map(|_| Cache { key: vec![0; elements], value: vec![0; elements] }).collect();
        Some(Self { capacity, position: 0, prepared: None, caches,
            tensors: Tensors::default(), logits: vec![0; VOCAB],
            prompt: Vec::new(), prompt_logits: Vec::new() })
    }

    pub fn prefill(&mut self, model: &Model, tokens: &[usize]) -> Option<()> {
        if tokens.is_empty() { return Some(()); }
        self.run(model, tokens)?;
        self.prepared = tokens.last().copied();
        Some(())
    }

    pub fn forward_logits(&mut self, model: &Model, token: usize) -> Option<()> {
        if self.prepared.take() == Some(token) { return Some(()); }
        self.run(model, core::slice::from_ref(&token))
    }

    pub fn select_token(&self) -> Option<usize> {
        let mut best = 0;
        let mut maximum = f32::NEG_INFINITY;
        for (index, &value) in self.logits.iter().enumerate() {
            let value = f32::from_bits(u32::from(value) << 16);
            if value.is_nan() { return None; }
            if value > maximum { maximum = value; best = index; }
        }
        maximum.is_finite().then_some(best)
    }

    pub fn sample(&self, selected: usize, count: usize)
        -> Option<wasm_direct_service_ai_inference_protocol::sampling::Sample> {
        wasm_direct_service_ai_inference_protocol::sampling::bf16(
            &self.logits, selected, count)
    }

    fn run(&mut self, model: &Model, tokens: &[usize]) -> Option<()> {
        let rows = tokens.len();
        let end = self.position.checked_add(rows)?;
        if rows == 0 || end > self.capacity || tokens.iter().any(|&token| token >= VOCAB) { return None; }
        self.tensors.resize(rows, end)?;
        let buffers = &mut self.tensors;
        for (row, &token) in tokens.iter().enumerate() {
            buffers.ids[row] = token as i32;
            buffers.positions[row] = (self.position + row) as i32;
            buffers.scatter[row] = (self.position + row) as i32;
        }
        let layer = model.layers.first()?;
        let cache = self.caches.first_mut()?;
        let first = [pointer(&model.embedding), pointer(&buffers.ids), pointer(&layer.query),
            pointer(&layer.query_bias), pointer(&layer.key), pointer(&layer.key_bias), pointer(&layer.value),
            pointer(&layer.value_bias), pointer(&model.rope), pointer(&buffers.positions), pointer(&buffers.scatter),
            output(&mut cache.key), output(&mut cache.value), pointer(&layer.input_norm), output(&mut buffers.query),
            output(&mut buffers.hidden[0]), output(&mut buffers.qkv), rows as u64, WIDTH as u64,
            QUERY_HEADS as u64, KEY_HEADS as u64, HEAD as u64, RMS_EPSILON.to_bits() as u64,
            end as u64];
        marker::<Accelerator, arch::Npu, _>(stage_functions::gpt_first_tokenwise)(first.as_ptr());
        let mut hidden = 0;
        for layer_index in 0..LAYERS {
            let layer = model.layers.get(layer_index)?;
            let cache = self.caches.get_mut(layer_index)?;
            for row in 0..rows {
                let position = self.position + row;
                let begin = if windowed(layer_index) { (position + 1).saturating_sub(SLIDING_WINDOW) } else { 0 };
                for column in 0..end {
                    buffers.mask[row * end + column] = (column >= begin && column <= position) as u8;
                }
            }
            let attention = [pointer(&buffers.query), pointer(&buffers.gather), pointer(&cache.key),
                pointer(&cache.value), pointer(&buffers.mask), pointer(&layer.sinks), output(&mut buffers.attended),
                output(&mut buffers.scores), rows as u64, end as u64, QUERY_HEADS as u64,
                KEY_HEADS as u64, HEAD as u64, rows as u64, SCORE_SCALE.to_bits() as u64,
                end as u64];
            marker::<Accelerator, arch::Npu, _>(stage_functions::gpt_attention)(attention.as_ptr());
            let next_hidden = hidden ^ 1;
            let inputs = layer.post_inputs(pointer(&buffers.attended), pointer(&buffers.hidden[hidden]));
            if let Some(next) = model.layers.get(layer_index + 1) {
                let next_cache = self.caches.get_mut(layer_index + 1)?;
                let mut words = [0_u64; 45];
                words[..16].copy_from_slice(&inputs);
                words[16..28].copy_from_slice(&[pointer(&next.query), pointer(&next.query_bias),
                    pointer(&next.key), pointer(&next.key_bias), pointer(&next.value), pointer(&next.value_bias),
                    pointer(&model.rope), pointer(&buffers.positions), pointer(&buffers.scatter),
                    output(&mut next_cache.key), output(&mut next_cache.value), pointer(&next.input_norm)]);
                words[28..44].copy_from_slice(&[output(&mut buffers.query), output(&mut buffers.hidden[next_hidden]),
                    output(&mut buffers.mixture), output(&mut buffers.qkv), rows as u64, WIDTH as u64,
                    EXPERT_HIDDEN as u64, QUERY_HEADS as u64, KEY_HEADS as u64, HEAD as u64,
                    EXPERTS as u64, ACTIVE_EXPERTS as u64, RMS_EPSILON.to_bits() as u64,
                    SWIGLU_ALPHA.to_bits() as u64, SWIGLU_LIMIT.to_bits() as u64, BLOCK as u64]);
                words[44] = end as u64;
                marker::<Accelerator, arch::Npu, _>(stage_functions::gpt_mid_tokenwise_moe)(words.as_ptr());
                hidden = next_hidden;
            } else {
                let mut words = [0_u64; 33];
                words[..16].copy_from_slice(&inputs);
                words[16..].copy_from_slice(&[pointer(&model.final_norm), pointer(&model.head), output(&mut buffers.logits),
                    output(&mut buffers.hidden[next_hidden]), output(&mut buffers.mixture), output(&mut buffers.norm),
                    rows as u64, WIDTH as u64, EXPERT_HIDDEN as u64, QUERY_WIDTH as u64, EXPERTS as u64,
                    ACTIVE_EXPERTS as u64, VOCAB as u64, RMS_EPSILON.to_bits() as u64,
                    SWIGLU_ALPHA.to_bits() as u64, SWIGLU_LIMIT.to_bits() as u64, BLOCK as u64]);
                marker::<Accelerator, arch::Npu, _>(stage_functions::gpt_last_tokenwise_moe)(words.as_ptr());
            }
        }
        let begin = (rows - 1).checked_mul(VOCAB)?;
        self.logits.copy_from_slice(&buffers.logits[begin..begin + VOCAB]);
        self.position = end;
        Some(())
    }
}

pub fn generate(model: &Model, prompt: &[usize], limit: usize, context: usize,
    probabilities: Option<usize>)
    -> Option<(Vec<usize>, Finish, Vec<wasm_direct_service_ai_inference_protocol::sampling::Sample>, usize)> {
    let capacity = prompt.len().checked_add(limit)?;
    if capacity > context { return None; }
    let cached = model.cached_decode.swap(ptr::null_mut(), Ordering::Acquire);
    let mut state = if cached.is_null() { Box::new(Decode::new(capacity)?) } else {
        // The swap transfers sole ownership from the model to this request.
        unsafe { Box::from_raw(cached) }
    };
    if state.capacity < capacity { state = Box::new(Decode::new(capacity)?); }
    let cached_prompt = state.prompt == prompt && state.prompt_logits.len() == VOCAB;
    let retained = if cached_prompt { prompt.len() } else { 0 };
    for cache in &mut state.caches {
        cache.key[retained * KV_WIDTH..].fill(0);
        cache.value[retained * KV_WIDTH..].fill(0);
    }
    if cached_prompt {
        state.position = prompt.len();
        state.prepared = prompt.last().copied();
        let state = &mut *state;
        state.logits.copy_from_slice(&state.prompt_logits);
    } else {
        state.position = 0;
        state.prepared = None;
        state.prefill(model, prompt)?;
        state.prompt.clear();
        state.prompt.extend_from_slice(prompt);
        let state = &mut *state;
        state.prompt_logits.clear();
        state.prompt_logits.extend_from_slice(&state.logits);
    }
    let mut token = *prompt.last()?;
    let mut produced = Vec::new();
    let mut samples = Vec::new();
    let mut finish = Finish::Length;
    let mut harmony = crate::harmony::Harmony::new();
    while produced.len() < limit {
        state.forward_logits(model, token)?;
        harmony.mask(&mut state.logits);
        let next = state.select_token()?;
        harmony.advance(next);
        if OfficialTokenizer::is_stop(next) { finish = Finish::Stop; break; }
        if let Some(count) = probabilities { samples.push(state.sample(next, count)?); }
        produced.push(next);
        token = next;
    }
    let cached = Box::into_raw(state);
    if model.cached_decode.compare_exchange(ptr::null_mut(), cached,
        Ordering::Release, Ordering::Relaxed).is_err() {
        // A concurrent request already returned its allocation to the model.
        unsafe { drop(Box::from_raw(cached)); }
    }
    Some((produced, finish, samples, retained))
}
