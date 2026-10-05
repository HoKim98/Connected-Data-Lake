//! Prefill and decode over the GPT-OSS-120B stages.
//!
//! [`Decode::run`] drives one forward pass as the kernelwise pipeline does:
//! the first stage, then per layer one attention stage (sliding window on
//! even layers, full attention on odd ones) followed by the next mixture
//! stage, and the last stage with the vocabulary projection. Every stage
//! call carries the accelerator placement request at its call site; the
//! stage bodies in [`crate::serving`] stay portable Rust.

use alloc::{vec, vec::Vec};
use polyasm::property::{Accelerator, arch, marker};
use wasm_direct_core::math::{decoder::Math, elementary::{Portable, ln}};
use wasm_direct_service_ai_inference_protocol::{response::Finish, sampling::Sample};

use crate::{config::*, harmony::Harmony, serving, tokenizer::OfficialTokenizer};

const QUERY_WIDTH: usize = QUERY_HEADS * HEAD;
const KV_WIDTH: usize = KEY_HEADS * HEAD;
/// Values one MXFP4 block carries.
const BLOCK: usize = 32;
/// Physical rows per logical row of the interleaved gate/up tensors.
const GATE_UP_PITCH: u64 = 2;

fn bits(value: f32) -> u16 {
    serving::bf16_bits(value)
}

fn pointer<T>(values: &[T]) -> u64 { values.as_ptr() as usize as u64 }
fn output<T>(values: &mut [T]) -> u64 { values.as_mut_ptr() as usize as u64 }

/// Addresses of one decoder layer's published tensors.
struct Layer {
    input_norm: u64, post_norm: u64,
    query: u64, query_bias: u64, key: u64, key_bias: u64, value: u64, value_bias: u64,
    output: u64, output_bias: u64, sinks: u64, router: u64, router_bias: u64,
    gate_up_blocks: u64, gate_up_scales: u64, gate_up_bias: u64,
    down_blocks: u64, down_scales: u64, down_bias: u64,
}

/// The published checkpoint tensors by address, and the rotary table.
pub struct Model {
    embedding: u64,
    head: u64,
    final_norm: u64,
    rope: Vec<u16>,
    layers: Vec<Layer>,
}

/// Coefficients `[[cos, −sin], [sin, cos]] · m` of the YaRN-scaled rotary
/// table, one 2×2 BF16 matrix per position and pair.
fn rotary_table(positions: usize) -> Vec<u16> {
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
        *frequency = (1.0 / (ROPE_FACTOR * base)) * (1.0 - mask) + (1.0 / base) * mask;
    }
    let mut rope = Vec::with_capacity(positions * HEAD * 2);
    for position in 0..positions {
        for &frequency in &frequencies {
            let (sin, cos) = math.sin_cos(position as f32 * frequency);
            let (sin, cos) = (sin * magnitude, cos * magnitude);
            rope.extend([bits(cos), bits(-sin), bits(sin), bits(cos)]);
        }
    }
    rope
}

impl Model {
    /// Binds the published tensors. `tensor` answers the address and byte
    /// length of one named tensor; a missing name or another length answers
    /// `None`. The addressed bytes stay valid and unchanged while this model
    /// lives. `positions` bounds the rotary table.
    pub fn bind(tensor: impl Fn(&str) -> Option<(u64, usize)>, positions: usize)
        -> Option<Self> {
        let at = |name: &str, bytes: usize| -> Option<u64> {
            let (address, length) = tensor(name)?;
            (length == bytes).then_some(address)
        };
        let gate_up_rows = EXPERTS * 2 * EXPERT_HIDDEN;
        let mut layers = Vec::with_capacity(LAYERS);
        for index in 0..LAYERS {
            let name = |suffix: &str| alloc::format!("model.layers.{index}.{suffix}");
            layers.push(Layer {
                input_norm: at(&name("input_layernorm.weight"), 2 * WIDTH)?,
                post_norm: at(&name("post_attention_layernorm.weight"), 2 * WIDTH)?,
                query: at(&name("self_attn.q_proj.weight"), 2 * QUERY_WIDTH * WIDTH)?,
                query_bias: at(&name("self_attn.q_proj.bias"), 2 * QUERY_WIDTH)?,
                key: at(&name("self_attn.k_proj.weight"), 2 * KV_WIDTH * WIDTH)?,
                key_bias: at(&name("self_attn.k_proj.bias"), 2 * KV_WIDTH)?,
                value: at(&name("self_attn.v_proj.weight"), 2 * KV_WIDTH * WIDTH)?,
                value_bias: at(&name("self_attn.v_proj.bias"), 2 * KV_WIDTH)?,
                output: at(&name("self_attn.o_proj.weight"), 2 * WIDTH * QUERY_WIDTH)?,
                output_bias: at(&name("self_attn.o_proj.bias"), 2 * WIDTH)?,
                sinks: at(&name("self_attn.sinks"), 2 * QUERY_HEADS)?,
                router: at(&name("mlp.router.weight"), 2 * EXPERTS * WIDTH)?,
                router_bias: at(&name("mlp.router.bias"), 2 * EXPERTS)?,
                gate_up_blocks: at(&name("mlp.experts.gate_up_proj_blocks"),
                    gate_up_rows * WIDTH / 2)?,
                gate_up_scales: at(&name("mlp.experts.gate_up_proj_scales"),
                    gate_up_rows * WIDTH / BLOCK)?,
                gate_up_bias: at(&name("mlp.experts.gate_up_proj_bias"), 2 * gate_up_rows)?,
                down_blocks: at(&name("mlp.experts.down_proj_blocks"),
                    EXPERTS * WIDTH * EXPERT_HIDDEN / 2)?,
                down_scales: at(&name("mlp.experts.down_proj_scales"),
                    EXPERTS * WIDTH * EXPERT_HIDDEN / BLOCK)?,
                down_bias: at(&name("mlp.experts.down_proj_bias"), 2 * EXPERTS * WIDTH)?,
            });
        }
        Some(Self {
            embedding: at("model.embed_tokens.weight", 2 * VOCAB * WIDTH)?,
            head: at("lm_head.weight", 2 * VOCAB * WIDTH)?,
            final_norm: at("model.norm.weight", 2 * WIDTH)?,
            rope: rotary_table(positions.min(MAX_POSITIONS)),
            layers,
        })
    }

    /// Positions the rotary table covers.
    pub fn positions(&self) -> usize {
        self.rope.len() / (HEAD * 2)
    }
}

struct Cache { key: Vec<u16>, value: Vec<u16> }

#[derive(Default)]
struct Buffers {
    ids: Vec<i32>, positions: Vec<i32>, scatter: Vec<i32>,
    /// The rotary rows of the step's positions; `positions` index them.
    rope: Vec<u16>,
    gather: Vec<i32>, mask: Vec<u8>, scores: Vec<f32>,
    query: Vec<u16>, attended: Vec<u16>, hidden: [Vec<u16>; 2],
    /// New key and value rows a stage hands to the attention stage.
    keys: Vec<u16>, values: Vec<u16>,
    logits: Vec<u16>, workspace: Vec<u64>,
    /// The projection workspace of a mixture stage beside its mixture
    /// workspace.
    projection: Vec<u64>,
    allowed: Vec<u8>, indices: Vec<i32>, result: Vec<i32>,
}

impl Buffers {
    fn resize(&mut self, rows: usize, attention: usize) -> Option<()> {
        self.ids.resize(rows, 0);
        self.positions.resize(rows, 0);
        self.rope.resize(rows.checked_mul(HEAD * 2)?, 0);
        self.scatter.resize(rows, 0);
        self.gather.resize(attention, 0);
        self.mask.resize(rows.checked_mul(attention)?, 0);
        self.scores.resize(attention, 0.0);
        self.query.resize(rows.checked_mul(QUERY_WIDTH)?, 0);
        self.attended.resize(rows.checked_mul(QUERY_WIDTH)?, 0);
        self.keys.resize(rows.checked_mul(KV_WIDTH)?, 0);
        self.values.resize(rows.checked_mul(KV_WIDTH)?, 0);
        for hidden in &mut self.hidden { hidden.resize(rows.checked_mul(WIDTH)?, 0); }
        self.logits.resize(VOCAB, 0);
        let bytes = serving::attention_input_bytes(rows, WIDTH, QUERY_WIDTH, KV_WIDTH)
            .max(serving::mixture_bytes(rows, WIDTH, EXPERT_HIDDEN, EXPERTS))
            .max(serving::last_bytes(rows, WIDTH, EXPERT_HIDDEN, EXPERTS));
        self.workspace.resize(bytes.div_ceil(8), 0);
        let projection = serving::attention_input_bytes(rows, WIDTH, QUERY_WIDTH, KV_WIDTH);
        self.projection.resize(projection.div_ceil(8), 0);
        Some(())
    }
}

/// One conversation's key/value caches, step buffers and last logits row.
pub struct Decode {
    capacity: usize,
    position: usize,
    prepared: Option<usize>,
    caches: Vec<Cache>,
    buffers: Buffers,
    logits: Vec<u16>,
}

impl Decode {
    /// Caches for `capacity` positions.
    pub fn new(capacity: usize) -> Option<Self> {
        if capacity == 0 || capacity > MAX_POSITIONS { return None; }
        let elements = capacity.checked_mul(KV_WIDTH)?;
        let caches = (0..LAYERS)
            .map(|_| Cache { key: vec![0; elements], value: vec![0; elements] })
            .collect();
        Some(Self { capacity, position: 0, prepared: None, caches,
            buffers: Buffers::default(), logits: vec![0; VOCAB] })
    }

    /// The BF16 logits row of the last position run.
    pub fn logits(&self) -> &[u16] { &self.logits }

    /// Runs the whole prompt as one prefill step.
    pub fn prefill(&mut self, model: &Model, tokens: &[usize]) -> Option<()> {
        if tokens.is_empty() { return Some(()); }
        self.run(model, tokens)?;
        self.prepared = tokens.last().copied();
        Some(())
    }

    /// Runs one decode step for `token`; the prefill's own last token
    /// answers the logits the prefill left.
    pub fn forward_logits(&mut self, model: &Model, token: usize) -> Option<()> {
        if self.prepared.take() == Some(token) { return Some(()); }
        self.run(model, core::slice::from_ref(&token))
    }

    /// The first strict BF16 maximum among the tokens the Harmony grammar
    /// allows next.
    pub fn select_token(&mut self, harmony: &Harmony) -> Option<usize> {
        let buffers = &mut self.buffers;
        buffers.allowed.resize(VOCAB, 0);
        harmony.allowed(&mut buffers.allowed);
        buffers.indices.clear();
        buffers.indices.push(0);
        buffers.result.clear();
        buffers.result.push(-1);
        let words = [pointer(&self.logits), pointer(&buffers.indices), pointer(&buffers.allowed),
            output(&mut buffers.result), 1, VOCAB as u64];
        marker::<Accelerator, arch::Npu, _>(serving::greedy_sample)(words.as_ptr());
        usize::try_from(buffers.result[0]).ok()
    }

    /// Log probabilities of the last logits row under the Harmony mask.
    pub fn sample(&self, harmony: &Harmony, selected: usize, count: usize) -> Option<Sample> {
        let mut masked = self.logits.clone();
        harmony.mask(&mut masked);
        wasm_direct_service_ai_inference_protocol::sampling::bf16(&masked, selected, count)
    }

    /// One forward pass over `tokens` at the next positions.
    pub fn run(&mut self, model: &Model, tokens: &[usize]) -> Option<()> {
        let rows = tokens.len();
        let start = self.position;
        let end = start.checked_add(rows)?;
        if rows == 0 || end > self.capacity || end > model.positions()
            || tokens.iter().any(|&token| token >= VOCAB) {
            return None;
        }
        let buffers = &mut self.buffers;
        buffers.resize(rows, end)?;
        // Each stage rotates by the rotary rows of this step's positions,
        // gathered here: row `r` of the step table is position `start + r`.
        let table = HEAD * 2;
        for (row, &token) in tokens.iter().enumerate() {
            buffers.ids[row] = token as i32;
            buffers.positions[row] = row as i32;
            buffers.scatter[row] = (start + row) as i32;
            let at = (start + row).checked_mul(table)?;
            buffers.rope[row * table..(row + 1) * table].copy_from_slice(model.rope.get(at..at + table)?);
        }
        let (rows_word, epsilon) = (rows as u64, u64::from(RMS_EPSILON.to_bits()));
        // A prompt from position 0 and one decoded row hand their new key and
        // value rows to the attention stage, which writes its own caches.
        let handed = start == 0 || rows == 1;
        let layer = model.layers.first()?;
        let cache = self.caches.first_mut()?;
        let (scatter, keys, values) = if handed {
            (0, output(&mut buffers.keys), output(&mut buffers.values))
        } else {
            (pointer(&buffers.scatter), output(&mut cache.key), output(&mut cache.value))
        };
        let first = [model.embedding, pointer(&buffers.ids), layer.query, layer.query_bias,
            layer.key, layer.key_bias, layer.value, layer.value_bias, pointer(&buffers.rope),
            pointer(&buffers.positions), scatter, keys, values, layer.input_norm,
            output(&mut buffers.query), output(&mut buffers.hidden[0]), output(&mut buffers.workspace),
            rows_word, WIDTH as u64, QUERY_HEADS as u64, KEY_HEADS as u64, HEAD as u64, epsilon];
        if handed {
            marker::<Accelerator, arch::Npu, _>(serving::first_tokenwise_rows)(first.as_ptr());
        } else {
            marker::<Accelerator, arch::Npu, _>(serving::first_tokenwise)(first.as_ptr());
        }
        let mixture = [EXPERT_HIDDEN as u64, QUERY_HEADS as u64, KEY_HEADS as u64,
            HEAD as u64, EXPERTS as u64, ACTIVE_EXPERTS as u64, epsilon,
            u64::from(SWIGLU_ALPHA.to_bits()), u64::from(SWIGLU_LIMIT.to_bits()), GATE_UP_PITCH];
        let mut hidden = 0;
        for index in 0..LAYERS {
            let layer = model.layers.get(index)?;
            let sliding = windowed(index);
            let width = if sliding { end.min(rows + SLIDING_WINDOW - 1) } else { end };
            let origin = end - width;
            buffers.gather.resize(width, 0);
            for (entry, slot) in buffers.gather.iter_mut().enumerate() {
                *slot = (origin + entry) as i32;
            }
            buffers.mask.resize(rows * width, 0);
            for row in 0..rows {
                let position = start + row;
                for column in 0..width {
                    let key = origin + column;
                    buffers.mask[row * width + column] = (key <= position
                        && (!sliding || position - key < SLIDING_WINDOW)) as u8;
                }
            }
            let cache = self.caches.get_mut(index)?;
            let operands = [pointer(&buffers.query), pointer(&buffers.gather),
                output(&mut cache.key), output(&mut cache.value), pointer(&buffers.mask), layer.sinks,
                output(&mut buffers.attended), output(&mut buffers.scores)];
            // A prompt from position 0 gathers exactly its own rows, and one
            // decoded row gathers `width` keys: either call holds one extent,
            // and the mask carries the window.
            let shape = [QUERY_HEADS as u64, KEY_HEADS as u64, HEAD as u64,
                u64::from(SCORE_SCALE.to_bits())];
            if handed {
                let mut words = [0_u64; 17];
                words[..8].copy_from_slice(&operands);
                words[8..12].copy_from_slice(&shape);
                words[12] = width as u64;
                words[13..16].copy_from_slice(&[pointer(&buffers.keys), pointer(&buffers.values),
                    pointer(&buffers.scatter)]);
                words[16] = SLIDING_WINDOW as u64;
                if rows == 1 {
                    marker::<Accelerator, arch::Npu, _>(serving::decode_attention)(words.as_ptr());
                } else if sliding {
                    // The stage writes the prompt's causal mask itself.
                    words[4] = output(&mut buffers.mask);
                    marker::<Accelerator, arch::Npu, _>(serving::prefill_window_attention)(words.as_ptr());
                } else {
                    words[4] = output(&mut buffers.mask);
                    marker::<Accelerator, arch::Npu, _>(serving::prefill_attention)(words.as_ptr());
                }
            } else {
                let mut attention = [0_u64; 17];
                attention[..8].copy_from_slice(&operands);
                attention[8..12].copy_from_slice(&[1, rows_word, width as u64, width as u64]);
                attention[12..16].copy_from_slice(&shape);
                attention[16] = if sliding { SLIDING_WINDOW as u64 } else { 0 };
                if sliding {
                    marker::<Accelerator, arch::Npu, _>(serving::sliding_window_attention)(
                        attention.as_ptr());
                } else {
                    marker::<Accelerator, arch::Npu, _>(serving::full_attention)(attention.as_ptr());
                }
            }
            let row_bytes = (WIDTH / 2) as u64;
            let row_blocks = (WIDTH / BLOCK) as u64;
            let inputs = [pointer(&buffers.attended), pointer(&buffers.hidden[hidden]),
                layer.output, layer.output_bias, layer.post_norm, layer.router, layer.router_bias,
                layer.gate_up_blocks + row_bytes, layer.gate_up_scales + row_blocks,
                layer.gate_up_bias + 2, layer.gate_up_blocks, layer.gate_up_scales,
                layer.gate_up_bias, layer.down_blocks, layer.down_scales, layer.down_bias];
            let next_hidden = hidden ^ 1;
            if let Some(next) = model.layers.get(index + 1) {
                let cache = self.caches.get_mut(index + 1)?;
                let (scatter, keys, values) = if handed {
                    (output(&mut buffers.projection), output(&mut buffers.keys), output(&mut buffers.values))
                } else {
                    (pointer(&buffers.scatter), output(&mut cache.key), output(&mut cache.value))
                };
                let mut words = [0_u64; 43];
                words[..16].copy_from_slice(&inputs);
                words[16..31].copy_from_slice(&[next.query, next.query_bias, next.key,
                    next.key_bias, next.value, next.value_bias, pointer(&buffers.rope),
                    pointer(&buffers.positions), scatter, keys, values, next.input_norm,
                    output(&mut buffers.query), output(&mut buffers.hidden[next_hidden]),
                    output(&mut buffers.workspace)]);
                words[31] = rows_word;
                words[32] = WIDTH as u64;
                words[33..].copy_from_slice(&mixture);
                if handed {
                    marker::<Accelerator, arch::Npu, _>(serving::mid_tokenwise_moe_rows)(words.as_ptr());
                } else {
                    marker::<Accelerator, arch::Npu, _>(serving::mid_tokenwise_moe)(words.as_ptr());
                }
                hidden = next_hidden;
            } else {
                // Only the last row reaches the logits: the last stage takes
                // that row of the attended and hidden rows, whose arithmetic
                // is the arithmetic of the whole step's row.
                let mut words = [0_u64; 33];
                words[..16].copy_from_slice(&inputs);
                words[0] += ((rows - 1) * QUERY_WIDTH * 2) as u64;
                words[1] += ((rows - 1) * WIDTH * 2) as u64;
                words[16..20].copy_from_slice(&[model.final_norm, model.head,
                    output(&mut buffers.logits), output(&mut buffers.workspace)]);
                words[20] = 1;
                words[21] = WIDTH as u64;
                words[22..32].copy_from_slice(&mixture);
                words[32] = VOCAB as u64;
                if handed {
                    marker::<Accelerator, arch::Npu, _>(serving::last_tokenwise_rows)(words.as_ptr());
                } else {
                    marker::<Accelerator, arch::Npu, _>(
                        serving::last_tokenwise_moe_with_lm_head)(words.as_ptr());
                }
            }
        }
        self.logits.copy_from_slice(buffers.logits.get(..VOCAB)?);
        self.position = end;
        Some(())
    }
}

/// Consumes `prompt` and generates up to `limit` tokens under the Harmony
/// grammar. The answer carries the produced tokens, what ended them, the
/// requested log probabilities and the reused prompt tokens.
pub fn generate(model: &Model, prompt: &[usize], limit: usize, context: usize,
    probabilities: Option<usize>) -> Option<(Vec<usize>, Finish, Vec<Sample>, usize)> {
    let capacity = prompt.len().checked_add(limit)?;
    if capacity > context { return None; }
    let mut state = Decode::new(capacity)?;
    state.prefill(model, prompt)?;
    let mut token = *prompt.last()?;
    let mut produced = Vec::new();
    let mut samples = Vec::new();
    let mut finish = Finish::Length;
    let mut harmony = Harmony::new();
    while produced.len() < limit {
        state.forward_logits(model, token)?;
        let next = state.select_token(&harmony)?;
        if OfficialTokenizer::is_stop(next) { finish = Finish::Stop; break; }
        if let Some(count) = probabilities { samples.push(state.sample(&harmony, next, count)?); }
        harmony.advance(next);
        produced.push(next);
        token = next;
    }
    Some((produced, finish, samples, 0))
}
