//! The published GPT-OSS-120B decoder, over a borrowed checkpoint.
//!
//! The decoder holds grouped-query attention with learned per-head sinks and
//! alternating sliding windows, YaRN-scaled rotary position encoding, RMS
//! normalization, and a 128-expert mixture whose four active experts run a
//! clamped gated activation over MXFP4 weights. Every elementary kernel comes
//! from `wasm_direct_core::math`, and every stored matrix this decoder
//! multiplies by enters [`crate::contraction::contracted`], the one entry
//! that requests [`polyasm::property::bf16_tile_8x16`] for exact BF16
//! tiles.
//! The two
//! weighted sums a mixture takes over values it has just computed stay in
//! `wasm_direct_core::math::mixture::accumulate`, one scaled addition per
//! term, because the cache they read is laid out token by token.
//!
//! The checkpoint stays borrowed. A caller maps the published safetensors
//! payload and hands this module byte ranges; nothing here copies a tensor.

use alloc::{vec, vec::Vec};
use wasm_direct_core::math::{
    attention::{KeyValue, KvCache},
    decoder::Math,
    mixture::{Gate, Route, accumulate, clamped_swiglu, select},
    quantized::Mxfp4Planes,
    transformer::rms_norm,
    weights::{BFloat16, Weights},
};

use crate::{
    checkpoint::assets::Inventory,
    config,
    config::{
        ACTIVE_EXPERTS, EXPERT_HIDDEN, EXPERTS, HEAD, KEY_HEADS, LAYERS,
        QUERY_HEADS, RMS_EPSILON, ROPE_BETA_FAST, ROPE_BETA_SLOW, ROPE_FACTOR,
        ROPE_ORIGINAL_CONTEXT, ROPE_THETA, SCORE_SCALE, SLIDING_WINDOW,
        SWIGLU_ALPHA, SWIGLU_LIMIT, VOCAB, WIDTH,
    },
    contraction::{InterleavedMxfp4, contracted, project, project_head_window},
    tokenizer::OfficialTokenizer,
};

/// Width of the query projection output.
pub const QUERY_WIDTH: usize = QUERY_HEADS * HEAD;
/// Width of the key and value projection outputs.
pub const KEY_WIDTH: usize = KEY_HEADS * HEAD;
/// Query heads that share one key head.
const GROUP: usize = QUERY_HEADS / KEY_HEADS;

/// One expert's three MXFP4 matrices.
pub struct Expert<'a> {
    /// `EXPERT_HIDDEN * WIDTH` gate weights.
    pub gate: InterleavedMxfp4<'a>,
    /// `EXPERT_HIDDEN * WIDTH` value weights.
    pub up: InterleavedMxfp4<'a>,
    /// `WIDTH * EXPERT_HIDDEN` output weights.
    pub down: Mxfp4Planes<'a>,
    /// One bias per hidden unit on the gate branch.
    pub gate_bias: &'a [f32],
    /// One bias per hidden unit on the value branch.
    pub up_bias: &'a [f32],
    /// One bias per residual component on the output branch.
    pub down_bias: &'a [f32],
}

/// One decoder layer of the published checkpoint.
pub struct Layer<'a> {
    /// Attention-input normalization weights.
    pub input_norm: &'a [f32],
    /// Mixture-input normalization weights.
    pub post_attention_norm: &'a [f32],
    /// `QUERY_WIDTH * WIDTH` query projection.
    pub query: Weights<'a, BFloat16>,
    /// `KEY_WIDTH * WIDTH` key projection.
    pub key: Weights<'a, BFloat16>,
    /// `KEY_WIDTH * WIDTH` value projection.
    pub value: Weights<'a, BFloat16>,
    /// `WIDTH * QUERY_WIDTH` output projection.
    pub output: Weights<'a, BFloat16>,
    /// One bias per query component.
    pub query_bias: &'a [f32],
    /// One bias per key component.
    pub key_bias: &'a [f32],
    /// One bias per value component.
    pub value_bias: &'a [f32],
    /// One bias per residual component.
    pub output_bias: &'a [f32],
    /// One learned sink logit per query head.
    pub sinks: &'a [f32],
    /// `EXPERTS * WIDTH` router projection.
    pub router: Weights<'a, BFloat16>,
    /// One bias per expert.
    pub router_bias: &'a [f32],
    /// Every expert this layer holds.
    pub experts: Vec<Expert<'a>>,
}

/// The whole published decoder, borrowed from a mapped checkpoint.
pub struct Model<'a> {
    /// `VOCAB * WIDTH` token embedding table.
    pub embedding: Weights<'a, BFloat16>,
    /// `VOCAB * WIDTH` output projection.
    pub head: Weights<'a, BFloat16>,
    /// Final normalization weights.
    pub final_norm: &'a [f32],
    /// Every decoder layer, in order.
    pub layers: Vec<Layer<'a>>,
}

impl Model<'_> {
    /// Rejects a checkpoint whose shapes disagree with the published config
    /// before a single token decodes.
    pub fn validate(&self) -> Option<()> {
        if self.layers.len() != LAYERS
            || self.embedding.len() != VOCAB * WIDTH
            || self.head.len() != VOCAB * WIDTH
            || self.final_norm.len() != WIDTH
        {
            return None;
        }
        for layer in &self.layers {
            if layer.input_norm.len() != WIDTH
                || layer.post_attention_norm.len() != WIDTH
                || layer.query.len() != QUERY_WIDTH * WIDTH
                || layer.key.len() != KEY_WIDTH * WIDTH
                || layer.value.len() != KEY_WIDTH * WIDTH
                || layer.output.len() != WIDTH * QUERY_WIDTH
                || layer.query_bias.len() != QUERY_WIDTH
                || layer.key_bias.len() != KEY_WIDTH
                || layer.value_bias.len() != KEY_WIDTH
                || layer.output_bias.len() != WIDTH
                || layer.sinks.len() != QUERY_HEADS
                || layer.router.len() != EXPERTS * WIDTH
                || layer.router_bias.len() != EXPERTS
                || layer.experts.len() != EXPERTS
            {
                return None;
            }
            for expert in &layer.experts {
                if expert.gate.len() != EXPERT_HIDDEN * WIDTH
                    || expert.up.len() != EXPERT_HIDDEN * WIDTH
                    || expert.down.len() != WIDTH * EXPERT_HIDDEN
                    || expert.gate_bias.len() != EXPERT_HIDDEN
                    || expert.up_bias.len() != EXPERT_HIDDEN
                    || expert.down_bias.len() != WIDTH
                {
                    return None;
                }
            }
        }
        Some(())
    }
}

/// One decode in progress: the key/value prefix every layer accumulated and
/// the scratch each step reuses.
pub struct Decode {
    caches: Vec<KvCache<KEY_HEADS, HEAD, f32, Vec<KeyValue<KEY_HEADS, HEAD>>>>,
    position: usize,
    frequencies: Vec<f32>,
}

impl Decode {
    /// A decode that reaches `context` tokens.
    pub fn new(context: usize) -> Self {
        let empty = KeyValue {
            key: [[0.0; HEAD]; KEY_HEADS],
            value: [[0.0; HEAD]; KEY_HEADS],
        };
        Self {
            caches: (0..LAYERS)
                .map(|_| KvCache::new(vec![empty; context]))
                .collect(),
            position: 0,
            frequencies: Vec::new(),
        }
    }

    /// The count of tokens this decode consumed.
    pub const fn position(&self) -> usize {
        self.position
    }

    /// The YaRN-scaled inverse rotary frequencies, built once per decode.
    fn rotary_frequencies<M: Math>(&mut self, math: &mut M) -> &[f32] {
        if self.frequencies.is_empty() {
            let pairs = HEAD / 2;
            let width = HEAD as f32;
            let low = floor(correction(ROPE_BETA_FAST, width, math)).max(0.0);
            let high = ceiling(correction(ROPE_BETA_SLOW, width, math))
                .min((pairs - 1) as f32)
                .max(low + 1.0);
            let mut frequencies = Vec::with_capacity(pairs);
            for pair in 0..pairs {
                let exponent = 2.0 * pair as f32 / width;
                let base = 1.0 / math.pow(ROPE_THETA, exponent);
                let ramp = ((pair as f32 - low) / (high - low)).clamp(0.0, 1.0);
                let extrapolation = 1.0 - ramp;
                frequencies.push(
                    base / ROPE_FACTOR * (1.0 - extrapolation)
                        + base * extrapolation,
                );
            }
            self.frequencies = frequencies;
        }
        &self.frequencies
    }

    /// Consumes one token and answers the logits it produces.
    pub fn step<M: Math>(
        &mut self,
        math: &mut M,
        model: &Model<'_>,
        token: usize,
    ) -> Option<Vec<f32>> {
        if token >= VOCAB || self.caches.len() != LAYERS {
            return None;
        }
        let position = self.position;
        let mut state = [0.0_f32; WIDTH];
        model.embedding.decode_range(token * WIDTH, &mut state)?;
        let attention_scale = ROPE_ATTENTION;
        for index in 0..LAYERS {
            let layer = &model.layers[index];
            let mut normalized = [0.0_f32; WIDTH];
            let weight: &[f32; WIDTH] = layer.input_norm.try_into().ok()?;
            rms_norm(
                &state,
                Some(weight),
                &mut normalized,
                RMS_EPSILON,
                |v| math.sqrt(v),
            )?;
            let mixed = self.attend(
                math,
                layer,
                index,
                position,
                &normalized,
                attention_scale,
            )?;
            for (slot, value) in state.iter_mut().zip(&mixed) {
                *slot += value;
            }
            let weight: &[f32; WIDTH] =
                layer.post_attention_norm.try_into().ok()?;
            rms_norm(
                &state,
                Some(weight),
                &mut normalized,
                RMS_EPSILON,
                |v| math.sqrt(v),
            )?;
            let produced = self.mix_experts(math, layer, &normalized)?;
            for (slot, value) in state.iter_mut().zip(&produced) {
                *slot += value;
            }
        }
        let mut normalized = [0.0_f32; WIDTH];
        let weight: &[f32; WIDTH] = model.final_norm.try_into().ok()?;
        rms_norm(&state, Some(weight), &mut normalized, RMS_EPSILON, |v| {
            math.sqrt(v)
        })?;
        let mut logits = vec![0.0_f32; VOCAB];
        project(&model.head, &normalized, None, &mut logits)?;
        self.position += 1;
        Some(logits)
    }

    /// Consumes one token from bounded shard windows and selects its next ID.
    ///
    /// Each layer keeps its attention/router owner until routing completes.
    /// The selected experts then enter one at a time. Output-head rows enter
    /// in groups of at most 128, so model bytes stay within the guest heap.
    pub async fn step_streamed<M: Math>(
        &mut self,
        math: &mut M,
        inventory: &Inventory,
        final_norm: &[f32],
        token: usize,
        select_head: bool,
    ) -> Option<Option<usize>> {
        if token >= VOCAB || self.caches.len() != LAYERS {
            return None;
        }
        let embedding = inventory.read_embedding_row(token).await.ok()?;
        let mut state = [0.0_f32; WIDTH];
        state.copy_from_slice(embedding.get(..WIDTH)?);
        if embedding.len() != WIDTH {
            return None;
        }
        let position = self.position;
        for index in 0..LAYERS {
            let owner = inventory.read_layer_base(index).await.ok()?;
            let base = owner.view()?;
            let layer = Layer {
                input_norm: base.input_norm,
                post_attention_norm: base.post_attention_norm,
                query: base.query,
                key: base.key,
                value: base.value,
                output: base.output,
                query_bias: base.query_bias,
                key_bias: base.key_bias,
                value_bias: base.value_bias,
                output_bias: base.output_bias,
                sinks: base.sinks,
                router: base.router,
                router_bias: base.router_bias,
                experts: Vec::new(),
            };
            let mut normalized = [0.0_f32; WIDTH];
            let weight: &[f32; WIDTH] = layer.input_norm.try_into().ok()?;
            rms_norm(
                &state,
                Some(weight),
                &mut normalized,
                RMS_EPSILON,
                |v| math.sqrt(v),
            )?;
            let mixed = self.attend(
                math,
                &layer,
                index,
                position,
                &normalized,
                ROPE_ATTENTION,
            )?;
            for (slot, value) in state.iter_mut().zip(&mixed) {
                *slot += value;
            }
            let weight: &[f32; WIDTH] =
                layer.post_attention_norm.try_into().ok()?;
            rms_norm(
                &state,
                Some(weight),
                &mut normalized,
                RMS_EPSILON,
                |v| math.sqrt(v),
            )?;
            let mut scores = vec![0.0_f32; EXPERTS];
            project(
                &layer.router,
                &normalized,
                Some(layer.router_bias),
                &mut scores,
            )?;
            drop(layer);
            drop(owner);
            let mut routes = [Route {
                expert: 0,
                weight: 0.0,
            }; ACTIVE_EXPERTS];
            select(
                math,
                &scores,
                ACTIVE_EXPERTS,
                Gate::SoftmaxAfterSelection,
                &mut routes,
            )?;
            let mut total = vec![0.0_f32; WIDTH];
            let mut gate = vec![0.0_f32; EXPERT_HIDDEN];
            let mut up = vec![0.0_f32; EXPERT_HIDDEN];
            let mut hidden = vec![0.0_f32; EXPERT_HIDDEN];
            let mut output = vec![0.0_f32; WIDTH];
            for route in &routes {
                let expert_owner =
                    inventory.read_expert(index, route.expert).await.ok()?;
                let expert = expert_owner.view()?;
                project(
                    &expert.gate,
                    &normalized,
                    Some(expert.gate_bias),
                    &mut gate,
                )?;
                project(
                    &expert.up,
                    &normalized,
                    Some(expert.up_bias),
                    &mut up,
                )?;
                for ((slot, gate), up) in hidden.iter_mut().zip(&gate).zip(&up)
                {
                    *slot = clamped_swiglu(
                        math,
                        *gate,
                        *up,
                        SWIGLU_ALPHA,
                        SWIGLU_LIMIT,
                    );
                }
                project(
                    &expert.down,
                    &hidden,
                    Some(expert.down_bias),
                    &mut output,
                )?;
                accumulate(&mut total, &output, route.weight)?;
            }
            for (slot, value) in state.iter_mut().zip(&total) {
                *slot += value;
            }
        }
        self.position += 1;
        if !select_head {
            return Some(None);
        }
        let mut normalized = [0.0_f32; WIDTH];
        let weight: &[f32; WIDTH] = final_norm.try_into().ok()?;
        rms_norm(&state, Some(weight), &mut normalized, RMS_EPSILON, |v| {
            math.sqrt(v)
        })?;
        let mut best: Option<(usize, f32)> = None;
        let vocabulary = OfficialTokenizer::token_count();
        let mut first = 0;
        while first < vocabulary {
            let rows = (vocabulary - first).min(128);
            let bytes = inventory.read_head_rows(first, 128).await.ok()?;
            let mut logits = vec![0.0_f32; 128];
            project_head_window(&bytes, &normalized, &mut logits)?;
            for (offset, value) in logits.into_iter().take(rows).enumerate() {
                value.partial_cmp(&value)?;
                if best.is_none_or(|(_, previous)| value > previous) {
                    best = Some((first + offset, value));
                }
            }
            first += rows;
        }
        Some(Some(best?.0))
    }

    /// Grouped-query attention with learned sinks over the cached prefix.
    fn attend<M: Math>(
        &mut self,
        math: &mut M,
        layer: &Layer<'_>,
        index: usize,
        position: usize,
        input: &[f32; WIDTH],
        attention_scale: f32,
    ) -> Option<Vec<f32>> {
        let mut query = vec![0.0_f32; QUERY_WIDTH];
        let mut key = vec![0.0_f32; KEY_WIDTH];
        let mut value = vec![0.0_f32; KEY_WIDTH];
        project(&layer.query, input, Some(layer.query_bias), &mut query)?;
        project(&layer.key, input, Some(layer.key_bias), &mut key)?;
        project(&layer.value, input, Some(layer.value_bias), &mut value)?;
        let frequencies: Vec<f32> = self.rotary_frequencies(math).to_vec();
        rotate(
            math,
            &mut query,
            QUERY_HEADS,
            position,
            &frequencies,
            attention_scale,
        )?;
        rotate(
            math,
            &mut key,
            KEY_HEADS,
            position,
            &frequencies,
            attention_scale,
        )?;
        let mut token = KeyValue {
            key: [[0.0; HEAD]; KEY_HEADS],
            value: [[0.0; HEAD]; KEY_HEADS],
        };
        for head in 0..KEY_HEADS {
            token.key[head]
                .copy_from_slice(&key[head * HEAD..head * HEAD + HEAD]);
            token.value[head]
                .copy_from_slice(&value[head * HEAD..head * HEAD + HEAD]);
        }
        self.caches[index].push(token)?;
        let cached = self.caches[index].len();
        let start = if config::windowed(index) {
            cached.saturating_sub(SLIDING_WINDOW)
        } else {
            0
        };
        let tokens = &self.caches[index].tokens()[start..];
        let mut context = vec![0.0_f32; QUERY_WIDTH];
        let mut scores = vec![0.0_f32; tokens.len() + 1];
        for head in 0..QUERY_HEADS {
            let source = head / GROUP;
            let slice = &query[head * HEAD..head * HEAD + HEAD];
            let mut at = 0;
            while at < tokens.len() {
                scores[at] = 0.0;
                contracted(
                    slice,
                    &tokens[at].key[source],
                    &mut scores[at..at + 1],
                )?;
                scores[at] *= SCORE_SCALE;
                at += 1;
            }
            scores[tokens.len()] = layer.sinks[head];
            let peak = scores
                .iter()
                .fold(f32::NEG_INFINITY, |best, value| best.max(*value));
            let mut total = 0.0;
            for score in scores.iter_mut() {
                *score = math.exp(*score - peak);
                total += *score;
            }
            if total == 0.0 {
                return None;
            }
            let slot = &mut context[head * HEAD..head * HEAD + HEAD];
            for (index, token) in tokens.iter().enumerate() {
                let weight = scores[index] / total;
                accumulate(slot, &token.value[source], weight)?;
            }
        }
        let mut projected = vec![0.0_f32; WIDTH];
        project(
            &layer.output,
            &context,
            Some(layer.output_bias),
            &mut projected,
        )?;
        Some(projected)
    }

    /// The four active experts, combined under their router weights.
    fn mix_experts<M: Math>(
        &mut self,
        math: &mut M,
        layer: &Layer<'_>,
        input: &[f32; WIDTH],
    ) -> Option<Vec<f32>> {
        let mut scores = vec![0.0_f32; EXPERTS];
        project(&layer.router, input, Some(layer.router_bias), &mut scores)?;
        let mut routes = [Route {
            expert: 0,
            weight: 0.0,
        }; ACTIVE_EXPERTS];
        select(
            math,
            &scores,
            ACTIVE_EXPERTS,
            Gate::SoftmaxAfterSelection,
            &mut routes,
        )?;
        let mut total = vec![0.0_f32; WIDTH];
        let mut gate = vec![0.0_f32; EXPERT_HIDDEN];
        let mut up = vec![0.0_f32; EXPERT_HIDDEN];
        let mut hidden = vec![0.0_f32; EXPERT_HIDDEN];
        let mut output = vec![0.0_f32; WIDTH];
        for route in &routes {
            let expert = layer.experts.get(route.expert)?;
            project(&expert.gate, input, Some(expert.gate_bias), &mut gate)?;
            project(&expert.up, input, Some(expert.up_bias), &mut up)?;
            for ((slot, gate), up) in hidden.iter_mut().zip(&gate).zip(&up) {
                *slot = clamped_swiglu(
                    math,
                    *gate,
                    *up,
                    SWIGLU_ALPHA,
                    SWIGLU_LIMIT,
                );
            }
            project(
                &expert.down,
                &hidden,
                Some(expert.down_bias),
                &mut output,
            )?;
            accumulate(&mut total, &output, route.weight)?;
        }
        Some(total)
    }
}

/// The largest whole number at or below `value`, without a math library.
fn floor(value: f32) -> f32 {
    let truncated = value as i64 as f32;
    if truncated > value {
        truncated - 1.0
    } else {
        truncated
    }
}

/// The smallest whole number at or above `value`, without a math library.
fn ceiling(value: f32) -> f32 {
    let truncated = value as i64 as f32;
    if truncated < value {
        truncated + 1.0
    } else {
        truncated
    }
}

/// The YaRN attention factor the released rotary scaling applies.
const ROPE_ATTENTION: f32 = 1.0;

/// The rotary correction bound one rotation count produces.
fn correction<M: Math>(rotations: f32, width: f32, math: &mut M) -> f32 {
    let wavelength =
        ROPE_ORIGINAL_CONTEXT / (rotations * 2.0 * core::f32::consts::PI);
    width * logarithm(math, wavelength) / (2.0 * logarithm(math, ROPE_THETA))
}

/// Natural logarithm from the exponential the platform supplies, by Newton
/// iteration, so the guest carries no external math library.
fn logarithm<M: Math>(math: &mut M, value: f32) -> f32 {
    if value <= 0.0 {
        return f32::NEG_INFINITY;
    }
    let mut estimate = (value.to_bits() >> 23) as f32 - 127.0;
    estimate *= core::f32::consts::LN_2;
    for _ in 0..24 {
        let exponential = math.exp(estimate);
        if exponential == 0.0 {
            break;
        }
        estimate += value / exponential - 1.0;
    }
    estimate
}

/// Rotates every head of one projection in place, under the split-half
/// convention and the scaled frequencies the decode holds.
fn rotate<M: Math>(
    math: &mut M,
    values: &mut [f32],
    heads: usize,
    position: usize,
    frequencies: &[f32],
    attention: f32,
) -> Option<()> {
    let pairs = HEAD / 2;
    if values.len() != heads * HEAD || frequencies.len() != pairs {
        return None;
    }
    for head in 0..heads {
        let base = head * HEAD;
        for pair in 0..pairs {
            let (sin, cos) = math.sin_cos(position as f32 * frequencies[pair]);
            let (sin, cos) = (sin * attention, cos * attention);
            let low = values[base + pair];
            let high = values[base + pairs + pair];
            values[base + pair] = low * cos - high * sin;
            values[base + pairs + pair] = high * cos + low * sin;
        }
    }
    Some(())
}
