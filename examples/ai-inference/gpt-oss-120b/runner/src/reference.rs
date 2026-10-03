//! An independent CPU decoder for the GPT-OSS-120B prefill logits.
//!
//! This path shares no code with the guest stages: it reads the published
//! tensors by name from the mapped shards, decodes MXFP4 from the published
//! code table, computes the YaRN rotary coefficients in binary64, walks the
//! sliding window by position arithmetic, and splits work across threads.
//! Its rounding points are the ones the stage decoder states: BF16 storage
//! after every activation, FP32 sums in ascending column order.

use std::collections::BTreeMap;

const WIDTH: usize = 2880;
const LAYERS: usize = 36;
const QUERY_HEADS: usize = 64;
const KV_HEADS: usize = 8;
const HEAD: usize = 64;
const QUERY: usize = QUERY_HEADS * HEAD;
const KV: usize = KV_HEADS * HEAD;
const EXPERTS: usize = 128;
const ACTIVE: usize = 4;
const INTERMEDIATE: usize = 2880;
const VOCAB: usize = 201_088;
const WINDOW: usize = 128;
const EPSILON: f32 = 1e-5;
const ALPHA: f32 = 1.702;
const LIMIT: f32 = 7.0;
const SCALE: f32 = 0.125;
const THETA: f64 = 150_000.0;
const FACTOR: f64 = 32.0;
const ORIGINAL: f64 = 4096.0;
const BETA_FAST: f64 = 32.0;
const BETA_SLOW: f64 = 1.0;
/// Magnitudes of the eight MXFP4 E2M1 codes without their sign bit.
const LEVELS: [f64; 8] = [0.0, 0.5, 1.0, 1.5, 2.0, 3.0, 4.0, 6.0];

/// Published tensors by name.
pub type Tensors<'a> = BTreeMap<String, &'a [u8]>;

fn tensor<'a>(tensors: &Tensors<'a>, name: &str) -> &'a [u8] {
    tensors.get(name).copied().unwrap_or_else(|| panic!("missing tensor {name}"))
}

fn bf16(bytes: &[u8], index: usize) -> f32 {
    f32::from_bits(u32::from(u16::from_le_bytes([bytes[2 * index], bytes[2 * index + 1]])) << 16)
}

/// Nearest BF16 value, ties to even.
pub fn round(value: f32) -> f32 {
    if value.is_nan() {
        return f32::from_bits((value.to_bits() & 0xffff_0000) | 0x0040_0000);
    }
    let bits = value.to_bits();
    let lower = bits & 0xffff;
    let mut upper = bits >> 16;
    if lower > 0x8000 || (lower == 0x8000 && upper & 1 == 1) {
        upper += 1;
    }
    f32::from_bits(upper << 16)
}

/// Splits `0..count` into contiguous ranges, one per thread, and runs `work`
/// on each, collecting the per-range answers in order.
fn split<T: Send>(count: usize, threads: usize, work: impl Fn(std::ops::Range<usize>) -> T + Sync)
    -> Vec<T> {
    let parts = threads.clamp(1, count.max(1));
    let size = count.div_ceil(parts);
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..parts)
            .map(|part| {
                let range = (part * size).min(count)..((part + 1) * size).min(count);
                let work = &work;
                scope.spawn(move || work(range))
            })
            .collect();
        handles.into_iter().map(|handle| handle.join().expect("worker")).collect()
    })
}

/// `rows` input rows times a BF16 weight [outputs, columns], plus an
/// optional bias, each sum rounded to BF16. Answers [rows, outputs].
fn linear(input: &[f32], rows: usize, weight: &[u8], bias: Option<&[u8]>, outputs: usize,
    columns: usize, threads: usize) -> Vec<f32> {
    let parts = split(outputs, threads, |range| {
        let mut part = vec![0.0_f32; rows * range.len()];
        for (offset, channel) in range.clone().enumerate() {
            for row in 0..rows {
                let x = &input[row * columns..(row + 1) * columns];
                let mut sum = 0.0_f32;
                for (column, value) in x.iter().enumerate() {
                    sum += bf16(weight, channel * columns + column) * value;
                }
                let sum = bias.map_or(sum, |bias| sum + bf16(bias, channel));
                part[row * range.len() + offset] = round(sum);
            }
        }
        (range, part)
    });
    let mut out = vec![0.0_f32; rows * outputs];
    for (range, part) in parts {
        for row in 0..rows {
            out[row * outputs + range.start..row * outputs + range.end]
                .copy_from_slice(&part[row * range.len()..(row + 1) * range.len()]);
        }
    }
    out
}

fn norm(input: &[f32], gamma: &[u8]) -> Vec<f32> {
    let mut out = vec![0.0_f32; input.len()];
    for (row, line) in input.chunks(WIDTH).enumerate() {
        let mut sum = 0.0_f32;
        for value in line { sum += value * value; }
        let inverse = 1.0 / (sum / WIDTH as f32 + EPSILON).sqrt();
        for (column, value) in line.iter().enumerate() {
            out[row * WIDTH + column] = round(value * inverse * bf16(gamma, column));
        }
    }
    out
}

/// YaRN coefficients `(cos·m, sin·m)` per position and pair, as BF16 values.
fn rotary(positions: usize) -> Vec<[f32; 2]> {
    let correction = |rotations: f64| HEAD as f64
        * (ORIGINAL / (rotations * 2.0 * std::f64::consts::PI)).ln() / (2.0 * THETA.ln());
    let low = correction(BETA_FAST).max(0.0);
    let mut high = correction(BETA_SLOW).min((HEAD - 1) as f64);
    if low == high { high += 0.001; }
    let magnitude = 1.0 + 0.1 * FACTOR.ln();
    let mut table = Vec::with_capacity(positions * HEAD / 2);
    for position in 0..positions {
        for pair in 0..HEAD / 2 {
            let base = THETA.powf(2.0 * pair as f64 / HEAD as f64);
            let ramp = ((pair as f64 - low) / (high - low)).clamp(0.0, 1.0);
            let frequency = (1.0 / (FACTOR * base)) * ramp + (1.0 / base) * (1.0 - ramp);
            let angle = position as f64 * frequency;
            table.push([round((angle.cos() * magnitude) as f32),
                round((angle.sin() * magnitude) as f32)]);
        }
    }
    table
}

fn rotate(values: &mut [f32], heads: usize, coefficients: &[[f32; 2]]) {
    let half = HEAD / 2;
    for head in 0..heads {
        let line = &mut values[head * HEAD..(head + 1) * HEAD];
        for pair in 0..half {
            let [cos, sin] = coefficients[pair];
            let (x, y) = (line[pair], line[pair + half]);
            line[pair] = round(x * cos + y * -sin);
            line[pair + half] = round(x * sin + y * cos);
        }
    }
}

/// MXFP4 values by block exponent and code: sign, E2M1 magnitude and the
/// block's power of two, rounded once to binary32.
fn mxfp4_values() -> &'static [[f32; 16]; 256] {
    static VALUES: std::sync::OnceLock<[[f32; 16]; 256]> = std::sync::OnceLock::new();
    VALUES.get_or_init(|| {
        let mut values = [[0.0_f32; 16]; 256];
        for (exponent, row) in values.iter_mut().enumerate() {
            for (code, value) in row.iter_mut().enumerate() {
                let magnitude = (LEVELS[code & 7] * 2.0_f64.powi(exponent as i32 - 127)) as f32;
                *value = if code & 8 == 0 { magnitude } else { -magnitude };
            }
        }
        values
    })
}

/// One BF16 row times physical row `row` of an MXFP4 tensor.
fn expert_row(input: &[f32], blocks: &[u8], scales: &[u8], row: usize, columns: usize) -> f32 {
    let bytes = &blocks[row * columns / 2..(row + 1) * columns / 2];
    let exponents = &scales[row * columns / 32..(row + 1) * columns / 32];
    let values = mxfp4_values();
    let mut sum = 0.0_f32;
    for (index, value) in input.iter().enumerate() {
        let byte = bytes[index / 2];
        let code = if index % 2 == 0 { byte & 15 } else { byte >> 4 };
        sum += values[usize::from(exponents[index / 32])][usize::from(code)] * value;
    }
    sum
}

struct LayerView<'a> {
    input_norm: &'a [u8], post_norm: &'a [u8],
    q: &'a [u8], q_bias: &'a [u8], k: &'a [u8], k_bias: &'a [u8], v: &'a [u8], v_bias: &'a [u8],
    o: &'a [u8], o_bias: &'a [u8], sinks: &'a [u8], router: &'a [u8], router_bias: &'a [u8],
    gate_up_blocks: &'a [u8], gate_up_scales: &'a [u8], gate_up_bias: &'a [u8],
    down_blocks: &'a [u8], down_scales: &'a [u8], down_bias: &'a [u8],
}

fn layer<'a>(tensors: &Tensors<'a>, index: usize) -> LayerView<'a> {
    let get = |suffix: &str| tensor(tensors, &format!("model.layers.{index}.{suffix}"));
    LayerView {
        input_norm: get("input_layernorm.weight"),
        post_norm: get("post_attention_layernorm.weight"),
        q: get("self_attn.q_proj.weight"), q_bias: get("self_attn.q_proj.bias"),
        k: get("self_attn.k_proj.weight"), k_bias: get("self_attn.k_proj.bias"),
        v: get("self_attn.v_proj.weight"), v_bias: get("self_attn.v_proj.bias"),
        o: get("self_attn.o_proj.weight"), o_bias: get("self_attn.o_proj.bias"),
        sinks: get("self_attn.sinks"),
        router: get("mlp.router.weight"), router_bias: get("mlp.router.bias"),
        gate_up_blocks: get("mlp.experts.gate_up_proj_blocks"),
        gate_up_scales: get("mlp.experts.gate_up_proj_scales"),
        gate_up_bias: get("mlp.experts.gate_up_proj_bias"),
        down_blocks: get("mlp.experts.down_proj_blocks"),
        down_scales: get("mlp.experts.down_proj_scales"),
        down_bias: get("mlp.experts.down_proj_bias"),
    }
}

/// Attention of every row at positions `0..rows` over the layer's cache.
fn attention(query: &[f32], keys: &[f32], values: &[f32], sinks: &[u8], rows: usize,
    sliding: bool, threads: usize) -> Vec<f32> {
    let parts = split(rows, threads, |range| {
        let mut part = vec![0.0_f32; range.len() * QUERY];
        for (offset, position) in range.clone().enumerate() {
            let first = if sliding { (position + 1).saturating_sub(WINDOW) } else { 0 };
            for head in 0..QUERY_HEADS {
                let kv_head = head / (QUERY_HEADS / KV_HEADS);
                let q = &query[position * QUERY + head * HEAD..][..HEAD];
                let sink = bf16(sinks, head);
                let scores: Vec<f32> = (first..=position).map(|key| {
                    let k = &keys[key * KV + kv_head * HEAD..][..HEAD];
                    let mut dot = 0.0_f32;
                    for lane in 0..HEAD { dot += q[lane] * k[lane]; }
                    round(dot * SCALE)
                }).collect();
                let peak = scores.iter().fold(sink, |peak, &score| if score > peak { score } else { peak });
                let mut denominator = (sink - peak).exp();
                let weights: Vec<f32> = scores.iter().map(|score| {
                    let weight = (score - peak).exp();
                    denominator += weight;
                    weight
                }).collect();
                let probabilities: Vec<f32> = weights.iter().map(|weight| round(weight / denominator))
                    .collect();
                for lane in 0..HEAD {
                    let mut sum = 0.0_f32;
                    for (index, key) in (first..=position).enumerate() {
                        sum += probabilities[index] * values[key * KV + kv_head * HEAD + lane];
                    }
                    part[offset * QUERY + head * HEAD + lane] = round(sum);
                }
            }
        }
        part
    });
    parts.concat()
}

/// The mixture of experts of one row, added to its residual.
fn mixture(view: &LayerView<'_>, normalized: &[f32], residual: &[f32]) -> Vec<f32> {
    let mut scores = [0.0_f32; EXPERTS];
    for (expert, score) in scores.iter_mut().enumerate() {
        let mut sum = 0.0_f32;
        for column in 0..WIDTH { sum += bf16(view.router, expert * WIDTH + column) * normalized[column]; }
        *score = round(sum + bf16(view.router_bias, expert));
    }
    let mut order: Vec<usize> = (0..EXPERTS).collect();
    order.sort_by(|&a, &b| scores[b].total_cmp(&scores[a]).then(a.cmp(&b)));
    let chosen = &order[..ACTIVE];
    let peak = chosen.iter().fold(f32::NEG_INFINITY, |peak, &expert| peak.max(scores[expert]));
    let mut weights = [0.0_f32; ACTIVE];
    let mut total_weight = 0.0_f32;
    for (slot, &expert) in chosen.iter().enumerate() {
        weights[slot] = (scores[expert] - peak).exp();
        total_weight += weights[slot];
    }
    let mut total = vec![0.0_f32; WIDTH];
    let gate_up_rows = 2 * INTERMEDIATE;
    for (slot, &expert) in chosen.iter().enumerate() {
        let weight = round(weights[slot] / total_weight);
        let mut activated = vec![0.0_f32; INTERMEDIATE];
        for (unit, value) in activated.iter_mut().enumerate() {
            let gate_row = expert * gate_up_rows + 2 * unit;
            let gate = round(expert_row(normalized, view.gate_up_blocks, view.gate_up_scales,
                gate_row, WIDTH) + bf16(view.gate_up_bias, gate_row));
            let up = round(expert_row(normalized, view.gate_up_blocks, view.gate_up_scales,
                gate_row + 1, WIDTH) + bf16(view.gate_up_bias, gate_row + 1));
            let gate = gate.min(LIMIT);
            let up = up.clamp(-LIMIT, LIMIT);
            *value = round(gate / (1.0 + (-ALPHA * gate).exp()) * (up + 1.0));
        }
        for (column, slot_total) in total.iter_mut().enumerate() {
            let row = expert * WIDTH + column;
            let down = round(expert_row(&activated, view.down_blocks, view.down_scales, row,
                INTERMEDIATE) + bf16(view.down_bias, row));
            *slot_total += round(down * weight);
        }
    }
    residual.iter().zip(&total).map(|(residual, total)| round(residual + round(*total))).collect()
}

/// The BF16 logits row of the last prompt position, as f32 values.
pub fn prefill_logits(tensors: &Tensors<'_>, tokens: &[usize], threads: usize) -> Vec<f32> {
    let rows = tokens.len();
    let embedding = tensor(tensors, "model.embed_tokens.weight");
    let mut hidden = vec![0.0_f32; rows * WIDTH];
    for (row, &token) in tokens.iter().enumerate() {
        for column in 0..WIDTH {
            hidden[row * WIDTH + column] = bf16(embedding, token * WIDTH + column);
        }
    }
    let table = rotary(rows);
    for index in 0..LAYERS {
        let view = layer(tensors, index);
        let normalized = norm(&hidden, view.input_norm);
        let mut query = linear(&normalized, rows, view.q, Some(view.q_bias), QUERY, WIDTH, threads);
        let mut keys = linear(&normalized, rows, view.k, Some(view.k_bias), KV, WIDTH, threads);
        let values = linear(&normalized, rows, view.v, Some(view.v_bias), KV, WIDTH, threads);
        for row in 0..rows {
            let coefficients = &table[row * HEAD / 2..(row + 1) * HEAD / 2];
            rotate(&mut query[row * QUERY..(row + 1) * QUERY], QUERY_HEADS, coefficients);
            rotate(&mut keys[row * KV..(row + 1) * KV], KV_HEADS, coefficients);
        }
        let attended = attention(&query, &keys, &values, view.sinks, rows, index % 2 == 0, threads);
        let projected = linear(&attended, rows, view.o, Some(view.o_bias), WIDTH, QUERY, threads);
        let residual: Vec<f32> = hidden.iter().zip(&projected).map(|(h, o)| round(h + o)).collect();
        let normalized = norm(&residual, view.post_norm);
        let mixed = split(rows, threads, |range| {
            range.flat_map(|row| mixture(&view, &normalized[row * WIDTH..(row + 1) * WIDTH],
                &residual[row * WIDTH..(row + 1) * WIDTH])).collect::<Vec<f32>>()
        });
        hidden = mixed.concat();
    }
    let last = norm(&hidden[(rows - 1) * WIDTH..], tensor(tensors, "model.norm.weight"));
    linear(&last, 1, tensor(tensors, "lm_head.weight"), None, VOCAB, WIDTH, threads)
}
