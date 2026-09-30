//! Qwen2.5-0.5B dense decoder step over row-major BF16 tensors.
//!
//! Every function here is ordinary portable Rust. BF16 values travel as raw
//! bits, arithmetic runs in FP32, and each tensor boundary rounds to BF16 with
//! round-to-nearest-even. The same source runs on any target; a caller places
//! `decode_token` on an accelerator only through a call-site request.

use wasm_direct_core::math::elementary::{exp, sqrt};

pub const LAYERS: usize = 24;
pub const HIDDEN: usize = 896;
pub const INTERMEDIATE: usize = 4864;
pub const HEADS: usize = 14;
pub const KV_HEADS: usize = 2;
pub const HEAD_DIM: usize = 64;
pub const VOCAB: usize = 151936;
pub const EPSILON: f32 = 1e-6;
pub const Q_WIDTH: usize = HEADS * HEAD_DIM;
pub const KV_WIDTH: usize = KV_HEADS * HEAD_DIM;
pub const GROUP: usize = HEADS / KV_HEADS;

/// One BF16 value stored as its upper sixteen FP32 bits.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(transparent)]
pub struct Bf16(pub u16);

impl Bf16 {
    #[inline(always)]
    pub fn get(self) -> f32 {
        f32::from_bits((self.0 as u32) << 16)
    }

    #[inline(always)]
    pub fn round(value: f32) -> Self {
        let bits = value.to_bits();
        Self((bits.wrapping_add(0x7fff + ((bits >> 16) & 1)) >> 16) as u16)
    }
}

/// One decoder layer's parameters. Matrices are `[outputs, inputs]`.
#[repr(C)]
pub struct Layer<'a> {
    pub input_norm: &'a [Bf16],
    pub q: &'a [Bf16],
    pub q_bias: &'a [Bf16],
    pub k: &'a [Bf16],
    pub k_bias: &'a [Bf16],
    pub v: &'a [Bf16],
    pub v_bias: &'a [Bf16],
    pub o: &'a [Bf16],
    pub post_norm: &'a [Bf16],
    pub gate: &'a [Bf16],
    pub up: &'a [Bf16],
    pub down: &'a [Bf16],
}

/// Whole-model parameters. `rope` holds one 2x2 rotation per position and
/// pair: `[positions, HEAD_DIM / 2, 2, 2]`. `embed` doubles as the LM head.
#[repr(C)]
pub struct Weights<'a> {
    pub embed: &'a [Bf16],
    pub layers: &'a [Layer<'a>],
    pub norm: &'a [Bf16],
    pub rope: &'a [Bf16],
}

/// One forward step over `ids.len()` token rows grouped as `batch`
/// sequences of `queries` rows each.
///
/// Caches hold `[LAYERS, slots, KV_HEADS, HEAD_DIM]`. Row `t` stores its new
/// key and value at slot `write_slots[t]` when that slot is non-negative.
/// Each query row of sequence `b` attends to the `span` cached slots
/// `read_slots[b * span ..]`, and `mask[row * span + j]` selects key `j`.
#[repr(C)]
pub struct Batch<'a> {
    pub ids: &'a [i32],
    pub positions: &'a [i32],
    pub write_slots: &'a [i32],
    pub read_slots: &'a [i32],
    pub mask: &'a [bool],
    pub k_cache: &'a mut [Bf16],
    pub v_cache: &'a mut [Bf16],
    pub logits: &'a mut [Bf16],
    pub batch: usize,
    pub queries: usize,
    pub span: usize,
}

/// Working storage sized for the step's token rows.
#[repr(C)]
pub struct Scratch<'a> {
    pub hidden: &'a mut [Bf16],
    pub residual: &'a mut [Bf16],
    pub normed: &'a mut [Bf16],
    pub q: &'a mut [Bf16],
    pub k: &'a mut [Bf16],
    pub v: &'a mut [Bf16],
    pub attn: &'a mut [Bf16],
    pub proj: &'a mut [Bf16],
    pub gate: &'a mut [f32],
    pub up: &'a mut [Bf16],
    pub act: &'a mut [Bf16],
    pub scores: &'a mut [f32],
    pub probs: &'a mut [Bf16],
}

/// Runs every decoder layer and the LM head for one batch step.
pub fn decode_token(w: &Weights, b: &mut Batch, s: &mut Scratch) {
    let rows = b.ids.len();
    let layer_slots = b.k_cache.len() / LAYERS;
    embedding(w.embed, b.ids, s.hidden, rows, HIDDEN);
    for index in 0..LAYERS {
        let l = &w.layers[index];
        let cache = index * layer_slots..(index + 1) * layer_slots;
        rms_norm(s.hidden, l.input_norm, s.normed, rows, HIDDEN, EPSILON);
        linear(s.normed, l.q, l.q_bias, s.q, rows, Q_WIDTH, HIDDEN);
        linear(s.normed, l.k, l.k_bias, s.k, rows, KV_WIDTH, HIDDEN);
        linear(s.normed, l.v, l.v_bias, s.v, rows, KV_WIDTH, HIDDEN);
        rope(s.q, w.rope, b.positions, rows, HEADS, HEAD_DIM);
        rope(s.k, w.rope, b.positions, rows, KV_HEADS, HEAD_DIM);
        store_kv(s.k, s.v, &mut b.k_cache[cache.clone()], &mut b.v_cache[cache.clone()],
            b.write_slots, rows, KV_WIDTH);
        attention(s.q, &b.k_cache[cache.clone()], &b.v_cache[cache], b.read_slots, b.mask,
            s.attn, s.scores, s.probs, b.batch, b.queries, b.span, KV_HEADS, GROUP, HEAD_DIM);
        linear(s.attn, l.o, &[], s.proj, rows, HIDDEN, Q_WIDTH);
        add(s.proj, s.hidden, s.residual, rows * HIDDEN);
        rms_norm(s.residual, l.post_norm, s.normed, rows, HIDDEN, EPSILON);
        linear_f32(s.normed, l.gate, s.gate, rows, INTERMEDIATE, HIDDEN);
        linear(s.normed, l.up, &[], s.up, rows, INTERMEDIATE, HIDDEN);
        silu_mul(s.gate, s.up, s.act, rows * INTERMEDIATE);
        linear(s.act, l.down, &[], s.proj, rows, HIDDEN, INTERMEDIATE);
        add(s.proj, s.residual, s.hidden, rows * HIDDEN);
    }
    rms_norm(s.hidden, w.norm, s.normed, rows, HIDDEN, EPSILON);
    linear(s.normed, w.embed, &[], b.logits, rows, VOCAB, HIDDEN);
}

/// Copies table row `ids[r]` into output row `r`.
#[inline(never)]
pub fn embedding(table: &[Bf16], ids: &[i32], output: &mut [Bf16], rows: usize, width: usize) {
    for r in 0..rows {
        let source = ids[r] as usize * width;
        for c in 0..width {
            output[r * width + c] = table[source + c];
        }
    }
}

/// Root-mean-square normalization of each row followed by a gain vector.
#[inline(never)]
pub fn rms_norm(input: &[Bf16], gain: &[Bf16], output: &mut [Bf16], rows: usize,
    width: usize, epsilon: f32) {
    for r in 0..rows {
        let mut sum = 0.0_f32;
        for c in 0..width {
            let x = input[r * width + c].get();
            sum += x * x;
        }
        let inverse = 1.0 / sqrt(sum / width as f32 + epsilon);
        for c in 0..width {
            output[r * width + c] = Bf16::round(input[r * width + c].get() * inverse * gain[c].get());
        }
    }
}

/// `output[r, n] = sum_k input[r, k] * weight[n, k] + bias[n]` with one BF16
/// rounding. An empty bias adds nothing.
#[inline(never)]
pub fn linear(input: &[Bf16], weight: &[Bf16], bias: &[Bf16], output: &mut [Bf16],
    rows: usize, outputs: usize, inputs: usize) {
    for r in 0..rows {
        for n in 0..outputs {
            let mut sum = 0.0_f32;
            for k in 0..inputs {
                sum += input[r * inputs + k].get() * weight[n * inputs + k].get();
            }
            if !bias.is_empty() {
                sum += bias[n].get();
            }
            output[r * outputs + n] = Bf16::round(sum);
        }
    }
}

/// `output[r, n] = sum_k input[r, k] * weight[n, k]` kept in FP32.
#[inline(never)]
pub fn linear_f32(input: &[Bf16], weight: &[Bf16], output: &mut [f32], rows: usize,
    outputs: usize, inputs: usize) {
    for r in 0..rows {
        for n in 0..outputs {
            let mut sum = 0.0_f32;
            for k in 0..inputs {
                sum += input[r * inputs + k].get() * weight[n * inputs + k].get();
            }
            output[r * outputs + n] = sum;
        }
    }
}

/// Rotates element pairs `(i, i + head_dim / 2)` of every head by the 2x2
/// matrix `table[position, i]`.
#[inline(never)]
pub fn rope(values: &mut [Bf16], table: &[Bf16], positions: &[i32], rows: usize,
    heads: usize, head_dim: usize) {
    let half = head_dim / 2;
    for r in 0..rows {
        let base = positions[r] as usize * half * 4;
        for h in 0..heads {
            let offset = (r * heads + h) * head_dim;
            for i in 0..half {
                let left = values[offset + i].get();
                let right = values[offset + half + i].get();
                let a = table[base + i * 4].get();
                let b = table[base + i * 4 + 1].get();
                let c = table[base + i * 4 + 2].get();
                let d = table[base + i * 4 + 3].get();
                values[offset + i] = Bf16::round(left * a + right * b);
                values[offset + half + i] = Bf16::round(left * c + right * d);
            }
        }
    }
}

/// Stores row `r` of `k` and `v` at cache slot `slots[r]` for non-negative slots.
#[inline(never)]
pub fn store_kv(k: &[Bf16], v: &[Bf16], k_cache: &mut [Bf16], v_cache: &mut [Bf16],
    slots: &[i32], rows: usize, width: usize) {
    for r in 0..rows {
        let slot = slots[r];
        if slot >= 0 {
            let at = slot as usize * width;
            for c in 0..width {
                k_cache[at + c] = k[r * width + c];
                v_cache[at + c] = v[r * width + c];
            }
        }
    }
}

/// Grouped-query attention over cache slots.
///
/// Scores round to BF16 after scaling, masked keys leave the softmax,
/// probabilities round to BF16, and each output rounds once to BF16.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn attention(q: &[Bf16], k_cache: &[Bf16], v_cache: &[Bf16], read_slots: &[i32],
    mask: &[bool], output: &mut [Bf16], scores: &mut [f32], probs: &mut [Bf16],
    batch: usize, queries: usize, span: usize, kv_heads: usize, group: usize,
    head_dim: usize) {
    let kv_width = kv_heads * head_dim;
    let heads = kv_heads * group;
    let scale = 1.0 / sqrt(head_dim as f32);
    for b in 0..batch {
        for t in 0..queries {
            let row = b * queries + t;
            for kvh in 0..kv_heads {
                for g in 0..group {
                    let h = kvh * group + g;
                    let query = (row * heads + h) * head_dim;
                    let mut maximum = f32::NEG_INFINITY;
                    for j in 0..span {
                        let key = read_slots[b * span + j] as usize * kv_width + kvh * head_dim;
                        let mut dot = 0.0_f32;
                        for d in 0..head_dim {
                            dot += q[query + d].get() * k_cache[key + d].get();
                        }
                        let score = if mask[row * span + j] {
                            Bf16::round(dot * scale).get()
                        } else {
                            f32::NEG_INFINITY
                        };
                        scores[j] = score;
                        if score > maximum {
                            maximum = score;
                        }
                    }
                    let mut total = 0.0_f32;
                    for j in 0..span {
                        let e = if mask[row * span + j] { exp(scores[j] - maximum) } else { 0.0 };
                        scores[j] = e;
                        total += e;
                    }
                    for j in 0..span {
                        probs[j] = Bf16::round(scores[j] / total);
                    }
                    for d in 0..head_dim {
                        let mut sum = 0.0_f32;
                        for j in 0..span {
                            let value = read_slots[b * span + j] as usize * kv_width + kvh * head_dim + d;
                            sum += probs[j].get() * v_cache[value].get();
                        }
                        output[query + d] = Bf16::round(sum);
                    }
                }
            }
        }
    }
}

/// `output = bf16(bf16(silu(gate)) * up)`.
#[inline(never)]
pub fn silu_mul(gate: &[f32], up: &[Bf16], output: &mut [Bf16], length: usize) {
    for i in 0..length {
        let g = gate[i];
        let e = exp(-g.abs());
        let silu = if g >= 0.0 { g / (1.0 + e) } else { g * e / (1.0 + e) };
        output[i] = Bf16::round(Bf16::round(silu).get() * up[i].get());
    }
}

/// `output = bf16(lhs + rhs)`.
#[inline(never)]
pub fn add(lhs: &[Bf16], rhs: &[Bf16], output: &mut [Bf16], length: usize) {
    for i in 0..length {
        output[i] = Bf16::round(lhs[i].get() + rhs[i].get());
    }
}
