//! GPT-OSS-120B decoder stages over row-major tensors and caller workspace.
//!
//! Each stage reads one array of 64-bit words. The leading words are the
//! tensor addresses of the kernelwise operands in the ordinal order the
//! `gpt_oss` operand layout of `furiosa-llm serve --fxb` binds them: inputs
//! first, outputs after them. The following words hold one workspace
//! address, extents, and the low 32 bits of f32 scalars. BF16 tensors use
//! u16 elements, indices use i32 elements, masks use one byte per element.
//!
//! Rounding points: every stored activation is BF16 (round to nearest even);
//! contractions add FP32 products in ascending column order and round once
//! after the bias; RMS normalization rounds `(x · inverse) · gamma`; the
//! expert combination rounds each weighted expert row before the FP32 sum.

use wasm_direct_core::math::{
    elementary::{Portable, exp, ln, sqrt},
    mixture::{Gate, Route, clamped_swiglu, select},
    quantized::Mxfp4,
    weights::Encoding,
};

/// Experts one token may activate in one stage call.
pub const MAX_ACTIVE: usize = 16;
/// Values one MXFP4 block carries.
pub const MXFP4_BLOCK: usize = 32;
/// Bytes of the per-exponent MXFP4 value table: 256 exponents × 16 codes.
pub const MXFP4_TABLE_BYTES: usize = 256 * 16 * 4;

unsafe fn word(words: *const u64, index: usize) -> u64 {
    unsafe { *words.add(index) }
}

unsafe fn address<T>(words: *const u64, index: usize) -> *mut T {
    unsafe { word(words, index) as usize as *mut T }
}

unsafe fn scalar(words: *const u64, index: usize) -> f32 {
    unsafe { f32::from_bits(word(words, index) as u32) }
}

unsafe fn bf16_read(values: *const u16, index: usize) -> f32 {
    unsafe { f32::from_bits(u32::from(*values.add(index)) << 16) }
}

/// The BF16 bits nearest `value`, ties to even; NaN stays a quiet NaN.
pub fn bf16_bits(value: f32) -> u16 {
    let bits = value.to_bits();
    if value.is_nan() {
        return ((bits >> 16) as u16) | 0x40;
    }
    (bits.wrapping_add(0x7fff + ((bits >> 16) & 1)) >> 16) as u16
}

/// `value` rounded to the nearest BF16 value.
pub fn bf16_round(value: f32) -> f32 {
    f32::from_bits(u32::from(bf16_bits(value)) << 16)
}

unsafe fn bf16_write(values: *mut u16, index: usize, value: f32) {
    unsafe { *values.add(index) = bf16_bits(value); }
}

const fn align(bytes: usize) -> usize {
    (bytes + 255) & !255
}

/// Contracts BF16 rows [rows, columns] with BF16 weights [outputs, columns]
/// into FP32 [rows, outputs], adding products in ascending column order.
///
/// # Safety
/// Each address covers its extent; output occupies its own storage.
#[inline(never)]
pub unsafe fn matmul_f32(input: *const u16, weights: *const u16, output: *mut f32,
    rows: usize, outputs: usize, columns: usize) {
    unsafe {
        for row in 0..rows {
            for channel in 0..outputs {
                let mut sum = 0.0_f32;
                for column in 0..columns {
                    sum += bf16_read(weights, channel * columns + column)
                        * bf16_read(input, row * columns + column);
                }
                *output.add(row * outputs + channel) = sum;
            }
        }
    }
}

/// [`matmul_f32`] with BF16 output.
///
/// # Safety
/// Each address covers its extent; output occupies its own storage.
#[inline(never)]
pub unsafe fn matmul_bf16(input: *const u16, weights: *const u16, output: *mut u16,
    rows: usize, outputs: usize, columns: usize) {
    unsafe {
        for row in 0..rows {
            for channel in 0..outputs {
                let mut sum = 0.0_f32;
                for column in 0..columns {
                    sum += bf16_read(weights, channel * columns + column)
                        * bf16_read(input, row * columns + column);
                }
                bf16_write(output, row * outputs + channel, sum);
            }
        }
    }
}

/// Adds one BF16 bias row to each FP32 row and stores BF16 rows.
///
/// # Safety
/// Projected and output cover [rows, width]; bias covers `width`.
#[inline(never)]
pub unsafe fn bias_rows(projected: *const f32, bias: *const u16, output: *mut u16,
    rows: usize, width: usize) {
    unsafe {
        for row in 0..rows {
            for column in 0..width {
                let at = row * width + column;
                bf16_write(output, at, *projected.add(at) + bf16_read(bias, column));
            }
        }
    }
}

/// Adds BF16 arrays element by element into BF16.
///
/// # Safety
/// Each address covers `length` elements; output may equal either input.
#[inline(never)]
pub unsafe fn add_bf16(lhs: *const u16, rhs: *const u16, output: *mut u16, length: usize) {
    unsafe {
        for index in 0..length {
            bf16_write(output, index, bf16_read(lhs, index) + bf16_read(rhs, index));
        }
    }
}

/// RMS-normalizes BF16 rows: the FP32 square sum runs in column order, and
/// each element stores `bf16((x · inverse) · gamma)`.
///
/// # Safety
/// Input and output cover [rows, width]; gamma covers `width`. Output equals
/// input or occupies its own storage.
#[inline(never)]
pub unsafe fn rms_norm_rows(input: *const u16, gamma: *const u16, output: *mut u16,
    rows: usize, width: usize, epsilon: f32) {
    unsafe {
        for row in 0..rows {
            let base = row * width;
            let mut sum = 0.0_f32;
            for column in 0..width {
                let value = bf16_read(input, base + column);
                sum += value * value;
            }
            let inverse = 1.0 / sqrt(sum / width as f32 + epsilon);
            for column in 0..width {
                bf16_write(output, base + column,
                    bf16_read(input, base + column) * inverse * bf16_read(gamma, column));
            }
        }
    }
}

/// Applies one 2×2 BF16 coefficient matrix `[[a, b], [c, d]]` to each split
/// pair `(x, y)` of every group: `x' = x·a + y·b`, `y' = x·c + y·d`.
///
/// # Safety
/// Input and output cover [groups, 2, pairs]; coefficients cover [pairs, 2, 2].
#[inline(never)]
pub unsafe fn transform_pairs(input: *const u16, coefficients: *const u16,
    output: *mut u16, pairs: usize, groups: usize) {
    unsafe {
        for group in 0..groups {
            for pair in 0..pairs {
                let left_index = group * 2 * pairs + pair;
                let right_index = left_index + pairs;
                let left = bf16_read(input, left_index);
                let right = bf16_read(input, right_index);
                let a = bf16_read(coefficients, pair * 4);
                let b = bf16_read(coefficients, pair * 4 + 1);
                let c = bf16_read(coefficients, pair * 4 + 2);
                let d = bf16_read(coefficients, pair * 4 + 3);
                bf16_write(output, left_index, left * a + right * b);
                bf16_write(output, right_index, left * c + right * d);
            }
        }
    }
}

unsafe fn rotate_rows(values: *mut u16, table: *const u16, positions: *const i32,
    rows: usize, heads: usize, head_width: usize) {
    unsafe {
        let half = head_width / 2;
        for row in 0..rows {
            let position = *positions.add(row) as usize;
            let line = values.add(row * heads * head_width);
            transform_pairs(line, table.add(position * half * 4), line, half, heads);
        }
    }
}

/// Writes each row whose slot is nonnegative to that flattened cache slot.
///
/// # Safety
/// Rows cover [count, width]; slots cover `count`; every nonnegative slot
/// addresses a cache row of `width` elements.
#[inline(never)]
pub unsafe fn scatter_rows(rows: *const u16, slots: *const i32, cache: *mut u16,
    count: usize, width: usize) {
    unsafe {
        for row in 0..count {
            let slot = *slots.add(row);
            if slot >= 0 {
                core::ptr::copy_nonoverlapping(rows.add(row * width),
                    cache.add(slot as usize * width), width);
            }
        }
    }
}

/// Fills `table[exponent · 16 + code]` with the value one MXFP4 code
/// carries under one block exponent, read through the published encoding.
///
/// # Safety
/// Table covers 4096 FP32 elements.
#[inline(never)]
pub unsafe fn mxfp4_table(table: *mut f32) {
    unsafe {
        // Sixteen codes 0..15 in the even-low, odd-high nibble order.
        let mut block = [0_u8; 17];
        let codes = [0x10_u8, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe];
        block[1..9].copy_from_slice(&codes);
        let mut values = [0.0_f32; MXFP4_BLOCK];
        for exponent in 0..256 {
            block[0] = exponent as u8;
            if Mxfp4.decode_block(&block, &mut values).is_none() {
                values = [f32::NAN; MXFP4_BLOCK];
            }
            for code in 0..16 {
                *table.add(exponent * 16 + code) = values[code];
            }
        }
    }
}

/// Contracts one BF16 row with MXFP4 rows into FP32 outputs.
///
/// Output row `r` reads physical row `r · pitch` of the code plane
/// (`columns / 2` bytes per row) and of the exponent plane
/// (`columns / 32` bytes per row), so a pitch of two reads every other row
/// of an interleaved tensor. Products add in ascending column order.
///
/// # Safety
/// Input covers `columns`; the planes cover `outputs · pitch` rows; table
/// comes from [`mxfp4_table`]; output covers `outputs` FP32 elements.
#[inline(never)]
pub unsafe fn mxfp4_project(input: *const u16, blocks: *const u8, scales: *const u8,
    table: *const f32, output: *mut f32, outputs: usize, columns: usize, pitch: usize) {
    unsafe {
        let row_bytes = columns / 2;
        let row_blocks = columns / MXFP4_BLOCK;
        for row in 0..outputs {
            let codes = blocks.add(row * pitch * row_bytes);
            let exponents = scales.add(row * pitch * row_blocks);
            let mut sum = 0.0_f32;
            for block in 0..row_blocks {
                let values = table.add(usize::from(*exponents.add(block)) * 16);
                let first = block * MXFP4_BLOCK;
                for pair in 0..MXFP4_BLOCK / 2 {
                    let byte = *codes.add(block * 16 + pair);
                    sum += *values.add(usize::from(byte & 15))
                        * bf16_read(input, first + 2 * pair);
                    sum += *values.add(usize::from(byte >> 4))
                        * bf16_read(input, first + 2 * pair + 1);
                }
            }
            *output.add(row) = sum;
        }
    }
}

/// Workspace bytes of the attention-input projections over `tokens` rows.
pub const fn attention_input_bytes(tokens: usize, hidden: usize, query: usize,
    kv: usize) -> usize {
    let wide = if query > kv { query } else { kv };
    align(2 * tokens * hidden) + align(4 * tokens * wide) + 2 * align(2 * tokens * kv)
}

/// Input normalization, biased Q/K/V projections, RoPE, and cache writes.
#[allow(clippy::too_many_arguments)]
unsafe fn attention_input(hidden: *const u16, gamma: *const u16, q_weight: *const u16,
    q_bias: *const u16, k_weight: *const u16, k_bias: *const u16, v_weight: *const u16,
    v_bias: *const u16, rope: *const u16, positions: *const i32, scatter: *const i32,
    k_cache: *mut u16, v_cache: *mut u16, query: *mut u16, workspace: *mut u8,
    tokens: usize, hidden_width: usize, query_heads: usize, kv_heads: usize,
    head_width: usize, epsilon: f32) {
    unsafe {
        let query_width = query_heads * head_width;
        let kv_width = kv_heads * head_width;
        let wide = if query_width > kv_width { query_width } else { kv_width };
        let normalized = workspace.cast::<u16>();
        let projected = workspace.add(align(2 * tokens * hidden_width)).cast::<f32>();
        let key = projected.cast::<u8>().add(align(4 * tokens * wide)).cast::<u16>();
        let value = key.cast::<u8>().add(align(2 * tokens * kv_width)).cast::<u16>();
        rms_norm_rows(hidden, gamma, normalized, tokens, hidden_width, epsilon);
        matmul_f32(normalized, q_weight, projected, tokens, query_width, hidden_width);
        bias_rows(projected, q_bias, query, tokens, query_width);
        matmul_f32(normalized, k_weight, projected, tokens, kv_width, hidden_width);
        bias_rows(projected, k_bias, key, tokens, kv_width);
        matmul_f32(normalized, v_weight, projected, tokens, kv_width, hidden_width);
        bias_rows(projected, v_bias, value, tokens, kv_width);
        rotate_rows(query, rope, positions, tokens, query_heads, head_width);
        rotate_rows(key, rope, positions, tokens, kv_heads, head_width);
        scatter_rows(key, scatter, k_cache, tokens, kv_width);
        scatter_rows(value, scatter, v_cache, tokens, kv_width);
    }
}

/// Input normalization, biased Q/K/V projections and RoPE, with the new key
/// and value rows written to `key` and `value` [tokens, KV heads · head
/// width]: the arithmetic of [`attention_input`] before its cache writes.
#[allow(clippy::too_many_arguments)]
unsafe fn attention_rows(hidden: *const u16, gamma: *const u16, q_weight: *const u16,
    q_bias: *const u16, k_weight: *const u16, k_bias: *const u16, v_weight: *const u16,
    v_bias: *const u16, rope: *const u16, positions: *const i32, key: *mut u16, value: *mut u16,
    query: *mut u16, workspace: *mut u8, tokens: usize, hidden_width: usize, query_heads: usize,
    kv_heads: usize, head_width: usize, epsilon: f32) {
    unsafe {
        let query_width = query_heads * head_width;
        let kv_width = kv_heads * head_width;
        let normalized = workspace.cast::<u16>();
        let projected = workspace.add(align(2 * tokens * hidden_width)).cast::<f32>();
        rms_norm_rows(hidden, gamma, normalized, tokens, hidden_width, epsilon);
        matmul_f32(normalized, q_weight, projected, tokens, query_width, hidden_width);
        bias_rows(projected, q_bias, query, tokens, query_width);
        matmul_f32(normalized, k_weight, projected, tokens, kv_width, hidden_width);
        bias_rows(projected, k_bias, key, tokens, kv_width);
        matmul_f32(normalized, v_weight, projected, tokens, kv_width, hidden_width);
        bias_rows(projected, v_bias, value, tokens, kv_width);
        rotate_rows(query, rope, positions, tokens, query_heads, head_width);
        rotate_rows(key, rope, positions, tokens, kv_heads, head_width);
    }
}

/// Embedding, input normalization, biased Q/K/V projections, RoPE and cache
/// writes of decoder layer 0.
///
/// Inputs 0..13 follow the `first_tokenwise` operand order: 0 embedding_table
/// [V, H], 1 input_ids[T], 2 Q weight [Q, H], 3 Q bias, 4 K weight [KV, H],
/// 5 K bias, 6 V weight, 7 V bias, 8 rope_table [P, D/2, 2, 2], 9
/// position_ids[T], 10 kv_scatter_index[1, T], 11 k_cache, 12 v_cache, 13
/// input_norm_weight. Outputs: 14 query_flat[T, Q], 15 hidden_states[T, H].
/// Word 16 is the workspace of [`attention_input_bytes`] bytes. Words
/// 17..22: tokens, hidden, query heads, KV heads, head width, epsilon bits.
/// Caches hold [slots, block, KV heads, head width] rows; a scatter entry
/// names a flattened slot and a negative entry writes nothing.
pub fn first_tokenwise(words: *const u64) {
    unsafe {
        let tokens = word(words, 17) as usize;
        let hidden_width = word(words, 18) as usize;
        let embedding = address::<u16>(words, 0);
        let ids = address::<i32>(words, 1);
        let hidden = address::<u16>(words, 15);
        for token in 0..tokens {
            core::ptr::copy_nonoverlapping(
                embedding.add(*ids.add(token) as usize * hidden_width),
                hidden.add(token * hidden_width), hidden_width);
        }
        attention_input(hidden, address(words, 13), address(words, 2), address(words, 3),
            address(words, 4), address(words, 5), address(words, 6), address(words, 7),
            address(words, 8), address(words, 9), address(words, 10), address(words, 11),
            address(words, 12), address(words, 14), address(words, 16), tokens,
            hidden_width, word(words, 19) as usize, word(words, 20) as usize,
            word(words, 21) as usize, scalar(words, 22));
    }
}

/// Extents and scalars of the mixture stages.
#[derive(Clone, Copy)]
struct Mixture {
    tokens: usize,
    hidden: usize,
    intermediate: usize,
    query_heads: usize,
    kv_heads: usize,
    head_width: usize,
    experts: usize,
    active: usize,
    epsilon: f32,
    alpha: f32,
    limit: f32,
    pitch: usize,
}

impl Mixture {
    #[inline(never)]
    unsafe fn read(words: *const u64, first: usize) -> Self {
        unsafe {
            Self {
                tokens: word(words, first) as usize,
                hidden: word(words, first + 1) as usize,
                intermediate: word(words, first + 2) as usize,
                query_heads: word(words, first + 3) as usize,
                kv_heads: word(words, first + 4) as usize,
                head_width: word(words, first + 5) as usize,
                experts: word(words, first + 6) as usize,
                active: word(words, first + 7) as usize,
                epsilon: scalar(words, first + 8),
                alpha: scalar(words, first + 9),
                limit: scalar(words, first + 10),
                pitch: word(words, first + 11) as usize,
            }
        }
    }
}

/// Workspace bytes of the attention output and expert mixture over `tokens` rows.
pub const fn mixture_bytes(tokens: usize, hidden: usize, intermediate: usize,
    experts: usize) -> usize {
    MXFP4_TABLE_BYTES + align(4 * tokens * hidden) + align(2 * tokens * hidden)
        + align(4 * tokens * experts) + 2 * align(4 * intermediate)
        + align(2 * intermediate) + 2 * align(4 * hidden)
}

/// Output projection and residual, post-attention normalization, routing,
/// and the four-expert MXFP4 mixture with its residual, into `output`.
///
/// Words 0..15: weighted_v, hidden_states, O weight, O bias, post-attention
/// gamma, router weight [E, H], router bias, up codes, up exponents, up bias,
/// gate codes, gate exponents, gate bias, down codes, down exponents, down
/// bias. Up and gate row `r` of expert `e` read physical row
/// `(e · I + r) · pitch`; bias element `(e, r)` reads `(e · I + r) · pitch`.
unsafe fn mixture(words: *const u64, output: *mut u16, workspace: *mut u8, shape: Mixture) {
    unsafe {
        let Mixture { tokens, hidden, intermediate, experts, active, pitch, .. } = shape;
        let query_width = shape.query_heads * shape.head_width;
        let table = workspace.cast::<f32>();
        let projected = workspace.add(MXFP4_TABLE_BYTES).cast::<f32>();
        let normalized = projected.cast::<u8>().add(align(4 * tokens * hidden)).cast::<u16>();
        let scores = normalized.cast::<u8>().add(align(2 * tokens * hidden)).cast::<f32>();
        let up = scores.cast::<u8>().add(align(4 * tokens * experts)).cast::<f32>();
        let gate = up.cast::<u8>().add(align(4 * intermediate)).cast::<f32>();
        let activated = gate.cast::<u8>().add(align(4 * intermediate)).cast::<u16>();
        let down = activated.cast::<u8>().add(align(2 * intermediate)).cast::<f32>();
        let total = down.cast::<u8>().add(align(4 * hidden)).cast::<f32>();
        mxfp4_table(table);
        matmul_f32(address(words, 0), address(words, 2), projected, tokens, hidden, query_width);
        bias_rows(projected, address(words, 3), output, tokens, hidden);
        add_bf16(address(words, 1), output, output, tokens * hidden);
        rms_norm_rows(output, address(words, 4), normalized, tokens, hidden, shape.epsilon);
        matmul_f32(normalized, address(words, 5), scores, tokens, experts, hidden);
        let router_bias = address::<u16>(words, 6);
        for token in 0..tokens {
            for expert in 0..experts {
                let at = token * experts + expert;
                *scores.add(at) = bf16_round(*scores.add(at) + bf16_read(router_bias, expert));
            }
        }
        let row_bytes = hidden / 2;
        let row_blocks = hidden / MXFP4_BLOCK;
        let down_bytes = intermediate / 2;
        let down_blocks = intermediate / MXFP4_BLOCK;
        let mut routes = [Route { expert: 0, weight: 0.0 }; MAX_ACTIVE];
        let mut math = Portable;
        for token in 0..tokens {
            let row = normalized.add(token * hidden);
            for column in 0..hidden { *total.add(column) = 0.0; }
            let ranked = core::slice::from_raw_parts(scores.add(token * experts), experts);
            let chosen = if active <= MAX_ACTIVE {
                select(&mut math, ranked, active, Gate::SoftmaxAfterSelection, &mut routes)
            } else {
                None
            };
            for route in &routes[..chosen.unwrap_or(0)] {
                let expert = route.expert;
                let weight = bf16_round(route.weight);
                let first = expert * intermediate * pitch;
                mxfp4_project(row, address::<u8>(words, 7).add(first * row_bytes),
                    address::<u8>(words, 8).add(first * row_blocks), table, up,
                    intermediate, hidden, pitch);
                mxfp4_project(row, address::<u8>(words, 10).add(first * row_bytes),
                    address::<u8>(words, 11).add(first * row_blocks), table, gate,
                    intermediate, hidden, pitch);
                let up_bias = address::<u16>(words, 9);
                let gate_bias = address::<u16>(words, 12);
                for unit in 0..intermediate {
                    let at = first + unit * pitch;
                    let value = bf16_round(*up.add(unit) + bf16_read(up_bias, at));
                    let gated = bf16_round(*gate.add(unit) + bf16_read(gate_bias, at));
                    bf16_write(activated, unit,
                        clamped_swiglu(&mut math, gated, value, shape.alpha, shape.limit));
                }
                let down_first = expert * hidden;
                mxfp4_project(activated, address::<u8>(words, 13).add(down_first * down_bytes),
                    address::<u8>(words, 14).add(down_first * down_blocks), table, down,
                    hidden, intermediate, 1);
                let down_bias = address::<u16>(words, 15);
                for column in 0..hidden {
                    let value = bf16_round(*down.add(column)
                        + bf16_read(down_bias, down_first + column));
                    *total.add(column) += bf16_round(value * weight);
                }
            }
            let residual = output.add(token * hidden);
            for column in 0..hidden {
                bf16_write(residual, column,
                    bf16_read(residual, column) + bf16_round(*total.add(column)));
            }
        }
    }
}

/// Output projection, residual, mixture of experts, then the next layer's
/// input normalization, biased Q/K/V projections, RoPE and cache writes.
///
/// Inputs 0..27 follow the `mid_tokenwise_moe` operand order: 0 weighted_v
/// [T, Q], 1 hidden_states [T, H], 2 O weight [H, Q], 3 O bias, 4
/// post_attention_norm_weight, 5 router weight [E, H], 6 router bias, 7 up
/// codes [E, I, H/32, 16], 8 up exponents [E, I, H/32], 9 up bias [E, I], 10
/// gate codes, 11 gate exponents, 12 gate bias, 13 down codes [E, H, I/32,
/// 16], 14 down exponents, 15 down bias [E, H], then the next layer's 16 Q
/// weight, 17 Q bias, 18 K weight, 19 K bias, 20 V weight, 21 V bias, 22
/// rope_table, 23 position_ids, 24 kv_scatter_index, 25 k_cache, 26 v_cache,
/// 27 input_norm_weight. Outputs: 28 query_flat, 29 hidden_states_out.
/// Word 30 is the workspace of the larger of [`mixture_bytes`] and
/// [`attention_input_bytes`]. Words 31..42: tokens, hidden, intermediate,
/// query heads, KV heads, head width, experts, active experts, epsilon bits,
/// gate alpha bits, gate limit bits, up/gate row pitch.
pub fn mid_tokenwise_moe(words: *const u64) {
    unsafe {
        let shape = Mixture::read(words, 31);
        let hidden = address::<u16>(words, 29);
        let workspace = address::<u8>(words, 30);
        mixture(words, hidden, workspace, shape);
        attention_input(hidden, address(words, 27), address(words, 16), address(words, 17),
            address(words, 18), address(words, 19), address(words, 20), address(words, 21),
            address(words, 22), address(words, 23), address(words, 24), address(words, 25),
            address(words, 26), address(words, 28), workspace, shape.tokens, shape.hidden,
            shape.query_heads, shape.kv_heads, shape.head_width, shape.epsilon);
    }
}

/// [`first_tokenwise`] with the new key and value rows as outputs: words 11
/// and 12 receive the rows [T, KV heads · head width] the attention stage
/// writes into its caches; word 10 stays unread.
pub fn first_tokenwise_rows(words: *const u64) {
    unsafe {
        let tokens = word(words, 17) as usize;
        let hidden_width = word(words, 18) as usize;
        let embedding = address::<u16>(words, 0);
        let ids = address::<i32>(words, 1);
        let hidden = address::<u16>(words, 15);
        for token in 0..tokens {
            core::ptr::copy_nonoverlapping(
                embedding.add(*ids.add(token) as usize * hidden_width),
                hidden.add(token * hidden_width), hidden_width);
        }
        attention_rows(hidden, address(words, 13), address(words, 2), address(words, 3),
            address(words, 4), address(words, 5), address(words, 6), address(words, 7),
            address(words, 8), address(words, 9), address(words, 11), address(words, 12),
            address(words, 14), address(words, 16), tokens, hidden_width, word(words, 19) as usize,
            word(words, 20) as usize, word(words, 21) as usize, scalar(words, 22));
    }
}

/// [`mid_tokenwise_moe`] with the next layer's new key and value rows as
/// outputs: words 25 and 26 receive the rows the attention stage writes into
/// its caches. Word 30 is the workspace of [`mixture_bytes`] and word 24 the
/// workspace of [`attention_input_bytes`].
pub fn mid_tokenwise_moe_rows(words: *const u64) {
    unsafe {
        let shape = Mixture::read(words, 31);
        let hidden = address::<u16>(words, 29);
        mixture(words, hidden, address(words, 30), shape);
        attention_rows(hidden, address(words, 27), address(words, 16), address(words, 17),
            address(words, 18), address(words, 19), address(words, 20), address(words, 21),
            address(words, 22), address(words, 23), address(words, 25), address(words, 26),
            address(words, 28), address(words, 24), shape.tokens, shape.hidden, shape.query_heads,
            shape.kv_heads, shape.head_width, shape.epsilon);
    }
}

/// Workspace bytes of [`last_tokenwise_moe_with_lm_head`].
pub const fn last_bytes(tokens: usize, hidden: usize, intermediate: usize,
    experts: usize) -> usize {
    2 * align(2 * tokens * hidden) + mixture_bytes(tokens, hidden, intermediate, experts)
}

/// Output projection, residual, mixture of experts, final normalization and
/// the vocabulary projection.
///
/// Inputs 0..17 follow the `last_tokenwise_moe_with_lm_head` operand order:
/// the sixteen mixture inputs of [`mid_tokenwise_moe`], 16
/// final_norm_weight, 17 lm_head_weight [V, H]. Output: 18 logits [T, V].
/// Word 19 is the workspace of [`last_bytes`] bytes. Words 20..31 are the
/// mixture extents of [`mid_tokenwise_moe`] words 31..42; word 32 is the
/// vocabulary.
pub fn last_tokenwise_moe_with_lm_head(words: *const u64) {
    unsafe {
        let shape = Mixture::read(words, 20);
        let vocabulary = word(words, 32) as usize;
        let workspace = address::<u8>(words, 19);
        let hidden = workspace.cast::<u16>();
        let normalized = workspace.add(align(2 * shape.tokens * shape.hidden)).cast::<u16>();
        mixture(words, hidden, workspace.add(2 * align(2 * shape.tokens * shape.hidden)), shape);
        rms_norm_rows(hidden, address(words, 16), normalized, shape.tokens, shape.hidden,
            shape.epsilon);
        matmul_bf16(normalized, address(words, 17), address(words, 18), shape.tokens,
            vocabulary, shape.hidden);
    }
}

/// Vocabulary rows one contraction call of [`last_tokenwise_rows`] takes.
pub const HEAD_ROWS: usize = 1 << 15;

/// [`last_tokenwise_moe_with_lm_head`] with the vocabulary projection of each
/// token row in contraction calls of at most [`HEAD_ROWS`] vocabulary rows.
pub fn last_tokenwise_rows(words: *const u64) {
    unsafe {
        let shape = Mixture::read(words, 20);
        let vocabulary = word(words, 32) as usize;
        let workspace = address::<u8>(words, 19);
        let hidden = workspace.cast::<u16>();
        let normalized = workspace.add(align(2 * shape.tokens * shape.hidden)).cast::<u16>();
        mixture(words, hidden, workspace.add(2 * align(2 * shape.tokens * shape.hidden)), shape);
        rms_norm_rows(hidden, address(words, 16), normalized, shape.tokens, shape.hidden,
            shape.epsilon);
        let head = address::<u16>(words, 17);
        let logits = address::<u16>(words, 18);
        for token in 0..shape.tokens {
            let mut first = 0;
            while first < vocabulary {
                let rows = (vocabulary - first).min(HEAD_ROWS);
                matmul_bf16(normalized.add(token * shape.hidden), head.add(first * shape.hidden),
                    logits.add(token * vocabulary + first), 1, rows, shape.hidden);
                first += rows;
            }
        }
    }
}

/// Grouped-query attention with per-head sinks over gathered cache slots.
///
/// Inputs 0..5 follow the attention operand order: 0 query [B·q, Qh·D], 1
/// kv_gather_index [B, G], 2 k_cache, 3 v_cache, 4 attention_mask [B, q, M]
/// (1 selects a key), 5 sinks [Qh]. Output: 6 weighted V [B·q, Qh·D]. Word 7
/// is an FP32 workspace of `M` elements. Words 8..16: B, q, G, M, query
/// heads, KV heads, head width, score scale bits, window.
///
/// Mask column `j` of query row `i` reads gather entry `origin(i) + j`. With
/// `M = G`, or a zero window, the origin is 0. Otherwise the gather list
/// starts `G − q` entries before query row 0 and the mask spans whole
/// windows: `origin(i) = clamp(G − q + ⌊i / W⌋·W − W, 0, G − M)`.
///
/// Each head scores `bf16(Σ q·k · scale)` and normalizes over the selected
/// keys plus its sink logit; the sink takes probability mass and adds no
/// value row. Probabilities round to BF16 before the value sum.
#[inline(never)]
unsafe fn attend(words: *const u64) {
    unsafe {
        let batch = word(words, 8) as usize;
        let queries = word(words, 9) as usize;
        let gather_width = word(words, 10) as usize;
        let mask_width = word(words, 11) as usize;
        let query_heads = word(words, 12) as usize;
        let kv_heads = word(words, 13) as usize;
        let head_width = word(words, 14) as usize;
        let scale = scalar(words, 15);
        let window = word(words, 16) as usize;
        let group = query_heads / kv_heads;
        let kv_width = kv_heads * head_width;
        let query_width = query_heads * head_width;
        let query = address::<u16>(words, 0);
        let gather = address::<i32>(words, 1);
        let keys = address::<u16>(words, 2);
        let values = address::<u16>(words, 3);
        let mask = address::<u8>(words, 4);
        let sinks = address::<u16>(words, 5);
        let output = address::<u16>(words, 6);
        let scores = address::<f32>(words, 7);
        let lead = gather_width.saturating_sub(queries);
        for sequence in 0..batch {
            for row in 0..queries {
                let origin = if window == 0 || mask_width >= gather_width { 0 } else {
                    (lead + (row / window) * window).saturating_sub(window)
                        .min(gather_width - mask_width)
                };
                let line = sequence * queries + row;
                // Every column within the gather list reads its entry, so a
                // call's reads follow its extents and the mask selects.
                let selected = |column: usize| -> Option<usize> {
                    let entry = origin + column;
                    if entry >= gather_width { return None; }
                    let slot = *gather.add(sequence * gather_width + entry);
                    if *mask.add(line * mask_width + column) == 0 { return None; }
                    (slot >= 0).then_some(slot as usize)
                };
                for head in 0..query_heads {
                    let kv_head = head / group;
                    let q = query.add(line * query_width + head * head_width);
                    let sink = bf16_read(sinks, head);
                    let mut peak = sink;
                    for column in 0..mask_width {
                        let score = match selected(column) {
                            Some(slot) => {
                                let k = keys.add(slot * kv_width + kv_head * head_width);
                                let mut dot = 0.0_f32;
                                for lane in 0..head_width {
                                    dot += bf16_read(q, lane) * bf16_read(k, lane);
                                }
                                bf16_round(dot * scale)
                            }
                            None => f32::NEG_INFINITY,
                        };
                        *scores.add(column) = score;
                        if score > peak { peak = score; }
                    }
                    let mut denominator = exp(sink - peak);
                    for column in 0..mask_width {
                        let weight = exp(*scores.add(column) - peak);
                        *scores.add(column) = weight;
                        denominator += weight;
                    }
                    for column in 0..mask_width {
                        *scores.add(column) = bf16_round(*scores.add(column) / denominator);
                    }
                    let out = output.add(line * query_width + head * head_width);
                    for lane in 0..head_width {
                        let mut sum = 0.0_f32;
                        for column in 0..mask_width {
                            if let Some(slot) = selected(column) {
                                sum += *scores.add(column) * bf16_read(values,
                                    slot * kv_width + kv_head * head_width + lane);
                            }
                        }
                        bf16_write(out, lane, sum);
                    }
                }
            }
        }
    }
}

/// Attention of a full-attention layer over the operand words of [`attend`];
/// the mask spans the whole gather list.
pub fn full_attention(words: *const u64) {
    unsafe { attend(words) }
}

/// Attention of a sliding-window layer over the operand words of [`attend`];
/// word 16 holds the window.
pub fn sliding_window_attention(words: *const u64) {
    unsafe { attend(words) }
}

/// [`attend`] over one sequence of `queries` rows against `columns` gathered
/// keys, the whole gather list under the mask, which carries any window:
/// words 0..7 of [`attend`], then 8 query heads, 9 KV heads, 10 head width,
/// 11 score scale bits.
unsafe fn attend_rows(words: *const u64, queries: u64, columns: u64) {
    unsafe {
        let mut operands = [0_u64; 17];
        for (index, operand) in operands.iter_mut().enumerate().take(8) { *operand = word(words, index); }
        operands[8] = 1;
        operands[9] = queries;
        operands[10] = columns;
        operands[11] = columns;
        for index in 0..4 { operands[12 + index] = word(words, 8 + index); }
        attend(operands.as_ptr());
    }
}

/// Writes the new key and value rows (words 13 and 14, [rows, KV heads ·
/// head width]) into the caches (words 2 and 3) at the slots of word 15,
/// then attends.
unsafe fn cache_and_attend(words: *const u64, queries: u64, columns: u64) {
    unsafe {
        let width = (word(words, 9) * word(words, 10)) as usize;
        scatter_rows(address(words, 13), address(words, 15), address(words, 2), queries as usize, width);
        scatter_rows(address(words, 14), address(words, 15), address(words, 3), queries as usize, width);
        attend_rows(words, queries, columns)
    }
}

/// Writes the causal mask of `rows` rows over `rows` keys into `mask`
/// [rows, rows]: column `j` of row `i` selects `j ≤ i`, and with a nonzero
/// `window` also `i − j < window`.
unsafe fn causal_mask(mask: *mut u8, rows: usize, window: usize) {
    unsafe {
        for row in 0..rows {
            for column in 0..rows {
                *mask.add(row * rows + column) = (column <= row && (window == 0 || row - column < window)) as u8;
            }
        }
    }
}

/// Attention of a prompt that starts at position 0: word 12 holds its `T`
/// rows, which are also its gathered keys and mask columns (gather `[T]`);
/// the stage writes the causal mask `[T, T]` into word 4. Words 0..11 follow
/// [`attend_rows`]; words 13..15 hold the prompt's key rows, value rows and
/// cache slots, written into the caches first.
pub fn prefill_attention(words: *const u64) {
    unsafe {
        let rows = word(words, 12);
        causal_mask(address(words, 4), rows as usize, 0);
        cache_and_attend(words, rows, rows)
    }
}

/// [`prefill_attention`] of a sliding-window layer: word 16 holds the window
/// the causal mask keeps.
pub fn prefill_window_attention(words: *const u64) {
    unsafe {
        let rows = word(words, 12);
        causal_mask(address(words, 4), rows as usize, word(words, 16) as usize);
        cache_and_attend(words, rows, rows)
    }
}

/// Attention of one decoded row against `A` gathered keys, full or windowed
/// by its gather list: word 12 holds `A` (mask `[1, A]`, gather `[A]`).
/// Words 0..11 follow [`attend_rows`]; words 13..15 hold the row's key,
/// value and cache slot, written into the caches first.
pub fn decode_attention(words: *const u64) {
    unsafe { cache_and_attend(words, 1, word(words, 12)) }
}

fn sampler_bf16(value: f32) -> f32 {
    let bits = value.to_bits();
    let sign = bits & 0x8000_0000;
    let exponent = bits & 0x7f80_0000;
    let rounded = if exponent == 0 {
        sign
    } else if exponent == 0x7f80_0000 {
        if bits & 0x007f_ffff == 0 { bits } else { 0x7fc0_0000 }
    } else {
        let rounded = bits.wrapping_add(0x7fff + ((bits >> 16) & 1)) & 0xffff_0000;
        if rounded & 0x7fff_ffff == 0x7f80_0000 { sign | 0x7f7f_0000 } else { rounded }
    };
    f32::from_bits(rounded)
}

fn sampler_score_key(value: f32) -> usize {
    let bits = (value.to_bits() >> 16) as u16;
    usize::from(if bits & 0x8000 == 0 { bits | 0x8000 } else { bits ^ 0xffff })
}

fn sampler_q30(value: f32) -> i32 {
    let bits = value.to_bits();
    let negative = bits & 0x8000_0000 != 0;
    let exponent = (bits >> 23) & 255;
    if exponent >= 128 { return if negative { i32::MIN } else { i32::MAX }; }
    if exponent == 0 { return 0; }
    let mantissa = (bits & 0x007f_ffff) | 0x0080_0000;
    let magnitude = if exponent >= 120 {
        mantissa << (exponent - 120)
    } else {
        let shift = 120 - exponent;
        if shift > 24 { 0 } else {
            (mantissa >> shift) + u32::from(mantissa & ((1 << shift) - 1) >= (1 << (shift - 1)))
        }
    };
    if negative { -(magnitude as i32) } else { magnitude as i32 }
}

fn sampler_add(left: f32, right: f32) -> f32 {
    let flush = |value: f32| if value.to_bits() & 0x7f80_0000 == 0 {
        f32::from_bits(value.to_bits() & 0x8000_0000)
    } else { value };
    let value = flush(left) + flush(right);
    if value.is_nan() { f32::from_bits(0x7fc0_0000) } else { flush(value) }
}

unsafe fn sampler_softmax(scores: *const f32, probabilities: *mut f32, length: usize) {
    unsafe {
        let mut maximum = f32::NEG_INFINITY;
        for token in 0..length { maximum = maximum.max(*scores.add(token)); }
        let block = 800;
        let mut total = 0.0;
        let mut start = 0;
        while start < length {
            let end = length.min(start + block);
            let mut partial = 0.0;
            for token in start..end {
                let value = exp(*scores.add(token) - maximum);
                *probabilities.add(token) = value;
                partial = sampler_add(partial, value);
            }
            total = sampler_add(total, partial);
            start = end;
        }
        for token in 0..length { *probabilities.add(token) /= total; }
    }
}

/// Temperature, top-k, top-p and min-p sampling over masked logits rows.
///
/// Inputs 0..9 follow the `random_sample` operand order: 0 logits [R, V], 1
/// logit_indices[N], 2 noise[N], 3 penalty [N, V], 4 structured_mask [N, V],
/// 5 apply_min_length[N], 6 temperature[N], 7 top_k[N], 8 top_p[N], 9
/// min_p[N]. Outputs: 10 result[N], 11 log_probs [N, V]. Words 12 and 13 are
/// FP32 and integer-key workspaces of `V` elements; 14 N, 15 V, 16 EOS.
pub fn random_sample(words: *const u64) {
    unsafe {
        let samples = word(words, 14) as usize;
        let vocabulary = word(words, 15) as usize;
        let eos = word(words, 16) as usize;
        let scores = address::<f32>(words, 12);
        let keys = address::<usize>(words, 13);
        let minimum_temperature = f32::from_bits(0x2edb_e6ff);
        let block = 800;
        let padded_vocabulary = vocabulary.div_ceil(block).next_power_of_two() * block;
        for sample in 0..samples {
            let probabilities = address::<f32>(words, 11).add(sample * vocabulary);
            let masses = probabilities.cast::<i32>();
            let row = *address::<i32>(words, 1).add(sample) as usize;
            let temperature = *address::<f32>(words, 6).add(sample);
            let divisor = if temperature > minimum_temperature { temperature }
                else { minimum_temperature };
            for token in 0..vocabulary {
                let allowed = *address::<u8>(words, 4).add(sample * vocabulary + token) != 0;
                let blocked_eos = token == eos && *address::<i32>(words, 5).add(sample) != 0;
                let score = if allowed && !blocked_eos {
                    bf16_read(address(words, 0), row * vocabulary + token)
                        + bf16_read(address(words, 3), sample * vocabulary + token)
                } else { f32::NEG_INFINITY };
                let score = sampler_bf16(score / divisor);
                *scores.add(token) = score;
                *keys.add(token) = sampler_score_key(score);
            }
            let top_k = *address::<i32>(words, 7).add(sample);
            if top_k > 0 && (top_k as usize) < vocabulary {
                let mut cutoff = 0;
                let mut step = 0x8000;
                while step != 0 {
                    let candidate = cutoff + step;
                    let mut count = 0;
                    for token in 0..vocabulary { count += usize::from(*keys.add(token) >= candidate); }
                    if count >= top_k as usize { cutoff = candidate; }
                    step >>= 1;
                }
                for token in 0..vocabulary {
                    if *keys.add(token) < cutoff { *scores.add(token) = f32::NEG_INFINITY; }
                }
            }
            sampler_softmax(scores, probabilities, vocabulary);
            for token in 0..vocabulary { *masses.add(token) = sampler_q30(*probabilities.add(token)); }
            let target = sampler_q30(*address::<f32>(words, 8).add(sample));
            let mut cutoff = 0;
            let mut step = 0x8000;
            while step != 0 {
                let candidate = cutoff + step;
                let mut mass = 0_i32;
                for token in 0..vocabulary {
                    if *keys.add(token) >= candidate { mass = mass.wrapping_add(*masses.add(token)); }
                }
                if mass >= target { cutoff = candidate; }
                step >>= 1;
            }
            let mut stronger_mass = 0_i32;
            for token in 0..vocabulary {
                if *keys.add(token) > cutoff { stronger_mass = stronger_mass.wrapping_add(*masses.add(token)); }
            }
            let budget = target.saturating_sub(stronger_mass);
            let mut tied_mass = 0_i32;
            for token in 0..vocabulary {
                let key = *keys.add(token);
                let tie = key == cutoff;
                let keep = key > cutoff || (tie && tied_mass < budget);
                if tie { tied_mass = tied_mass.wrapping_add(*masses.add(token)); }
                if !keep { *scores.add(token) = f32::NEG_INFINITY; }
            }
            sampler_softmax(scores, probabilities, vocabulary);
            let mut maximum_probability = f32::NEG_INFINITY;
            for token in 0..vocabulary {
                let probability = sampler_bf16(*probabilities.add(token));
                *probabilities.add(token) = probability;
                maximum_probability = maximum_probability.max(probability);
            }
            let threshold = *address::<f32>(words, 9).add(sample) * maximum_probability;
            for token in 0..vocabulary {
                if *probabilities.add(token) < threshold { *scores.add(token) = f32::NEG_INFINITY; }
            }
            sampler_softmax(scores, probabilities, vocabulary);
            let mut offset = 0.0;
            let mut maximum_prefix = f32::NEG_INFINITY;
            let mut start = 0;
            while start < vocabulary {
                let end = vocabulary.min(start + block);
                let mut partial = 0.0;
                for token in start..end {
                    partial = sampler_add(partial, *probabilities.add(token));
                    let prefix = sampler_add(offset, partial);
                    *scores.add(token) = prefix;
                    maximum_prefix = maximum_prefix.max(prefix);
                }
                offset = sampler_add(offset, partial);
                start = end;
            }
            let noise = maximum_prefix * *address::<f32>(words, 2).add(sample);
            let mut selected = padded_vocabulary;
            for token in 0..vocabulary {
                if *scores.add(token) > noise { selected = token; break; }
            }
            for token in 0..vocabulary {
                let probability = *probabilities.add(token);
                *probabilities.add(token) = if probability == 0.0 { f32::NEG_INFINITY }
                    else { ln(probability) };
            }
            *address::<i32>(words, 10).add(sample) = selected as i32;
        }
    }
}

/// The first strict BF16 maximum among the tokens a mask row allows; a row
/// that allows nothing answers −1.
///
/// Words: 0 logits [R, V], 1 logit_indices[N], 2 structured_mask [N, V], 3
/// result[N], 4 N, 5 V.
pub fn greedy_sample(words: *const u64) {
    unsafe {
        let logits = address::<u16>(words, 0);
        let indices = address::<i32>(words, 1);
        let mask = address::<u8>(words, 2);
        let output = address::<i32>(words, 3);
        let samples = word(words, 4) as usize;
        let vocabulary = word(words, 5) as usize;
        for sample in 0..samples {
            let row = logits.add(*indices.add(sample) as usize * vocabulary);
            let allowed = mask.add(sample * vocabulary);
            let mut best = -1_i32;
            let mut maximum = f32::NEG_INFINITY;
            // Every token's score is read, so a call's reads follow its
            // extents and the mask selects.
            for token in 0..vocabulary {
                let score = bf16_read(row, token);
                if *allowed.add(token) == 0 { continue; }
                if best < 0 || score > maximum {
                    maximum = score;
                    best = token as i32;
                }
            }
            *output.add(sample) = best;
        }
    }
}
