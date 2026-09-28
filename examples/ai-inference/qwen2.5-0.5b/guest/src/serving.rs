//! Dense decoder stages over row-major tensors and explicit workspace storage.
//!
//! Each descriptor word stores a tensor address, an integer dimension, or the
//! low 32 bits of an f32 scalar. Tensor addresses use the executing target's
//! address space. BF16 tensors use u16 elements; indices use i32 elements.
//! Workspaces hold one token and are reused across the token dimension.

use wasm_direct_core::math::{decoder::Math,
    elementary::{Portable, exp_values, max_values, sum_values}};

unsafe fn word(words: *const u64, index: usize) -> u64 {
    unsafe { *words.add(index) }
}

unsafe fn address<T>(words: *const u64, index: usize) -> *mut T {
    unsafe { word(words, index) as usize as *mut T }
}

unsafe fn bf16_read(values: *const u16, index: usize) -> f32 {
    unsafe { f32::from_bits((*values.add(index) as u32) << 16) }
}

fn bf16_bits(value: f32) -> u16 {
    let bits = value.to_bits();
    (bits.wrapping_add(0x7fff + ((bits >> 16) & 1)) >> 16) as u16
}

fn bf16_round(value: f32) -> f32 {
    f32::from_bits((bf16_bits(value) as u32) << 16)
}

unsafe fn bf16_write(values: *mut u16, index: usize, value: f32) {
    unsafe { *values.add(index) = bf16_bits(value); }
}

/// Adds BF16 arrays with FP32 arithmetic and round-to-nearest-even output.
///
/// # Safety
/// Each pointer covers `length` elements. Output may equal either input.
#[inline(never)]
pub unsafe fn add_bf16(lhs: *const u16, rhs: *const u16, output: *mut u16,
    length: usize) {
    unsafe {
        for element in 0..length {
            bf16_write(output, element, bf16_read(lhs, element) + bf16_read(rhs, element));
        }
    }
}

/// Multiplies BF16 arrays with FP32 arithmetic and round-to-nearest-even output.
///
/// # Safety
/// Each pointer covers `length` elements. Output may equal either input.
#[inline(never)]
pub unsafe fn mul_bf16(lhs: *const u16, rhs: *const u16, output: *mut u16,
    length: usize) {
    unsafe {
        for element in 0..length {
            bf16_write(output, element, bf16_read(lhs, element) * bf16_read(rhs, element));
        }
    }
}

/// Multiplies FP32 arrays and stores round-to-nearest-even BF16 results.
///
/// # Safety
/// Inputs cover `length` FP32 elements. Output covers `length` BF16 elements
/// and occupies storage disjoint from both input arrays.
#[inline(never)]
#[unsafe(no_mangle)]
pub unsafe fn mul_f32_to_bf16(lhs: *const f32, rhs: *const f32,
    output: *mut u16, length: usize) {
    unsafe {
        for element in 0..length {
            bf16_write(output, element, *lhs.add(element) * *rhs.add(element));
        }
    }
}

/// Applies the stable SiLU expression and rounds each result to BF16.
///
/// # Safety
/// Each pointer covers `length` elements. Output may equal input.
#[inline(never)]
pub unsafe fn silu_bf16(input: *const u16, output: *mut u16, length: usize) {
    unsafe {
        for element in 0..length {
            let gate = bf16_read(input, element);
            let exponential = Portable.exp(-gate.abs());
            let value = if gate >= 0.0 {
                gate / (1.0 + exponential)
            } else {
                gate * exponential / (1.0 + exponential)
            };
            bf16_write(output, element, value);
        }
    }
}

/// Applies the stable FP32 SiLU expression and stores BF16 results.
///
/// # Safety
/// Input covers `length` FP32 elements and output covers `length` BF16
/// elements. Output may share input's base address for forward compression.
#[inline(never)]
#[unsafe(no_mangle)]
pub unsafe fn silu_f32_to_bf16(input: *const f32, output: *mut u16,
    length: usize) {
    unsafe {
        for element in 0..length {
            let gate = *input.add(element);
            let exponential = Portable.exp(-gate.abs());
            let value = if gate >= 0.0 {
                gate / (1.0 + exponential)
            } else {
                gate * exponential / (1.0 + exponential)
            };
            bf16_write(output, element, value);
        }
    }
}

/// Multiplies BF16 elements by an FP32 scalar and rounds each output to BF16.
///
/// # Safety
/// Each pointer covers `length` elements. Output may equal input.
#[inline(never)]
pub unsafe fn scale_bf16(input: *const u16, output: *mut u16, scale: f32,
    length: usize) {
    unsafe {
        for element in 0..length {
            bf16_write(output, element, bf16_read(input, element) * scale);
        }
    }
}

/// Multiplies each FP32 element by a scalar.
///
/// # Safety
/// Each pointer covers `length` elements. Output may equal input.
#[inline(never)]
pub unsafe fn scale_f32(input: *const f32, output: *mut f32, scale: f32,
    length: usize) {
    unsafe {
        for element in 0..length {
            *output.add(element) = *input.add(element) * scale;
        }
    }
}

/// Subtracts one scalar from each FP32 element.
///
/// # Safety
/// Each pointer covers `length` elements. Output may equal input.
#[inline(never)]
pub unsafe fn subtract_f32(input: *const f32, output: *mut f32, scalar: f32,
    length: usize) {
    unsafe {
        for element in 0..length {
            *output.add(element) = *input.add(element) - scalar;
        }
    }
}

/// Divides FP32 elements by a scalar and rounds each result to BF16.
///
/// # Safety
/// The pointers cover `length` elements in their respective element types.
#[inline(never)]
pub unsafe fn divide_f32_to_bf16(input: *const f32, output: *mut u16,
    denominator: f32, length: usize) {
    unsafe {
        for element in 0..length {
            bf16_write(output, element, *input.add(element) / denominator);
        }
    }
}

/// Returns the reciprocal square root after division and an additive offset.
#[inline(never)]
pub fn reciprocal_sqrt(value: f32, divisor: f32, offset: f32) -> f32 {
    1.0 / wasm_direct_core::math::elementary::sqrt(value / divisor + offset)
}

unsafe fn normalize(input: *const u16, weight: *const u16, output: *mut u16,
    width: usize, epsilon: f32) {
    unsafe {
        let mut sum = 0.0_f32;
        project_f32(input, input, core::ptr::null(), &mut sum, 1, width);
        let inverse = reciprocal_sqrt(sum, width as f32, epsilon);
        let mut scaled = [0.0_f32; 256];
        let mut gamma = [0.0_f32; 256];
        let mut offset = 0;
        while offset < width {
            let count = core::cmp::min(scaled.len(), width - offset);
            for element in 0..count {
                scaled[element] = bf16_read(input, offset + element);
                gamma[element] = bf16_read(weight, offset + element);
            }
            scale_f32(scaled.as_ptr(), scaled.as_mut_ptr(), inverse, count);
            mul_f32_to_bf16(scaled.as_ptr(), gamma.as_ptr(),
                output.add(offset), count);
            offset += count;
        }
    }
}

/// Row-major BF16 matrix-vector product with an optional BF16 bias vector.
///
/// # Safety
/// Tensor addresses cover rows × columns, columns, rows, and rows elements
/// for weight, input, optional bias, and output, respectively.
#[inline(never)]
#[unsafe(no_mangle)]
pub unsafe fn project(input: *const u16, weight: *const u16, bias: *const u16,
    output: *mut u16, rows: usize, columns: usize) {
    unsafe {
        for row in 0..rows {
            let mut sum = 0.0_f32;
            for column in 0..columns {
                sum += bf16_read(weight, row * columns + column) * bf16_read(input, column);
            }
            let offset = if bias.is_null() { 0.0 } else { bf16_read(bias, row) };
            bf16_write(output, row, sum + offset);
        }
    }
}

/// Contracts BF16 matrices [rows, columns] and [outputs, columns].
///
/// # Safety
/// Input and weight cover their matrix extents. Output covers [rows, outputs]
/// and occupies storage disjoint from both input matrices.
#[inline(never)]
pub unsafe fn matmul_bf16(input: *const u16, weights: *const u16,
    output: *mut u16, rows: usize, outputs: usize, columns: usize) {
    unsafe {
        for row in 0..rows {
            for channel in 0..outputs {
                let mut sum = 0.0_f32;
                for column in 0..columns {
                    sum += bf16_read(input, row * columns + column)
                        * bf16_read(weights, channel * columns + column);
                }
                bf16_write(output, row * outputs + channel, sum);
            }
        }
    }
}

/// Multiply BF16 matrices [rows, columns] and [outputs, columns] into FP32.
///
/// # Safety
/// Input and weights cover their shapes; output covers [rows, outputs] and
/// occupies storage disjoint from both input matrices.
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

unsafe fn project_batch(input: *const u16, weights: *const u16, bias: *const u16,
    output: *mut u16, rows: usize, outputs: usize, columns: usize) {
    unsafe {
        if bias.is_null() {
            matmul_bf16(input, weights, output, rows, outputs, columns);
        } else {
            for row in 0..rows {
                project(input.add(row * columns), weights, bias,
                    output.add(row * outputs), outputs, columns);
            }
        }
    }
}

/// Row-major BF16 matrix-vector product with an FP32 output vector.
///
/// # Safety
/// Tensor addresses cover rows × columns, columns, rows, and rows elements
/// for weight, input, optional BF16 bias, and FP32 output, respectively.
#[inline(never)]
#[unsafe(no_mangle)]
pub unsafe fn project_f32(input: *const u16, weight: *const u16, bias: *const u16,
    output: *mut f32, rows: usize, columns: usize) {
    unsafe {
        for row in 0..rows {
            let mut sum = 0.0_f32;
            for column in 0..columns {
                sum += bf16_read(weight, row * columns + column) * bf16_read(input, column);
            }
            let offset = if bias.is_null() { 0.0 } else { bf16_read(bias, row) };
            *output.add(row) = sum + offset;
        }
    }
}

/// Applies one 2×2 BF16 coefficient matrix to each split pair in every group.
///
/// # Safety
/// Input and output cover [groups, 2, pairs]; coefficients cover [pairs, 2, 2].
/// Output equals input or occupies disjoint storage. Coefficients occupy
/// storage disjoint from output.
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

unsafe fn rotate(values: *mut u16, table: *const u16, position: usize,
    heads: usize, head_width: usize) {
    unsafe {
        let half = head_width / 2;
        let coefficients = table.add(position * half * 4);
        if half * 2 == head_width {
            transform_pairs(values, coefficients, values, half, heads);
        } else {
            for head in 0..heads {
                let row = values.add(head * head_width);
                transform_pairs(row, coefficients, row, half, 1);
            }
        }
    }
}

unsafe fn pre_attention(hidden: *const u16, norm_weight: *const u16,
    q_weight: *const u16, q_bias: *const u16, k_weight: *const u16, k_bias: *const u16,
    v_weight: *const u16, v_bias: *const u16, rope: *const u16,
    positions: *const i32, scatter: *const i32, k_cache: *mut u16, v_cache: *mut u16,
    query: *mut u16, normalized: *mut u16, key: *mut u16, value: *mut u16,
    hidden_width: usize, query_heads: usize, kv_heads: usize, head_width: usize,
    epsilon: f32, cache_block_size: usize, projection_columns: usize, tokens: usize) {
    unsafe {
        let query_width = query_heads * head_width;
        let kv_width = kv_heads * head_width;
        for token in 0..tokens {
            let row = normalized.add(token * projection_columns);
            if *scatter.add(token) >= 0 {
                normalize(hidden.add(token * hidden_width), norm_weight, row,
                    hidden_width, epsilon);
                for column in hidden_width..projection_columns {
                    bf16_write(row, column, if column == hidden_width { 1.0 } else { 0.0 });
                }
            } else {
                for column in 0..projection_columns { *row.add(column) = 0; }
            }
        }
        project_batch(normalized, q_weight, q_bias, query, tokens, query_width, projection_columns);
        project_batch(normalized, k_weight, k_bias, key, tokens, kv_width, projection_columns);
        project_batch(normalized, v_weight, v_bias, value, tokens, kv_width, projection_columns);
        for token in 0..tokens {
            let query_row = query.add(token * query_width);
            let key_row = key.add(token * kv_width);
            let value_row = value.add(token * kv_width);
            let scatter = *scatter.add(token);
            if scatter < 0 {
                for column in 0..query_width { *query_row.add(column) = 0; }
                continue;
            }
            let position = *positions.add(token) as usize;
            rotate(query_row, rope, position, query_heads, head_width);
            rotate(key_row, rope, position, kv_heads, head_width);
            let slot = scatter as usize;
            let block = slot / cache_block_size;
            let in_block = slot % cache_block_size;
            let offset = (block * cache_block_size + in_block) * kv_width;
            for element in 0..kv_width {
                *k_cache.add(offset + element) = *key_row.add(element);
                *v_cache.add(offset + element) = *value_row.add(element);
            }
        }
    }
}

unsafe fn post_attention(weighted_v: *const u16, hidden: *const u16,
    o_weight: *const u16, post_norm: *const u16, up_weight: *const u16,
    gate_weight: *const u16, down_weight: *const u16, output: *mut u16,
    residual: *mut u16, normalized: *mut u16, activated: *mut u16,
    hidden_width: usize, intermediate: usize, query_width: usize, epsilon: f32,
    tokens: usize) {
    unsafe {
        matmul_bf16(weighted_v, o_weight, residual, tokens, hidden_width, query_width);
        add_bf16(residual, hidden, residual, tokens * hidden_width);
        for token in 0..tokens {
            normalize(residual.add(token * hidden_width), post_norm,
                normalized.add(token * hidden_width), hidden_width, epsilon);
        }
        let up_values = activated.add(tokens * intermediate);
        matmul_f32(normalized, gate_weight, activated.cast::<f32>(),
            tokens, intermediate, hidden_width);
        silu_f32_to_bf16(activated.cast::<f32>(), activated, tokens * intermediate);
        matmul_bf16(normalized, up_weight, up_values, tokens, intermediate, hidden_width);
        mul_bf16(activated, up_values, activated, tokens * intermediate);
        matmul_bf16(activated, down_weight, output, tokens, hidden_width, intermediate);
        add_bf16(output, residual, output, tokens * hidden_width);
    }
}

fn active_prefix(scatter: &[i32]) -> usize {
    let mut end = scatter.len();
    while end > 0 && scatter[end - 1] < 0 { end -= 1; }
    end
}

/// Embedding, input normalization, Q/K/V projections, RoPE, and cache writes.
///
/// Words 0..14 contain public inputs in `first_tokenwise` order:
/// 0 embedding_table, 1 input_ids, 2 attn_q_proj_weight, 3 attn_q_proj_bias,
/// 4 attn_k_proj_weight, 5 attn_k_proj_bias, 6 attn_v_proj_weight,
/// 7 attn_v_proj_bias, 8 rope_table, 9 position_ids, 10 kv_scatter_index,
/// 11 k_cache, 12 v_cache, 13 input_norm_weight.
/// Outputs: 14 query_flat, 15 hidden_states.
/// Workspace addresses: 16 normalized[tokens, projection_columns],
/// 17 key[tokens, kv_heads * head_width], 18 value with the key shape, all BF16.
/// Dimensions/scalars: 19 tokens, 20 hidden, 21 query_heads, 22 kv_heads,
/// 23 head_width, 24 epsilon f32 bits, 25 cache_block_size, 26 projection_columns.
/// The normalized workspace covers projection_columns elements. An extra column
/// represents the homogeneous coordinate for an affine weight matrix.
/// Cache shape: [cache_blocks, cache_block_size, kv_heads, head_width].
/// Scatter entries store flattened physical cache slots; negative entries
/// select padding tokens and leave cache storage untouched.
///
/// # Safety
/// The caller supplies live addresses with storage for the documented shapes.
#[unsafe(no_mangle)]
pub fn first_tokenwise(words: *const u64) {
    unsafe {
        let tokens = word(words, 19) as usize;
        let hidden_width = word(words, 20) as usize;
        let query_heads = word(words, 21) as usize;
        let kv_heads = word(words, 22) as usize;
        let head_width = word(words, 23) as usize;
        let epsilon = f32::from_bits(word(words, 24) as u32);
        let block_size = word(words, 25) as usize;
        let embedding = address::<u16>(words, 0);
        let ids = address::<i32>(words, 1);
        let positions = address::<i32>(words, 9);
        let scatter = address::<i32>(words, 10);
        let active_tokens = active_prefix(core::slice::from_raw_parts(scatter, tokens));
        let query = address::<u16>(words, 14);
        let hidden = address::<u16>(words, 15);
        for token in 0..tokens {
            let current = hidden.add(token * hidden_width);
            let query_row = query.add(token * query_heads * head_width);
            let cache_slot = *scatter.add(token);
            if cache_slot < 0 {
                for column in 0..hidden_width { *current.add(column) = 0; }
                for column in 0..query_heads * head_width { *query_row.add(column) = 0; }
                continue;
            }
            let embedding_row = *ids.add(token) as usize * hidden_width;
            for column in 0..hidden_width {
                *current.add(column) = *embedding.add(embedding_row + column);
            }
        }
        pre_attention(hidden, address(words, 13), address(words, 2), address(words, 3),
            address(words, 4), address(words, 5), address(words, 6), address(words, 7),
            address(words, 8), positions, scatter, address(words, 11), address(words, 12),
            query, address(words, 16), address(words, 17), address(words, 18),
            hidden_width, query_heads, kv_heads, head_width, epsilon, block_size,
            word(words, 26) as usize, active_tokens);
    }
}

/// Output projection, residual, dense MLP, then the next layer's Q/K/V and KV writes.
///
/// Words 0..19 contain public inputs in `mid_tokenwise` order:
/// 0 weighted_v, 1 hidden_states, 2 attn_o_proj_weight,
/// 3 post_attention_norm_weight, 4 mlp_up_weight, 5 mlp_gate_weight,
/// 6 mlp_down_weight, 7 attn_q_proj_weight, 8 attn_q_proj_bias,
/// 9 attn_k_proj_weight, 10 attn_k_proj_bias, 11 attn_v_proj_weight,
/// 12 attn_v_proj_bias, 13 rope_table, 14 position_ids, 15 kv_scatter_index,
/// 16 k_cache, 17 v_cache, 18 input_norm_weight.
/// Outputs: 19 query_flat, 20 hidden_states_out.
/// BF16 workspace addresses: 21 residual[tokens, hidden],
/// 22 normalized[tokens, projection_columns],
/// 23 activated storage: FP32 gate[tokens, intermediate], then forward
/// compression to BF16 activated gate followed by BF16 up values,
/// 24 key[tokens, kv_heads * head_width], 25 value with the key shape.
/// Dimensions/scalars: 26 tokens, 27 hidden, 28 intermediate, 29 query_heads,
/// 30 kv_heads, 31 head_width, 32 epsilon f32 bits, 33 cache_block_size,
/// 34 projection_columns. The normalized workspace covers projection_columns.
///
/// # Safety
/// The caller supplies live addresses with storage for the documented shapes.
#[unsafe(no_mangle)]
pub fn mid_tokenwise(words: *const u64) {
    unsafe {
        let tokens = word(words, 26) as usize;
        let hidden_width = word(words, 27) as usize;
        let intermediate = word(words, 28) as usize;
        let query_heads = word(words, 29) as usize;
        let kv_heads = word(words, 30) as usize;
        let head_width = word(words, 31) as usize;
        let epsilon = f32::from_bits(word(words, 32) as u32);
        let block_size = word(words, 33) as usize;
        let query_width = query_heads * head_width;
        let positions = address::<i32>(words, 14);
        let scatter = address::<i32>(words, 15);
        let active_tokens = active_prefix(core::slice::from_raw_parts(scatter, tokens));
        let hidden = address::<u16>(words, 20);
        let query = address::<u16>(words, 19);
        post_attention(address(words, 0), address(words, 1),
            address(words, 2), address(words, 3), address(words, 4), address(words, 5),
            address(words, 6), hidden, address(words, 21), address(words, 22),
            address(words, 23), hidden_width, intermediate, query_width, epsilon, active_tokens);
        for token in 0..active_tokens {
            if *scatter.add(token) < 0 {
                let row = hidden.add(token * hidden_width);
                for column in 0..hidden_width { *row.add(column) = 0; }
            }
        }
        for token in active_tokens..tokens {
            let hidden_row = hidden.add(token * hidden_width);
            let query_row = query.add(token * query_width);
            for column in 0..hidden_width { *hidden_row.add(column) = 0; }
            for column in 0..query_width { *query_row.add(column) = 0; }
        }
        pre_attention(hidden, address(words, 18), address(words, 7), address(words, 8),
            address(words, 9), address(words, 10), address(words, 11), address(words, 12),
            address(words, 13), positions, scatter, address(words, 16), address(words, 17),
            query, address(words, 22), address(words, 24), address(words, 25),
            hidden_width, query_heads, kv_heads, head_width, epsilon, block_size,
            word(words, 34) as usize, active_tokens);
    }
}

/// Final output projection, residual, dense MLP, normalization, and vocabulary projection.
///
/// Public inputs: 0 weighted_v, 1 hidden_states, 2 attn_o_proj_weight,
/// 3 post_attention_norm_weight, 4 mlp_up_weight, 5 mlp_gate_weight,
/// 6 mlp_down_weight, 7 final_norm_weight, 8 lm_head_weight.
/// Output: 9 logits[tokens, vocabulary] BF16.
/// BF16 workspace addresses: 10 hidden[tokens, hidden],
/// 11 normalized[tokens, hidden], 12 activated storage for FP32 gate
/// [tokens, intermediate], then BF16 activated gate followed by BF16 up
/// values, 13 residual[tokens, hidden].
/// Dimensions/scalars: 14 tokens, 15 hidden, 16 intermediate, 17 query_width,
/// 18 vocabulary, 19 epsilon f32 bits.
///
/// # Safety
/// The caller supplies live addresses with storage for the documented shapes.
#[unsafe(no_mangle)]
pub fn last_tokenwise(words: *const u64) {
    unsafe {
        let tokens = word(words, 14) as usize;
        let hidden_width = word(words, 15) as usize;
        let intermediate = word(words, 16) as usize;
        let query_width = word(words, 17) as usize;
        let vocabulary = word(words, 18) as usize;
        let epsilon = f32::from_bits(word(words, 19) as u32);
        let hidden = address::<u16>(words, 10);
        let normalized = address::<u16>(words, 11);
        post_attention(address(words, 0), address(words, 1),
            address(words, 2), address(words, 3), address(words, 4), address(words, 5),
            address(words, 6), hidden, address(words, 13), normalized,
            address(words, 12), hidden_width, intermediate, query_width, epsilon, tokens);
        for token in 0..tokens {
            normalize(hidden.add(token * hidden_width), address(words, 7),
                normalized.add(token * hidden_width), hidden_width, epsilon);
        }
        matmul_bf16(normalized, address(words, 8), address(words, 9),
            tokens, vocabulary, hidden_width);
    }
}

/// Grouped-query attention over a gathered physical KV cache.
///
/// Public inputs: 0 query[batch * query_size, query_heads * head_width],
/// 1 kv_gather_index[batch, attention_size] i32, 2 k_cache, 3 v_cache,
/// 4 attention_mask[batch, query_size, attention_size] u8 (1 selects a key).
/// Output: 5 output, with the query tensor's shape and BF16 element type.
/// Workspace: word 6 supplies one reusable byte region. With A=attention_size,
/// H=head_width, G=query_heads/kv_heads, and align64(n)=(n+63)&!63, it holds:
/// scores[G,A] FP32 at 0; keys[A,H] BF16 at K=align64(4*G*A);
/// values[H,A] BF16 at V=align64(K+2*A*H);
/// probabilities[G,A] BF16 at P=align64(V+2*A*H).
/// Its byte extent is align64(align64(P+2*G*A)+G*A), including a byte comparison
/// mask reused across tokens and KV heads.
/// Dimensions/scalars: 7 batch, 8 attention_size, 9 kv_cache_size,
/// 10 query_heads, 11 kv_heads, 12 head_width, 13 attention_scale f32 bits,
/// 14 cache_block_size. query_size = attention_size - kv_cache_size.
/// Gather entries store flattened physical cache slots in cache tensors of
/// shape [cache_blocks, cache_block_size, kv_heads, head_width].
///
/// # Safety
/// The caller supplies live addresses with storage for the documented shapes.
#[unsafe(no_mangle)]
pub fn full_attention(words: *const u64) {
    unsafe {
        let query = address::<u16>(words, 0);
        let gather = address::<i32>(words, 1);
        let key = address::<u16>(words, 2);
        let value = address::<u16>(words, 3);
        let mask = address::<u8>(words, 4);
        let output = address::<u16>(words, 5);
        let scores = address::<f32>(words, 6);
        let batch = word(words, 7) as usize;
        let attention_size = word(words, 8) as usize;
        let query_size = attention_size - word(words, 9) as usize;
        let query_heads = word(words, 10) as usize;
        let kv_heads = word(words, 11) as usize;
        let head_width = word(words, 12) as usize;
        let scale = f32::from_bits(word(words, 13) as u32);
        let block_size = word(words, 14) as usize;
        let head_group = query_heads / kv_heads;
        let group_elements = head_group * attention_size;
        let workspace = scores.cast::<u8>();
        let key_offset = (group_elements * 4 + 63) & !63;
        let value_offset = (key_offset + attention_size * head_width * 2 + 63) & !63;
        let probability_offset = (value_offset + attention_size * head_width * 2 + 63) & !63;
        let packed_keys = workspace.add(key_offset).cast::<u16>();
        let packed_values = workspace.add(value_offset).cast::<u16>();
        let probabilities = workspace.add(probability_offset).cast::<u16>();
        let score_mask_offset = (probability_offset + group_elements * 2 + 63) & !63;
        let score_mask = workspace.add(score_mask_offset);
        for batch_index in 0..batch {
            for token in 0..query_size {
                let token_row = batch_index * query_size + token;
                let mut has_key = false;
                for sequence in 0..attention_size {
                    if *mask.add(token_row * attention_size + sequence) != 0
                        && *gather.add(batch_index * attention_size + sequence) >= 0 {
                        has_key = true;
                        break;
                    }
                }
                if !has_key {
                    let row = output.add(token_row * query_heads * head_width);
                    for element in 0..query_heads * head_width { *row.add(element) = 0; }
                    continue;
                }
                for kv_head in 0..kv_heads {
                    for sequence in 0..attention_size {
                        let slot = *gather.add(batch_index * attention_size + sequence);
                        let enabled = *mask.add(token_row * attention_size + sequence) != 0;
                        let valid = enabled && slot >= 0;
                        for group_head in 0..head_group {
                            *score_mask.add(group_head * attention_size + sequence) = valid as u8;
                        }
                        if valid {
                            let slot = slot as usize;
                            let block = slot / block_size;
                            let in_block = slot % block_size;
                            let cache_offset = ((block * block_size + in_block) * kv_heads
                                + kv_head) * head_width;
                            for column in 0..head_width {
                                *packed_keys.add(sequence * head_width + column) =
                                    *key.add(cache_offset + column);
                                *packed_values.add(column * attention_size + sequence) =
                                    *value.add(cache_offset + column);
                            }
                        } else {
                            for column in 0..head_width {
                                *packed_keys.add(sequence * head_width + column) = 0;
                                *packed_values.add(column * attention_size + sequence) = 0;
                            }
                        }
                    }
                    let query_offset = (token_row * query_heads + kv_head * head_group) * head_width;
                    matmul_f32(query.add(query_offset), packed_keys, scores,
                        head_group, attention_size, head_width);
                    scale_f32(scores, scores, scale, group_elements);
                    // Store scaled scores at their BF16 tensor boundary.
                    divide_f32_to_bf16(scores, probabilities, 1.0, group_elements);
                    for element in 0..group_elements {
                        *scores.add(element) = bf16_read(probabilities, element);
                    }
                    for group_head in 0..head_group {
                        let row_scores = scores.add(group_head * attention_size);
                        let row_mask = score_mask.add(group_head * attention_size);
                        for sequence in 0..attention_size {
                            if *row_mask.add(sequence) == 0 {
                                *row_scores.add(sequence) = f32::NEG_INFINITY;
                            }
                        }
                        let maximum = max_values(core::slice::from_raw_parts(row_scores, attention_size));
                        if greater_f32(maximum, f32::NEG_INFINITY) {
                            subtract_f32(row_scores, row_scores, maximum, attention_size);
                        }
                    }
                    exp_values(core::slice::from_raw_parts_mut(scores, group_elements));
                    for group_head in 0..head_group {
                        let row_scores = scores.add(group_head * attention_size);
                        let row_probabilities = probabilities.add(group_head * attention_size);
                        let denominator = sum_values(core::slice::from_raw_parts(row_scores, attention_size));
                        if greater_f32(denominator, 0.0) {
                            divide_f32_to_bf16(row_scores, row_probabilities, denominator, attention_size);
                        } else {
                            for sequence in 0..attention_size {
                                *row_probabilities.add(sequence) = 0;
                            }
                        }
                    }
                    matmul_bf16(probabilities, packed_values, output.add(query_offset),
                        head_group, head_width, attention_size);
                }
            }
        }
    }
}

/// Ordered FP32 comparison.
#[inline(never)]
pub fn greater_f32(lhs: f32, rhs: f32) -> bool { lhs > rhs }

/// Write one ordered FP32 comparison result per array element.
///
/// # Safety
/// Both arrays cover `length` elements and occupy disjoint storage.
#[inline(never)]
pub unsafe fn greater_values(input: *const f32, output: *mut u8, threshold: f32, length: usize) {
    for index in 0..length {
        unsafe { *output.add(index) = (*input.add(index) > threshold) as u8; }
    }
}

/// Return the earliest strict maximum of a BF16 slice, seeded by its first value.
#[inline(never)]
pub fn first_argmax(values: &[u16]) -> usize {
    if values.is_empty() { return 0; }
    let mut maximum = f32::from_bits(u32::from(values[0]) << 16);
    let mut best = 0;
    let mut token = 1;
    while token < values.len() {
        let score = f32::from_bits(u32::from(unsafe { *values.get_unchecked(token) }) << 16);
        if score > maximum { maximum = score; best = token; }
        token += 1;
    }
    best
}

/// Public inputs: 0 logits[logits_rows, vocabulary] BF16,
/// 1 optional logit_indices[samples] i32. A zero address selects successive
/// rows by sample ordinal. Output: 2 result[samples] i32.
/// Dimensions: 3 samples, 4 vocabulary.
///
/// # Safety
/// The caller supplies live addresses with storage for the documented shapes.
#[unsafe(no_mangle)]
pub fn greedy_sample(words: *const u64) {
    unsafe {
        let logits = address::<u16>(words, 0);
        let indices = address::<i32>(words, 1);
        let output = address::<i32>(words, 2);
        let samples = word(words, 3) as usize;
        let vocabulary = word(words, 4) as usize;
        for sample in 0..samples {
            let selected = if indices.is_null() { sample } else { *indices.add(sample) as usize };
            let row = selected * vocabulary;
            let best = first_argmax(core::slice::from_raw_parts(logits.add(row), vocabulary));
            *output.add(sample) = best as i32;
        }
    }
}
