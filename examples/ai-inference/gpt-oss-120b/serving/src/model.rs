//! Portable batched decoder stages over caller-owned encoded tensors.

use wasm_direct_core::math::{elementary::{exp, ln, sqrt}, quantized::scale_by_power_of_two};

unsafe fn word(words: *const u64, index: usize) -> u64 { unsafe { *words.add(index) } }
unsafe fn address<T>(words: *const u64, index: usize) -> *mut T {
    unsafe { word(words, index) as usize as *mut T }
}
unsafe fn read(input: *const u16, index: usize) -> f32 {
    unsafe { f32::from_bits(u32::from(*input.add(index)) << 16) }
}
fn round(value: f32) -> u16 {
    let bits = value.to_bits();
    if value.is_nan() { return ((bits >> 16) as u16) | 0x40; }
    ((bits.wrapping_add(0x7fff + ((bits >> 16) & 1))) >> 16) as u16
}
unsafe fn write(output: *mut u16, index: usize, value: f32) {
    unsafe { *output.add(index) = round(value); }
}

unsafe fn normalize(input: *const u16, gamma: *const u16,
    output: *mut u16, width: usize, epsilon: f32) {
    unsafe {
        let mut sum = 0.0;
        for column in 0..width { let x = read(input, column); sum += x * x; }
        let inverse = 1.0 / sqrt(sum / width as f32 + epsilon);
        for column in 0..width {
            write(output, column, read(input, column) * inverse * read(gamma, column));
        }
    }
}
unsafe fn projection(input: *const u16, weights: *const u16,
    bias: *const u16, output: *mut u16, rows: usize, columns: usize) {
    unsafe {
        for row in 0..rows {
            let mut sum = 0.0;
            for column in 0..columns {
                sum += read(input, column) * read(weights, row * columns + column);
            }
            write(output, row, sum + if bias.is_null() { 0.0 } else { read(bias, row) });
        }
    }
}
unsafe fn rotate(input: *mut u16, coefficients: *const u16,
    position: usize, heads: usize, width: usize) {
    unsafe {
        let half = width / 2;
        for head in 0..heads {
            for column in 0..half {
                let row = head * width;
                let x = read(input, row + column);
                let y = read(input, row + half + column);
                let at = (position * half + column) * 4;
                write(input, row + column,
                    x * read(coefficients, at) + y * read(coefficients, at + 1));
                write(input, row + half + column,
                    x * read(coefficients, at + 2) + y * read(coefficients, at + 3));
            }
        }
    }
}
unsafe fn pre_attention(hidden: *const u16, gamma: *const u16,
    q_weight: *const u16, q_bias: *const u16, k_weight: *const u16,
    k_bias: *const u16, v_weight: *const u16, v_bias: *const u16,
    rope: *const u16, positions: *const i32, scatter: *const i32,
    k_cache: *mut u16, v_cache: *mut u16, query: *mut u16,
    scratch: *mut u16, tokens: usize, hidden_width: usize,
    query_heads: usize, kv_heads: usize, head_width: usize, epsilon: f32) {
    unsafe {
        let kv_width = kv_heads * head_width;
        let key = scratch.add(hidden_width);
        let value = key.add(kv_width);
        for token in 0..tokens {
            normalize(hidden.add(token * hidden_width), gamma, scratch, hidden_width, epsilon);
            let output = query.add(token * query_heads * head_width);
            projection(scratch, q_weight, q_bias, output, query_heads * head_width, hidden_width);
            projection(scratch, k_weight, k_bias, key, kv_width, hidden_width);
            projection(scratch, v_weight, v_bias, value, kv_width, hidden_width);
            let position = *positions.add(token) as usize;
            rotate(output, rope, position, query_heads, head_width);
            rotate(key, rope, position, kv_heads, head_width);
            let cache_row = *scatter.add(token);
            if cache_row >= 0 {
                core::ptr::copy_nonoverlapping(key, k_cache.add(cache_row as usize * kv_width), kv_width);
                core::ptr::copy_nonoverlapping(value, v_cache.add(cache_row as usize * kv_width), kv_width);
            }
        }
    }
}

/// Words 0..13 are public inputs, 14/15 query/hidden outputs, 16 scratch.
/// Words 17..22 are tokens, hidden, query heads, KV heads, head width, epsilon.
#[unsafe(no_mangle)]
pub fn gpt_first_tokenwise(words: *const u64) {
    unsafe {
        let tokens = word(words, 17) as usize;
        let hidden_width = word(words, 18) as usize;
        let embedding = address::<u16>(words, 0);
        let ids = address::<i32>(words, 1);
        let hidden = address::<u16>(words, 15);
        for token in 0..tokens {
            core::ptr::copy_nonoverlapping(embedding.add(*ids.add(token) as usize * hidden_width),
                hidden.add(token * hidden_width), hidden_width);
        }
        pre_attention(hidden, address(words, 13), address(words, 2), address(words, 3),
            address(words, 4), address(words, 5), address(words, 6), address(words, 7),
            address(words, 8), address(words, 9), address(words, 10), address(words, 11),
            address(words, 12), address(words, 14), address(words, 16), tokens,
            hidden_width, word(words, 19) as usize, word(words, 20) as usize,
            word(words, 21) as usize, f32::from_bits(word(words, 22) as u32));
    }
}

unsafe fn micro_weight(blocks: *const u8, scales: *const u8,
    index: usize, block_elements: usize) -> f32 {
    unsafe {
        let byte = *blocks.add(index / 2);
        let code = if index & 1 == 0 { byte & 15 } else { byte >> 4 };
        let magnitude = match code & 7 {
            0 => 0.0, 1 => 0.5, 2 => 1.0, 3 => 1.5,
            4 => 2.0, 5 => 3.0, 6 => 4.0, _ => 6.0,
        };
        scale_by_power_of_two(if code & 8 == 0 { magnitude } else { -magnitude },
            i32::from(*scales.add(index / block_elements)) - 127)
    }
}
unsafe fn expert_projection(input: *const u16, blocks: *const u8,
    scales: *const u8, bias: *const u16, output: *mut f32,
    expert: usize, rows: usize, columns: usize, block_elements: usize) {
    unsafe {
        let matrix = expert * rows * columns;
        for row in 0..rows {
            let mut sum = 0.0;
            for column in 0..columns {
                sum += read(input, column)
                    * micro_weight(blocks, scales, matrix + row * columns + column, block_elements);
            }
            *output.add(row) = sum + read(bias, expert * rows + row);
        }
    }
}
unsafe fn post_attention(words: *const u64, hidden: *mut u16, scratch: *mut u8,
    tokens: usize, hidden_width: usize, intermediate: usize, query_width: usize,
    experts: usize, active: usize, epsilon: f32, alpha: f32, limit: f32,
    block_elements: usize) {
    unsafe {
        let residual = scratch.cast::<u16>();
        let normalized = residual.add(hidden_width);
        let cursor = normalized.add(hidden_width) as usize;
        let scores = ((cursor + 3) & !3) as *mut f32;
        let up = scores.add(experts);
        let gate = up.add(intermediate);
        let activated = gate.add(intermediate).cast::<u16>();
        let cursor = activated.add(intermediate) as usize;
        let produced = ((cursor + 3) & !3) as *mut f32;
        let total = produced.add(hidden_width);
        let cursor = total.add(hidden_width) as usize;
        let selected = ((cursor + 7) & !7) as *mut usize;
        let selected_scores = selected.add(active).cast::<f32>();
        for token in 0..tokens {
            projection(address::<u16>(words, 0).add(token * query_width),
                address(words, 2), address(words, 3), residual, hidden_width, query_width);
            for column in 0..hidden_width {
                write(residual, column, read(residual, column)
                    + read(address::<u16>(words, 1), token * hidden_width + column));
            }
            normalize(residual, address(words, 4), normalized, hidden_width, epsilon);
            for expert in 0..experts {
                let mut score = 0.0;
                for column in 0..hidden_width {
                    score += read(normalized, column)
                        * read(address(words, 5), expert * hidden_width + column);
                }
                *scores.add(expert) = score + read(address(words, 6), expert);
            }
            for choice in 0..active {
                let mut best = usize::MAX;
                for expert in 0..experts {
                    let mut chosen = false;
                    for previous in 0..choice { chosen |= *selected.add(previous) == expert; }
                    if !chosen && (best == usize::MAX || *scores.add(expert) > *scores.add(best)) {
                        best = expert;
                    }
                }
                *selected.add(choice) = best;
            }
            let peak = *scores.add(*selected);
            let mut denominator = 0.0;
            for choice in 0..active {
                let value = exp(*scores.add(*selected.add(choice)) - peak);
                *selected_scores.add(choice) = value;
                denominator += value;
            }
            for column in 0..hidden_width { *total.add(column) = 0.0; }
            for choice in 0..active {
                let expert = *selected.add(choice);
                let probability = *selected_scores.add(choice) / denominator;
                expert_projection(normalized, address(words, 7), address(words, 8),
                    address(words, 9), up, expert, intermediate, hidden_width, block_elements);
                expert_projection(normalized, address(words, 10), address(words, 11),
                    address(words, 12), gate, expert, intermediate, hidden_width, block_elements);
                for column in 0..intermediate {
                    let g = (*gate.add(column)).min(limit);
                    let u = (*up.add(column)).clamp(-limit, limit);
                    write(activated, column, (g / (1.0 + exp(-alpha * g))) * (u + 1.0));
                }
                expert_projection(activated, address(words, 13), address(words, 14),
                    address(words, 15), produced, expert, hidden_width, intermediate, block_elements);
                for column in 0..hidden_width {
                    *total.add(column) += *produced.add(column) * probability;
                }
            }
            for column in 0..hidden_width {
                write(hidden, token * hidden_width + column,
                    read(residual, column) + *total.add(column));
            }
        }
    }
}

/// Words 0..27 inputs, 28/29 query/hidden, 30 MoE scratch, 31 QKV scratch.
/// Words 32..43: T,H,I,Qheads,KVheads,D,E,active,epsilon,alpha,limit,block size.
#[unsafe(no_mangle)]
pub fn gpt_mid_tokenwise_moe(words: *const u64) {
    unsafe {
        let tokens = word(words, 32) as usize;
        let hidden_width = word(words, 33) as usize;
        let query_heads = word(words, 35) as usize;
        let head_width = word(words, 37) as usize;
        let epsilon = f32::from_bits(word(words, 40) as u32);
        let hidden = address(words, 29);
        post_attention(words, hidden, address(words, 30), tokens, hidden_width,
            word(words, 34) as usize, query_heads * head_width, word(words, 38) as usize,
            word(words, 39) as usize, epsilon, f32::from_bits(word(words, 41) as u32),
            f32::from_bits(word(words, 42) as u32), word(words, 43) as usize);
        pre_attention(hidden, address(words, 27), address(words, 16), address(words, 17),
            address(words, 18), address(words, 19), address(words, 20), address(words, 21),
            address(words, 22), address(words, 23), address(words, 24), address(words, 25),
            address(words, 26), address(words, 28), address(words, 31), tokens, hidden_width,
            query_heads, word(words, 36) as usize, head_width, epsilon);
    }
}

/// Words 0..17 inputs,18 logits,19 hidden scratch,20 MoE scratch,21 norm scratch.
/// Words 22..32: T,H,I,Qwidth,E,active,vocabulary,epsilon,alpha,limit,block size.
#[unsafe(no_mangle)]
pub fn gpt_last_tokenwise_moe(words: *const u64) {
    unsafe {
        let tokens = word(words, 22) as usize;
        let hidden_width = word(words, 23) as usize;
        let epsilon = f32::from_bits(word(words, 29) as u32);
        let hidden = address(words, 19);
        let normalized = address(words, 21);
        let vocabulary = word(words, 28) as usize;
        post_attention(words, hidden, address(words, 20), tokens, hidden_width,
            word(words, 24) as usize, word(words, 25) as usize, word(words, 26) as usize,
            word(words, 27) as usize, epsilon, f32::from_bits(word(words, 30) as u32),
            f32::from_bits(word(words, 31) as u32), word(words, 32) as usize);
        for token in 0..tokens {
            normalize(hidden.add(token * hidden_width), address(words, 16), normalized,
                hidden_width, epsilon);
            projection(normalized, address(words, 17), core::ptr::null(),
                address::<u16>(words, 18).add(token * vocabulary), vocabulary, hidden_width);
        }
    }
}

/// Words0..5 inputs,6 weighted V,7 score scratch.
/// Words8..14: queries,A,Qheads,KVheads,D,queries per sequence,scale bits.
#[unsafe(no_mangle)]
pub fn gpt_attention(words: *const u64) {
    unsafe {
        let queries = word(words, 8) as usize;
        let attention = word(words, 9) as usize;
        let heads = word(words, 10) as usize;
        let kv_heads = word(words, 11) as usize;
        let width = word(words, 12) as usize;
        let per_sequence = word(words, 13) as usize;
        let scale = f32::from_bits(word(words, 14) as u32);
        let scores = address::<f32>(words, 7);
        let indices = address::<i32>(words, 1);
        for row in 0..queries {
            let sequence = row / per_sequence;
            for head in 0..heads {
                let kv_head = head / (heads / kv_heads);
                let sink = read(address(words, 5), head);
                let mut peak = sink;
                for at in 0..attention {
                    let cache = *indices.add(sequence * attention + at);
                    let valid = *address::<u8>(words, 4).add(row * attention + at) != 0 && cache >= 0;
                    let mut score = 0.0;
                    if valid {
                        for column in 0..width {
                            score += read(address(words, 0), (row * heads + head) * width + column)
                                * read(address(words, 2), (cache as usize * kv_heads + kv_head) * width + column);
                        }
                        score = f32::from_bits(u32::from(round(score * scale)) << 16);
                    } else { score = f32::from_bits(0xff7f0000); }
                    *scores.add(at) = score;
                    peak = peak.max(score);
                }
                let mut denominator = exp(sink - peak);
                for at in 0..attention {
                    let probability = exp(*scores.add(at) - peak);
                    *scores.add(at) = probability;
                    denominator += probability;
                }
                for at in 0..attention {
                    *scores.add(at) = f32::from_bits(u32::from(round(*scores.add(at) / denominator)) << 16);
                }
                for column in 0..width {
                    let mut output = 0.0;
                    for at in 0..attention {
                        let cache = *indices.add(sequence * attention + at);
                        if cache >= 0 {
                            output += *scores.add(at)
                                * read(address(words, 3), (cache as usize * kv_heads + kv_head) * width + column);
                        }
                    }
                    write(address(words, 6), (row * heads + head) * width + column, output);
                }
            }
        }
    }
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
    let left = if left.to_bits() & 0x7f80_0000 == 0 {
        f32::from_bits(left.to_bits() & 0x8000_0000)
    } else { left };
    let right = if right.to_bits() & 0x7f80_0000 == 0 {
        f32::from_bits(right.to_bits() & 0x8000_0000)
    } else { right };
    let value = left + right;
    if value.is_nan() { f32::from_bits(0x7fc0_0000) }
    else if value.to_bits() & 0x7f80_0000 == 0 {
        f32::from_bits(value.to_bits() & 0x8000_0000)
    } else { value }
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

/// Words0..9 inputs,10 token IDs,11 log probabilities,12 FP32 score scratch,
/// 13 integer-key scratch,14 samples,15 vocabulary,16 EOS identifier.
#[unsafe(no_mangle)]
pub fn gpt_random_sample(words: *const u64) {
    unsafe {
        let samples = word(words, 14) as usize;
        let vocabulary = word(words, 15) as usize;
        let eos = word(words, 16) as usize;
        let scores = address::<f32>(words, 12);
        let keys = address::<usize>(words, 13);
        let minimum_temperature = f32::from_bits(0x2edbe6ff);
        let block = 800;
        let padded_vocabulary = vocabulary.div_ceil(block).next_power_of_two() * block;
        for sample in 0..samples {
            let probabilities = address::<f32>(words, 11).add(sample * vocabulary);
            let masses = probabilities.cast::<i32>();
            let row = *address::<i32>(words, 1).add(sample) as usize;
            let temperature = *address::<f32>(words, 6).add(sample);
            let divisor = if temperature > minimum_temperature {
                temperature
            } else {
                minimum_temperature
            };
            for token in 0..vocabulary {
                let allowed = *address::<u8>(words, 4).add(sample * vocabulary + token) != 0;
                let blocked_eos = token == eos && *address::<i32>(words, 5).add(sample) != 0;
                let score = if allowed && !blocked_eos {
                    read(address(words, 0), row * vocabulary + token)
                        + read(address(words, 3), sample * vocabulary + token)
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
                *probabilities.add(token) = if probability == 0.0 { f32::NEG_INFINITY } else { ln(probability) };
            }
            *address::<i32>(words, 10).add(sample) = selected as i32;
        }
    }
}

/// Select the earliest strict maximum, seeded by the first BF16 value.
#[inline(never)]
pub fn gpt_first_argmax(values: &[u16]) -> usize {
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

/// Words: 0 BF16 logits, 1 optional i32 row indices, 2 i32 output,
/// 3 samples, 4 vocabulary. A zero indices address selects successive rows.
#[unsafe(no_mangle)]
pub fn gpt_greedy_sample(words: *const u64) {
    unsafe {
        let logits = address::<u16>(words, 0);
        let indices = address::<i32>(words, 1);
        let output = address::<i32>(words, 2);
        let samples = word(words, 3) as usize;
        let vocabulary = word(words, 4) as usize;
        for sample in 0..samples {
            let selected = if indices.is_null() { sample } else { *indices.add(sample) as usize };
            let row = selected * vocabulary;
            let best = gpt_first_argmax(core::slice::from_raw_parts(logits.add(row), vocabulary));
            *output.add(sample) = best as i32;
        }
    }
}
