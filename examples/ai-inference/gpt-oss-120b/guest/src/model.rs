//! GPT-OSS decoder in the structure of its reference, `transformers`'
//! `modeling_gpt_oss` (`GptOssForCausalLM`: eager attention with learned
//! sinks and alternating sliding windows, YaRN rotary embedding, the top-k
//! router and the eager expert loop): one `wasm_direct_core::math::op` call
//! per reference operator, in the reference order and dtypes. Expert weights
//! stay in their published MXFP4 encoding; every product reads them through
//! their block scales, the values the reference dequantises to. The geometry
//! comes from the checkpoint's `config.json`.

use alloc::{collections::BTreeMap, string::String, vec::Vec};
use wasm_direct_core::math::{
    kernel::{code, ln64},
    op::{self, Tensor, View},
};
use wasm_direct_service_ai_inference_protocol::{
    response::Finish, sampling::Sample,
};

use crate::{config::Config, harmony::Harmony, tokenizer::OfficialTokenizer};

/// The gate scale of `GptOssExperts`.
const ALPHA: f64 = 1.702;
/// The smallest finite bfloat16, the additive mask of a refused position.
const MASKED: f64 = -3.3895313892515355e38;

/// One published tensor in resident memory: its view.
pub type Tensors = BTreeMap<String, View>;

fn parameter(tensors: &Tensors, name: &str) -> Option<View> {
    tensors.get(name).copied()
}

/// `nn.Linear`: `x @ weightᵀ + bias`.
struct Linear {
    weight: View,
    bias: Option<View>,
}

impl Linear {
    fn bind(tensors: &Tensors, name: &str, bias: bool) -> Option<Self> {
        let bias = if bias {
            Some(parameter(tensors, &alloc::format!("{name}.bias"))?)
        } else {
            None
        };
        Some(Self {
            weight: parameter(tensors, &alloc::format!("{name}.weight"))?,
            bias,
        })
    }

    fn forward(&self, x: View) -> Option<Tensor> {
        let mut shape = x.sizes().to_vec();
        *shape.last_mut()? = self.weight.extents[0];
        let mut y = Tensor::empty(code::BF16, &shape);
        op::linear(y.out(), x, self.weight, self.bias).ok()?;
        Some(y)
    }
}

/// `GptOssRMSNorm`: the weight is kept in binary32 and multiplies before the
/// cast back.
struct RmsNorm {
    weight: View,
    variance_epsilon: f64,
}

impl RmsNorm {
    fn forward(&self, hidden_states: View) -> Option<Tensor> {
        let shape = hidden_states.sizes();
        let last = shape.len() - 1;
        let mut kept = shape.to_vec();
        kept[last] = 1;
        // hidden_states = hidden_states.to(torch.float32)
        let mut hidden = Tensor::empty(code::F32, shape);
        op::copy(hidden.out(), hidden_states).ok()?;
        // variance = hidden_states.pow(2).mean(-1, keepdim=True)
        let mut squared = Tensor::empty(code::F32, shape);
        op::pow_scalar(squared.out(), hidden.view(), 2.0).ok()?;
        let mut variance = Tensor::empty(code::F32, &kept);
        op::mean(variance.out(), squared.view(), &[last], true).ok()?;
        // hidden_states = hidden_states * torch.rsqrt(variance +
        // self.variance_epsilon)
        let mut shifted = Tensor::empty(code::F32, &kept);
        op::add_scalar(
            shifted.out(),
            variance.view(),
            self.variance_epsilon,
            1.0,
        )
        .ok()?;
        let mut inverse = Tensor::empty(code::F32, &kept);
        op::rsqrt(inverse.out(), shifted.view()).ok()?;
        let mut scaled = Tensor::empty(code::F32, shape);
        op::mul(scaled.out(), hidden.view(), inverse.view()).ok()?;
        // return (self.weight * hidden_states).to(input_dtype)
        let mut weighted = Tensor::empty(code::F32, shape);
        op::mul(weighted.out(), self.weight, scaled.view()).ok()?;
        let mut out = Tensor::empty(code::BF16, shape);
        op::copy(out.out(), weighted.view()).ok()?;
        Some(out)
    }
}

/// `GptOssRotaryEmbedding` with the YaRN frequencies of
/// `_compute_yarn_parameters`.
struct RotaryEmbedding {
    inv_freq: Tensor,
    attention_scaling: f64,
}

impl RotaryEmbedding {
    fn new(config: &Config) -> Option<Self> {
        let dim = config.head_dim;
        let half = dim / 2;
        let base = config.rope_theta;
        let factor = config.rope_factor;
        // pos_freqs = base ** (torch.arange(0, dim, 2).to(dtype=torch.float) /
        // dim)
        let mut steps = Tensor::empty(code::I64, &[half]);
        op::arange(steps.out(), 0.0, 2.0).ok()?;
        let mut exponents = Tensor::empty(code::F32, &[half]);
        op::copy(exponents.out(), steps.view()).ok()?;
        let mut scaled = Tensor::empty(code::F32, &[half]);
        op::div_scalar(scaled.out(), exponents.view(), dim as f64).ok()?;
        let mut bases = Tensor::empty(code::F32, &[half]);
        op::full(bases.out(), base).ok()?;
        let mut pos_freqs = Tensor::empty(code::F32, &[half]);
        op::pow(pos_freqs.out(), bases.view(), scaled.view()).ok()?;
        // inv_freq_extrapolation = 1.0 / pos_freqs
        let mut reciprocal = Tensor::empty(code::F32, &[half]);
        op::reciprocal(reciprocal.out(), pos_freqs.view()).ok()?;
        let mut extrapolation = Tensor::empty(code::F32, &[half]);
        op::mul_scalar(extrapolation.out(), reciprocal.view(), 1.0).ok()?;
        // inv_freq_interpolation = 1.0 / (factor * pos_freqs)
        let mut stretched = Tensor::empty(code::F32, &[half]);
        op::mul_scalar(stretched.out(), pos_freqs.view(), factor).ok()?;
        let mut reciprocal = Tensor::empty(code::F32, &[half]);
        op::reciprocal(reciprocal.out(), stretched.view()).ok()?;
        let mut interpolation = Tensor::empty(code::F32, &[half]);
        op::mul_scalar(interpolation.out(), reciprocal.view(), 1.0).ok()?;
        // low, high = find_correction_range(beta_fast, beta_slow, dim, base,
        // original_max_position_embeddings, truncate)
        let correction = |rotations: f64| {
            (dim as f64
                * ln64(
                    config.rope_original_max_position_embeddings
                        / (rotations * 2.0 * core::f64::consts::PI),
                ))
                / (2.0 * ln64(base))
        };
        let (mut low, mut high) = (
            correction(config.rope_beta_fast),
            correction(config.rope_beta_slow),
        );
        if config.rope_truncate {
            low = core::f64::math::floor(low);
            high = core::f64::math::ceil(high);
        }
        let low = low.max(0.0);
        let mut high = high.min((dim - 1) as f64);
        // linear_ramp_factor(low, high, dim // 2)
        if low == high {
            high += 0.001;
        }
        let mut positions = Tensor::empty(code::F32, &[half]);
        op::arange(positions.out(), 0.0, 1.0).ok()?;
        let mut shifted = Tensor::empty(code::F32, &[half]);
        op::sub_scalar(shifted.out(), positions.view(), low, 1.0).ok()?;
        let mut linear = Tensor::empty(code::F32, &[half]);
        op::div_scalar(linear.out(), shifted.view(), high - low).ok()?;
        let mut ramp = Tensor::empty(code::F32, &[half]);
        op::clamp(ramp.out(), linear.view(), Some(0.0), Some(1.0)).ok()?;
        // inv_freq_extrapolation_factor = 1 - ramp
        let mut extrapolation_factor = Tensor::empty(code::F32, &[half]);
        op::rsub_scalar(extrapolation_factor.out(), ramp.view(), 1.0, 1.0)
            .ok()?;
        // inv_freq = interpolation * (1 - extrapolation_factor) + extrapolation
        // * extrapolation_factor
        let mut complement = Tensor::empty(code::F32, &[half]);
        op::rsub_scalar(
            complement.out(),
            extrapolation_factor.view(),
            1.0,
            1.0,
        )
        .ok()?;
        let mut first = Tensor::empty(code::F32, &[half]);
        op::mul(first.out(), interpolation.view(), complement.view()).ok()?;
        let mut second = Tensor::empty(code::F32, &[half]);
        op::mul(
            second.out(),
            extrapolation.view(),
            extrapolation_factor.view(),
        )
        .ok()?;
        let mut inv_freq = Tensor::empty(code::F32, &[half]);
        op::add(inv_freq.out(), first.view(), second.view(), 1.0).ok()?;
        // attention_factor = get_mscale(factor) = 0.1 * log(factor) + 1.0
        let attention_scaling = if factor <= 1.0 {
            1.0
        } else {
            0.1 * ln64(factor) + 1.0
        };
        Some(Self {
            inv_freq,
            attention_scaling,
        })
    }

    /// The cosine and sine of every position, `[1, positions, head_dim / 2]`.
    fn forward(&self, position_ids: View) -> Option<(Tensor, Tensor)> {
        let half = self.inv_freq.sizes()[0];
        let positions = position_ids.extents[1];
        // inv_freq[None, :, None].float().expand(position_ids.shape[0], -1, 1)
        let inv_freq_expanded = self.inv_freq.view().view(&[1, half, 1]);
        // position_ids[:, None, :].float()
        let mut position_ids_expanded =
            Tensor::empty(code::F32, &[1, 1, positions]);
        op::copy(position_ids_expanded.out(), position_ids.unsqueeze(1))
            .ok()?;
        // freqs = (inv_freq_expanded.float() @
        // position_ids_expanded.float()).transpose(1, 2); emb = freqs
        let mut product = Tensor::empty(code::F32, &[1, half, positions]);
        op::matmul(
            product.out(),
            inv_freq_expanded,
            position_ids_expanded.view(),
        )
        .ok()?;
        let emb = product.view().transpose(1, 2);
        let shape = [1, positions, half];
        // cos = emb.cos() * self.attention_scaling; sin = emb.sin() *
        // self.attention_scaling
        let mut cosine = Tensor::empty(code::F32, &shape);
        op::cos(cosine.out(), emb).ok()?;
        let mut cos = Tensor::empty(code::F32, &shape);
        op::mul_scalar(cos.out(), cosine.view(), self.attention_scaling)
            .ok()?;
        let mut sine = Tensor::empty(code::F32, &shape);
        op::sin(sine.out(), emb).ok()?;
        let mut sin = Tensor::empty(code::F32, &shape);
        op::mul_scalar(sin.out(), sine.view(), self.attention_scaling).ok()?;
        // cos.to(x.dtype), sin.to(x.dtype)
        let mut cos_narrow = Tensor::empty(code::BF16, &shape);
        op::copy(cos_narrow.out(), cos.view()).ok()?;
        let mut sin_narrow = Tensor::empty(code::BF16, &shape);
        op::copy(sin_narrow.out(), sin.view()).ok()?;
        Some((cos_narrow, sin_narrow))
    }
}

/// `_apply_rotary_emb` with `cos` and `sin` unsqueezed at the head axis:
/// `cat(first * cos - second * sin, second * cos + first * sin)`.
fn apply_rotary_emb(x: View, cos: View, sin: View) -> Option<Tensor> {
    let shape = x.sizes();
    let width = shape[3];
    let cos = cos.unsqueeze(1);
    let sin = sin.unsqueeze(1);
    // first_half, second_half = torch.chunk(x, 2, dim=-1)
    let first_half = x.slice(3, 0, width / 2, 1);
    let second_half = x.slice(3, width / 2, width, 1);
    let half = first_half.sizes();
    let product = |a: View, b: View| -> Option<Tensor> {
        let mut out = Tensor::empty(code::BF16, half);
        op::mul(out.out(), a, b).ok()?;
        Some(out)
    };
    // first_ = first_half * cos - second_half * sin
    let (a, b) = (product(first_half, cos)?, product(second_half, sin)?);
    let mut first = Tensor::empty(code::BF16, half);
    op::sub(first.out(), a.view(), b.view(), 1.0).ok()?;
    // second_ = second_half * cos + first_half * sin
    let (a, b) = (product(second_half, cos)?, product(first_half, sin)?);
    let mut second = Tensor::empty(code::BF16, half);
    op::add(second.out(), a.view(), b.view(), 1.0).ok()?;
    let mut out = Tensor::empty(code::BF16, shape);
    op::cat(out.out(), &[first.view(), second.view()], 3).ok()?;
    Some(out)
}

/// `repeat_kv`: every key and value head `groups` times, materialised.
fn repeat_kv(hidden_states: View, groups: usize) -> Option<Tensor> {
    let [batch, heads, positions, width] = [
        hidden_states.extents[0],
        hidden_states.extents[1],
        hidden_states.extents[2],
        hidden_states.extents[3],
    ];
    let expanded = hidden_states
        .unsqueeze(2)
        .expand(&[batch, heads, groups, positions, width]);
    let mut out =
        Tensor::empty(code::BF16, &[batch, heads, groups, positions, width]);
    op::copy(out.out(), expanded).ok()?;
    Some(out)
}

/// The key and value cache of one layer: `[1, key_value_heads, capacity,
/// head_dim]` each.
struct Cache {
    keys: Tensor,
    values: Tensor,
}

/// `GptOssAttention` with `eager_attention_forward`.
struct Attention {
    q_proj: Linear,
    k_proj: Linear,
    v_proj: Linear,
    o_proj: Linear,
    sinks: View,
    heads: usize,
    key_value_heads: usize,
    head_dim: usize,
    scaling: f64,
}

impl Attention {
    fn forward(
        &self,
        hidden_states: View,
        cos: View,
        sin: View,
        mask: View,
        cache: &mut Cache,
        cache_position: View,
        end: usize,
    ) -> Option<Tensor> {
        let positions = hidden_states.extents[1];
        let (heads, width) = (self.heads, self.head_dim);
        // query_states =
        // self.q_proj(hidden_states).view(hidden_shape).transpose(1, 2)
        let query = self.q_proj.forward(hidden_states)?;
        let key = self.k_proj.forward(hidden_states)?;
        let value = self.v_proj.forward(hidden_states)?;
        let query_states = query
            .view()
            .view(&[1, positions, heads, width])
            .transpose(1, 2);
        let key_states = key
            .view()
            .view(&[1, positions, self.key_value_heads, width])
            .transpose(1, 2);
        let value_states = value
            .view()
            .view(&[1, positions, self.key_value_heads, width])
            .transpose(1, 2);
        // query_states, key_states = apply_rotary_pos_emb(query_states,
        // key_states, cos, sin)
        let query_embedded = apply_rotary_emb(query_states, cos, sin)?;
        let key_embedded = apply_rotary_emb(key_states, cos, sin)?;
        // key_states, value_states = past_key_values.update(key_states,
        // value_states, self.layer_idx)
        op::index_copy(
            cache.keys.out(),
            2,
            cache_position,
            key_embedded.view(),
        )
        .ok()?;
        op::index_copy(cache.values.out(), 2, cache_position, value_states)
            .ok()?;
        let keys = cache.keys.view().slice(2, 0, end, 1);
        let values = cache.values.view().slice(2, 0, end, 1);
        // key_states = repeat_kv(key, module.num_key_value_groups)
        let groups = heads / self.key_value_heads;
        let repeated_keys = repeat_kv(keys, groups)?;
        let repeated_values = repeat_kv(values, groups)?;
        let key_states = repeated_keys.view().view(&[1, heads, end, width]);
        let value_states = repeated_values.view().view(&[1, heads, end, width]);
        // attn_weights = torch.matmul(query, key_states.transpose(2, 3)) *
        // scaling
        let mut scores = Tensor::empty(code::BF16, &[1, heads, positions, end]);
        op::matmul(
            scores.out(),
            query_embedded.view(),
            key_states.transpose(2, 3),
        )
        .ok()?;
        let mut scaled = Tensor::empty(code::BF16, &[1, heads, positions, end]);
        op::mul_scalar(scaled.out(), scores.view(), self.scaling).ok()?;
        // attn_weights = attn_weights + attention_mask
        let mut masked = Tensor::empty(code::BF16, &[1, heads, positions, end]);
        op::add(masked.out(), scaled.view(), mask, 1.0).ok()?;
        // sinks = module.sinks.reshape(1, -1, 1, 1).expand(query.shape[0], -1,
        // query.shape[-2], -1)
        let sinks = self
            .sinks
            .view(&[1, heads, 1, 1])
            .expand(&[1, heads, positions, 1]);
        // combined_logits = torch.cat([attn_weights, sinks], dim=-1)
        let mut combined =
            Tensor::empty(code::BF16, &[1, heads, positions, end + 1]);
        op::cat(combined.out(), &[masked.view(), sinks], 3).ok()?;
        // combined_logits = combined_logits - combined_logits.max(dim=-1,
        // keepdim=True).values
        let mut maxima = Tensor::empty(code::BF16, &[1, heads, positions, 1]);
        let mut arguments = Tensor::empty(code::I64, &[1, heads, positions, 1]);
        op::max_dim(maxima.out(), arguments.out(), combined.view(), 3, true)
            .ok()?;
        let mut centred =
            Tensor::empty(code::BF16, &[1, heads, positions, end + 1]);
        op::sub(centred.out(), combined.view(), maxima.view(), 1.0).ok()?;
        // probs = F.softmax(combined_logits, dim=-1,
        // dtype=combined_logits.dtype); scores = probs[..., :-1]
        let mut probs =
            Tensor::empty(code::BF16, &[1, heads, positions, end + 1]);
        op::softmax(probs.out(), centred.view(), 3, false).ok()?;
        let weights = probs.view().slice(3, 0, end, 1);
        // attn_output = torch.matmul(attn_weights, value_states)
        let mut attended =
            Tensor::empty(code::BF16, &[1, heads, positions, width]);
        op::matmul(attended.out(), weights, value_states).ok()?;
        // attn_output = attn_output.transpose(1, 2).contiguous();
        // .reshape(*input_shape, -1)
        let mut transposed =
            Tensor::empty(code::BF16, &[1, positions, heads, width]);
        op::copy(transposed.out(), attended.view().transpose(1, 2)).ok()?;
        self.o_proj.forward(transposed.view().view(&[
            1,
            positions,
            heads * width,
        ]))
    }
}

/// One expert weight of the published checkpoint: E2M1 codes with their E8M0
/// block exponents, `[experts, out, in]` and `[experts, out, in / 32]`.
struct Packed {
    blocks: View,
    scales: View,
}

impl Packed {
    fn bind(tensors: &Tensors, name: &str) -> Option<Self> {
        let blocks = parameter(tensors, &alloc::format!("{name}_blocks"))?;
        let scales = parameter(tensors, &alloc::format!("{name}_scales"))?;
        let [experts, rows, groups] =
            [blocks.extents[0], blocks.extents[1], blocks.extents[2]];
        let width = groups * blocks.extents[3] * 2;
        Some(Self {
            blocks: View::dense(
                blocks.address,
                code::E2M1,
                &[experts, rows, width],
            ),
            scales: View::dense(
                scales.address,
                code::E8M0,
                &[experts, rows, groups],
            ),
        })
    }

    /// The reference parameter of one expert, `[in, out]`: the dequantised
    /// matrix `GptOssExperts` holds, transposed from the published layout.
    fn expert(&self, index: usize) -> (View, View) {
        (
            self.blocks.select(0, index).transpose(0, 1),
            self.scales.select(0, index).transpose(0, 1),
        )
    }
}

/// `GptOssTopKRouter` and `GptOssExperts` (`GptOssMLP`).
struct Mlp {
    router: Linear,
    top_k: usize,
    experts: usize,
    gate_up_proj: Packed,
    gate_up_proj_bias: View,
    down_proj: Packed,
    down_proj_bias: View,
    limit: f64,
}

impl Mlp {
    fn forward(&self, hidden_states: View) -> Option<Tensor> {
        let [batch, sequence, hidden] = [
            hidden_states.extents[0],
            hidden_states.extents[1],
            hidden_states.extents[2],
        ];
        let tokens = batch * sequence;
        // hidden_states = hidden_states.reshape(-1, hidden_dim)
        let hidden_states = hidden_states.view(&[tokens, hidden]);
        // router_logits = F.linear(hidden_states, self.weight, self.bias)
        let router_logits = self.router.forward(hidden_states)?;
        // router_top_value, router_indices = torch.topk(router_logits,
        // self.top_k, dim=-1)
        let mut top_value = Tensor::empty(code::BF16, &[tokens, self.top_k]);
        let mut router_indices =
            Tensor::empty(code::I64, &[tokens, self.top_k]);
        op::topk(
            top_value.out(),
            router_indices.out(),
            router_logits.view(),
            self.top_k,
            1,
            true,
        )
        .ok()?;
        // router_scores = torch.nn.functional.softmax(router_top_value, dim=1,
        // dtype=router_top_value.dtype)
        let mut routing_weights =
            Tensor::empty(code::BF16, &[tokens, self.top_k]);
        op::softmax(routing_weights.out(), top_value.view(), 1, false).ok()?;
        // GptOssExperts.forward: next_states = torch.zeros_like(hidden_states)
        let mut next_states = Tensor::empty(code::BF16, &[tokens, hidden]);
        op::full(next_states.out(), 0.0).ok()?;
        // expert_mask = torch.nn.functional.one_hot(router_indices,
        // num_classes=self.num_experts)
        let mut one_hot =
            Tensor::empty(code::I64, &[tokens, self.top_k, self.experts]);
        op::one_hot(one_hot.out(), router_indices.view()).ok()?;
        // expert_mask = expert_mask.permute(2, 1, 0)
        let expert_mask = one_hot.view().permute(&[2, 1, 0]);
        // expert_hit = torch.greater(expert_mask.sum(dim=(-1, -2)),
        // 0).nonzero()
        let mut hits = Tensor::empty(code::I64, &[self.experts]);
        op::sum(hits.out(), expert_mask, &[1, 2], false).ok()?;
        let mut greater = Tensor::empty(code::BOOL8, &[self.experts]);
        op::gt_scalar(greater.out(), hits.view(), 0.0).ok()?;
        let mut expert_hit = Tensor::empty(code::I64, &[self.experts, 1]);
        let mut hit_count = Tensor::empty(code::I64, &[]);
        op::nonzero(expert_hit.out(), hit_count.out(), greater.view()).ok()?;
        let hit = usize::try_from(*hit_count.integers().first()?).ok()?;
        for &expert_idx in expert_hit.integers().get(..hit)? {
            // expert_idx = expert_idx[0]; skip masking index
            let expert = usize::try_from(expert_idx).ok()?;
            if expert == self.experts {
                continue;
            }
            // top_k_pos, token_idx = torch.where(expert_mask[expert_idx])
            let mut found = Tensor::empty(code::I64, &[self.top_k * tokens, 2]);
            let mut found_count = Tensor::empty(code::I64, &[]);
            op::nonzero(
                found.out(),
                found_count.out(),
                expert_mask.select(0, expert),
            )
            .ok()?;
            let count =
                usize::try_from(*found_count.integers().first()?).ok()?;
            let pairs = found.view().slice(0, 0, count, 1);
            let top_k_pos = pairs.select(1, 0);
            let token_idx = pairs.select(1, 1);
            // current_state = hidden_states[token_idx]
            let mut current_state = Tensor::empty(code::BF16, &[count, hidden]);
            op::index_select(current_state.out(), hidden_states, 0, token_idx)
                .ok()?;
            // gate_up = current_state @ self.gate_up_proj[expert_idx] +
            // self.gate_up_proj_bias[expert_idx]
            let (weight, scale) = self.gate_up_proj.expert(expert);
            let width = weight.extents[1];
            let mut product = Tensor::empty(code::BF16, &[count, width]);
            op::mm_scaled(product.out(), current_state.view(), weight, scale)
                .ok()?;
            let mut gate_up = Tensor::empty(code::BF16, &[count, width]);
            op::add(
                gate_up.out(),
                product.view(),
                self.gate_up_proj_bias.select(0, expert),
                1.0,
            )
            .ok()?;
            // gated_output = self._apply_gate(gate_up)
            let gated_output = self.apply_gate(gate_up.view())?;
            // out = gated_output @ self.down_proj[expert_idx] +
            // self.down_proj_bias[expert_idx]
            let (weight, scale) = self.down_proj.expert(expert);
            let mut product = Tensor::empty(code::BF16, &[count, hidden]);
            op::mm_scaled(product.out(), gated_output.view(), weight, scale)
                .ok()?;
            let mut out = Tensor::empty(code::BF16, &[count, hidden]);
            op::add(
                out.out(),
                product.view(),
                self.down_proj_bias.select(0, expert),
                1.0,
            )
            .ok()?;
            // weighted_output = out * routing_weights[token_idx, top_k_pos,
            // None]
            let mut rows = Tensor::empty(code::BF16, &[count, self.top_k]);
            op::index_select(rows.out(), routing_weights.view(), 0, token_idx)
                .ok()?;
            let mut weight = Tensor::empty(code::BF16, &[count, 1]);
            op::gather(weight.out(), rows.view(), 1, top_k_pos.unsqueeze(1))
                .ok()?;
            let mut weighted_output =
                Tensor::empty(code::BF16, &[count, hidden]);
            op::mul(weighted_output.out(), out.view(), weight.view()).ok()?;
            // next_states.index_add_(0, token_idx,
            // weighted_output.to(hidden_states.dtype))
            op::index_add(
                next_states.out(),
                0,
                token_idx,
                weighted_output.view(),
            )
            .ok()?;
        }
        // hidden_states.reshape(batch_size, sequence_length, hidden_dim)
        Some(next_states.reshaped(&[batch, sequence, hidden]))
    }

    /// `GptOssExperts._apply_gate`.
    fn apply_gate(&self, gate_up: View) -> Option<Tensor> {
        let [count, width] = [gate_up.extents[0], gate_up.extents[1]];
        let half = [count, width / 2];
        // gate, up = gate_up[..., ::2], gate_up[..., 1::2]
        let gate = gate_up.slice(1, 0, width, 2);
        let up = gate_up.slice(1, 1, width, 2);
        let tensor = || Tensor::empty(code::BF16, &half);
        // gate = gate.clamp(min=None, max=self.limit); up =
        // up.clamp(min=-self.limit, max=self.limit)
        let mut clamped_gate = tensor();
        op::clamp(clamped_gate.out(), gate, None, Some(self.limit)).ok()?;
        let mut clamped_up = tensor();
        op::clamp(clamped_up.out(), up, Some(-self.limit), Some(self.limit))
            .ok()?;
        // glu = gate * torch.sigmoid(gate * self.alpha)
        let mut scaled = tensor();
        op::mul_scalar(scaled.out(), clamped_gate.view(), ALPHA).ok()?;
        let mut sigmoid = tensor();
        op::sigmoid(sigmoid.out(), scaled.view()).ok()?;
        let mut glu = tensor();
        op::mul(glu.out(), clamped_gate.view(), sigmoid.view()).ok()?;
        // gated_output = (up + 1) * glu
        let mut shifted = tensor();
        op::add_scalar(shifted.out(), clamped_up.view(), 1.0, 1.0).ok()?;
        let mut gated = tensor();
        op::mul(gated.out(), shifted.view(), glu.view()).ok()?;
        Some(gated)
    }
}

/// `GptOssDecoderLayer`.
struct DecoderLayer {
    self_attn: Attention,
    mlp: Mlp,
    input_layernorm: RmsNorm,
    post_attention_layernorm: RmsNorm,
    sliding: bool,
}

impl DecoderLayer {
    fn forward(
        &self,
        hidden_states: Tensor,
        cos: View,
        sin: View,
        mask: View,
        cache: &mut Cache,
        cache_position: View,
        end: usize,
    ) -> Option<Tensor> {
        let residual = hidden_states;
        let normalized = self.input_layernorm.forward(residual.view())?;
        let attended = self.self_attn.forward(
            normalized.view(),
            cos,
            sin,
            mask,
            cache,
            cache_position,
            end,
        )?;
        let mut hidden = Tensor::empty(code::BF16, residual.sizes());
        op::add(hidden.out(), residual.view(), attended.view(), 1.0).ok()?;
        let residual = hidden;
        let normalized =
            self.post_attention_layernorm.forward(residual.view())?;
        let mixed = self.mlp.forward(normalized.view())?;
        let mut hidden = Tensor::empty(code::BF16, residual.sizes());
        op::add(hidden.out(), residual.view(), mixed.view(), 1.0).ok()?;
        Some(hidden)
    }
}

/// The additive attention mask of one step, `[1, 1, positions, end]`: zero
/// where key `k` is visible to query `q` (`k <= q`, and `k > q - window` for
/// a sliding window), the smallest bfloat16 elsewhere.
fn attention_mask(
    cache_position: View,
    end: usize,
    window: Option<usize>,
) -> Option<Tensor> {
    let positions = cache_position.extents[0];
    let mut kv_idx = Tensor::empty(code::I64, &[end]);
    op::arange(kv_idx.out(), 0.0, 1.0).ok()?;
    let q_idx = cache_position.unsqueeze(1);
    let kv = kv_idx.view().unsqueeze(0);
    let mut allowed = Tensor::empty(code::BOOL8, &[positions, end]);
    op::le(allowed.out(), kv, q_idx).ok()?;
    if let Some(window) = window {
        let mut floor = Tensor::empty(code::I64, &[positions, 1]);
        op::sub_scalar(floor.out(), q_idx, window as f64, 1.0).ok()?;
        let mut recent = Tensor::empty(code::BOOL8, &[positions, end]);
        op::gt(recent.out(), kv, floor.view()).ok()?;
        let mut both = Tensor::empty(code::BOOL8, &[positions, end]);
        op::bitwise_and(both.out(), allowed.view(), recent.view()).ok()?;
        allowed = both;
    }
    let mut mask = Tensor::empty(code::BF16, &[1, 1, positions, end]);
    op::where_scalars(
        mask.out(),
        allowed.view().view(&[1, 1, positions, end]),
        0.0,
        MASKED,
    )
    .ok()?;
    Some(mask)
}

/// `GptOssForCausalLM` over the resident checkpoint.
pub struct Model {
    config: Config,
    embed_tokens: View,
    layers: Vec<DecoderLayer>,
    norm: RmsNorm,
    lm_head: Linear,
    rotary_emb: RotaryEmbedding,
}

impl Model {
    /// Binds the published tensors to the decoder `config` states.
    pub fn bind(tensors: &Tensors, config: Config) -> Option<Self> {
        let norm = |name: &str| {
            Some(RmsNorm {
                weight: parameter(tensors, name)?,
                variance_epsilon: config.rms_norm_eps,
            })
        };
        let mut layers = Vec::with_capacity(config.num_hidden_layers);
        for layer in 0..config.num_hidden_layers {
            let base = alloc::format!("model.layers.{layer}");
            let name = |suffix: &str| alloc::format!("{base}.{suffix}");
            layers.push(DecoderLayer {
                self_attn: Attention {
                    q_proj: Linear::bind(
                        tensors,
                        &name("self_attn.q_proj"),
                        true,
                    )?,
                    k_proj: Linear::bind(
                        tensors,
                        &name("self_attn.k_proj"),
                        true,
                    )?,
                    v_proj: Linear::bind(
                        tensors,
                        &name("self_attn.v_proj"),
                        true,
                    )?,
                    o_proj: Linear::bind(
                        tensors,
                        &name("self_attn.o_proj"),
                        true,
                    )?,
                    sinks: parameter(tensors, &name("self_attn.sinks"))?,
                    heads: config.num_attention_heads,
                    key_value_heads: config.num_key_value_heads,
                    head_dim: config.head_dim,
                    scaling: 1.0
                        / core::f64::math::sqrt(config.head_dim as f64),
                },
                mlp: Mlp {
                    router: Linear::bind(tensors, &name("mlp.router"), true)?,
                    top_k: config.num_experts_per_tok,
                    experts: config.num_local_experts,
                    gate_up_proj: Packed::bind(
                        tensors,
                        &name("mlp.experts.gate_up_proj"),
                    )?,
                    gate_up_proj_bias: parameter(
                        tensors,
                        &name("mlp.experts.gate_up_proj_bias"),
                    )?,
                    down_proj: Packed::bind(
                        tensors,
                        &name("mlp.experts.down_proj"),
                    )?,
                    down_proj_bias: parameter(
                        tensors,
                        &name("mlp.experts.down_proj_bias"),
                    )?,
                    limit: config.swiglu_limit,
                },
                input_layernorm: norm(&name("input_layernorm.weight"))?,
                post_attention_layernorm: norm(&name(
                    "post_attention_layernorm.weight",
                ))?,
                sliding: config.sliding.get(layer).copied().unwrap_or(false),
            });
        }
        Some(Self {
            embed_tokens: parameter(tensors, "model.embed_tokens.weight")?,
            layers,
            norm: norm("model.norm.weight")?,
            lm_head: Linear::bind(tensors, "lm_head", false)?,
            rotary_emb: RotaryEmbedding::new(&config)?,
            config,
        })
    }

    /// Positions one conversation reaches.
    pub fn positions(&self) -> usize {
        self.config.max_position_embeddings
    }

    /// `GptOssForCausalLM.forward` over `input_ids` at the cache positions
    /// `past..past + input_ids.len()`: the logits of the last position.
    fn forward(
        &self,
        input_ids: &[usize],
        caches: &mut [Cache],
        past: usize,
    ) -> Option<Tensor> {
        let positions = input_ids.len();
        let end = past + positions;
        let ids: Vec<i64> = input_ids.iter().map(|&id| id as i64).collect();
        let input = Tensor::from_i64(&[1, positions], &ids);
        // inputs_embeds = self.embed_tokens(input_ids)
        let mut hidden_states =
            Tensor::empty(code::BF16, &[1, positions, self.config.hidden_size]);
        op::embedding(hidden_states.out(), self.embed_tokens, input.view())
            .ok()?;
        // position_ids = torch.arange(inputs_embeds.shape[1]) +
        // past_seen_tokens
        let mut cache_position = Tensor::empty(code::I64, &[positions]);
        op::arange(cache_position.out(), past as f64, 1.0).ok()?;
        // causal_mask_mapping: full and sliding-window masks
        let full = attention_mask(cache_position.view(), end, None)?;
        let sliding = attention_mask(
            cache_position.view(),
            end,
            Some(self.config.sliding_window),
        )?;
        // position_embeddings = self.rotary_emb(hidden_states, position_ids)
        let (cos, sin) = self
            .rotary_emb
            .forward(cache_position.view().unsqueeze(0))?;
        for (layer, cache) in self.layers.iter().zip(caches.iter_mut()) {
            let mask = if layer.sliding {
                sliding.view()
            } else {
                full.view()
            };
            hidden_states = layer.forward(
                hidden_states,
                cos.view(),
                sin.view(),
                mask,
                cache,
                cache_position.view(),
                end,
            )?;
        }
        let hidden_states = self.norm.forward(hidden_states.view())?;
        // logits = self.lm_head(hidden_states[:, -logits_to_keep:, :])
        self.lm_head.forward(hidden_states.view().slice(
            1,
            positions - 1,
            positions,
            1,
        ))
    }
}

/// A BF16 tensor of zeros (`torch.zeros`, the static cache's storage): one
/// `Fill` row writes every element of fresh storage.
fn zeros(extents: &[usize]) -> Option<Tensor> {
    let mut tensor = Tensor::empty(code::BF16, extents);
    op::full(tensor.out(), 0.0).ok()?;
    Some(tensor)
}

/// One conversation's key and value caches and the logits of its last step.
pub struct Decode {
    capacity: usize,
    position: usize,
    prepared: Option<usize>,
    caches: Vec<Cache>,
    logits: Tensor,
}

impl Decode {
    /// Caches for `capacity` positions.
    pub fn new(model: &Model, capacity: usize) -> Option<Self> {
        let config = &model.config;
        if capacity == 0 || capacity > config.max_position_embeddings {
            return None;
        }
        let shape = [1, config.num_key_value_heads, capacity, config.head_dim];
        let caches = (0..config.num_hidden_layers)
            .map(|_| {
                Some(Cache {
                    keys: zeros(&shape)?,
                    values: zeros(&shape)?,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            capacity,
            position: 0,
            prepared: None,
            caches,
            logits: zeros(&[config.vocab_size])?,
        })
    }

    /// The BF16 logits row of the last position run.
    pub fn logits(&self) -> &[u16] {
        self.logits.halves()
    }

    /// The grammar's next-token set as a BOOL8 row over the vocabulary.
    fn allowed(&self, harmony: &Harmony) -> Option<Tensor> {
        let mut allowed = Tensor::empty(code::BOOL8, self.logits.sizes());
        harmony.allowed(allowed.out())?;
        Some(allowed)
    }

    /// Runs the whole prompt as one step.
    pub fn prefill(&mut self, model: &Model, tokens: &[usize]) -> Option<()> {
        if tokens.is_empty() {
            return Some(());
        }
        self.run(model, tokens)?;
        self.prepared = tokens.last().copied();
        Some(())
    }

    /// Runs one decode step for `token`; the prompt's own last token
    /// answers the logits the prefill left.
    pub fn forward_logits(
        &mut self,
        model: &Model,
        token: usize,
    ) -> Option<()> {
        if self.prepared.take() == Some(token) {
            return Some(());
        }
        self.run(model, core::slice::from_ref(&token))
    }

    /// Greedy selection under the Harmony grammar: the tokens it refuses take
    /// `-inf` (`scores.masked_fill(~allowed, -inf)`), then
    /// `next_tokens = torch.argmax(next_token_scores, dim=-1)`.
    pub fn select_token(&mut self, harmony: &Harmony) -> Option<usize> {
        let allowed = self.allowed(harmony)?;
        let mut scores = Tensor::empty(code::BF16, self.logits.sizes());
        op::where_scalar_other(
            scores.out(),
            allowed.view(),
            self.logits.view(),
            f64::NEG_INFINITY,
        )
        .ok()?;
        let mut next_tokens = Tensor::empty(code::I64, &[]);
        op::argmax(next_tokens.out(), scores.view(), &[0], false).ok()?;
        usize::try_from(*next_tokens.integers().first()?).ok()
    }

    /// Log probabilities of the last logits row under the Harmony mask
    /// (`scores.masked_fill(~allowed, -inf)`).
    pub fn sample(
        &self,
        harmony: &Harmony,
        selected: usize,
        count: usize,
    ) -> Option<Sample> {
        let allowed = self.allowed(harmony)?;
        let mut masked = Tensor::empty(code::BF16, self.logits.sizes());
        op::where_scalar_other(
            masked.out(),
            allowed.view(),
            self.logits.view(),
            f64::NEG_INFINITY,
        )
        .ok()?;
        wasm_direct_service_ai_inference_protocol::sampling::bf16(
            masked.halves(),
            selected,
            count,
        )
    }

    /// One forward pass over `tokens` at the next positions.
    fn run(&mut self, model: &Model, tokens: &[usize]) -> Option<()> {
        let end = self.position.checked_add(tokens.len())?;
        if tokens.is_empty()
            || end > self.capacity
            || tokens.iter().any(|&token| token >= model.config.vocab_size)
        {
            return None;
        }
        let logits = model.forward(tokens, &mut self.caches, self.position)?;
        let width = self.logits.sizes()[0];
        if logits.halves().len() != width {
            return None;
        }
        self.logits = logits.reshaped(&[width]);
        self.position = end;
        Some(())
    }
}

/// Consumes `prompt` and generates up to `limit` tokens under the Harmony
/// grammar. The answer carries the produced tokens, what ended them, the
/// requested log probabilities and the reused prompt tokens.
pub fn generate(
    model: &Model,
    prompt: &[usize],
    limit: usize,
    context: usize,
    probabilities: Option<usize>,
) -> Option<(Vec<usize>, Finish, Vec<Sample>, usize)> {
    let capacity = prompt.len().checked_add(limit)?;
    if capacity > context.min(model.positions()) {
        return None;
    }
    let mut state = Decode::new(model, capacity)?;
    state.prefill(model, prompt)?;
    let mut token = *prompt.last()?;
    let mut produced = Vec::new();
    let mut samples = Vec::new();
    let mut finish = Finish::Length;
    let mut harmony = Harmony::new();
    while produced.len() < limit {
        state.forward_logits(model, token)?;
        let next = state.select_token(&harmony)?;
        if OfficialTokenizer::is_stop(next) {
            finish = Finish::Stop;
            break;
        }
        if let Some(count) = probabilities {
            samples.push(state.sample(&harmony, next, count)?);
        }
        harmony.advance(next);
        produced.push(next);
        token = next;
    }
    Some((produced, finish, samples, 0))
}
