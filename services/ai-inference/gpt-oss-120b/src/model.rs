//! GPT-OSS decoder in the structure of its reference, `transformers`'
//! `modeling_gpt_oss` (`GptOssForCausalLM`: eager attention with learned
//! sinks and alternating sliding windows, YaRN rotary embedding, the top-k
//! router and the eager expert loop): one `wasm_direct_core::math::op` call
//! per reference operator, in the reference order and dtypes, over the
//! shared blocks of `cdl_model_ai_inference::layer`. Expert weights stay in
//! their published MXFP4 encoding; every product reads them through their
//! block scales, the values the reference dequantises to.

use alloc::vec::Vec;

use cdl_model_ai_inference::{
    layer::{
        self, Cache, Embedding, Linear, RmsNorm, RotaryEmbedding,
        apply_rotary_emb, parameter, repeat_kv,
    },
    model::{Model, Tensors},
};
use wasm_direct_core::math::{
    kernel::code,
    op::{self, Tensor, View},
};

use crate::{config::GptOssConfig, consts::ALPHA};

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
    num_key_value_groups: usize,
    scaling: f64,
}

impl Attention {
    fn new(
        config: &GptOssConfig,
        tensors: &Tensors,
        prefix: &str,
    ) -> Option<Self> {
        let name = |suffix: &str| alloc::format!("{prefix}.{suffix}");
        let bias = config.attention_bias;
        Some(Self {
            q_proj: Linear::new(tensors, &name("q_proj"), bias)?,
            k_proj: Linear::new(tensors, &name("k_proj"), bias)?,
            v_proj: Linear::new(tensors, &name("v_proj"), bias)?,
            o_proj: Linear::new(tensors, &name("o_proj"), bias)?,
            sinks: parameter(tensors, &name("sinks"))?,
            heads: config.num_attention_heads,
            key_value_heads: config.num_key_value_heads,
            head_dim: config.head_dim,
            num_key_value_groups: config
                .num_attention_heads
                .checked_div(config.num_key_value_heads)?,
            // self.scaling = self.head_dim**-0.5
            scaling: 1.0
                / core::f64::math::sqrt(f64::from(
                    u32::try_from(config.head_dim).ok()?,
                )),
        })
    }

    fn forward(
        &self,
        hidden_states: View,
        position_embeddings: (View, View),
        attention_mask: View,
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
        // cos, sin = position_embeddings
        let (cos, sin) = position_embeddings;
        // query_states, key_states = apply_rotary_pos_emb(query_states,
        // key_states, cos, sin)
        let query_embedded = apply_rotary_emb(query_states, cos, sin)?;
        let key_embedded = apply_rotary_emb(key_states, cos, sin)?;
        // key_states, value_states = past_key_values.update(key_states,
        // value_states, self.layer_idx)
        let (keys, values) = cache.update(
            key_embedded.view(),
            value_states,
            cache_position,
            end,
        )?;
        // key_states = repeat_kv(key, module.num_key_value_groups)
        let key_states = repeat_kv(keys, self.num_key_value_groups)?;
        let value_states = repeat_kv(values, self.num_key_value_groups)?;
        // attn_weights = torch.matmul(query, key_states.transpose(2, 3)) *
        // scaling
        let mut scores = Tensor::empty(code::BF16, &[1, heads, positions, end]);
        op::matmul(
            scores.out(),
            query_embedded.view(),
            key_states.view().transpose(2, 3),
        )
        .ok()?;
        let mut scaled = Tensor::empty(code::BF16, &[1, heads, positions, end]);
        op::mul_scalar(scaled.out(), scores.view(), self.scaling).ok()?;
        // attn_weights = attn_weights + attention_mask
        let mut masked = Tensor::empty(code::BF16, &[1, heads, positions, end]);
        op::add(masked.out(), scaled.view(), attention_mask, 1.0).ok()?;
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
        op::matmul(attended.out(), weights, value_states.view()).ok()?;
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
    fn new(tensors: &Tensors, name: &str) -> Option<Self> {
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
    fn new(
        config: &GptOssConfig,
        tensors: &Tensors,
        prefix: &str,
    ) -> Option<Self> {
        let name = |suffix: &str| alloc::format!("{prefix}.{suffix}");
        Some(Self {
            router: Linear::new(tensors, &name("router"), true)?,
            top_k: config.num_experts_per_tok,
            experts: config.num_local_experts,
            gate_up_proj: Packed::new(tensors, &name("experts.gate_up_proj"))?,
            gate_up_proj_bias: parameter(
                tensors,
                &name("experts.gate_up_proj_bias"),
            )?,
            down_proj: Packed::new(tensors, &name("experts.down_proj"))?,
            down_proj_bias: parameter(
                tensors,
                &name("experts.down_proj_bias"),
            )?,
            limit: config.swiglu_limit,
        })
    }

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
    fn new(
        config: &GptOssConfig,
        tensors: &Tensors,
        layer_idx: usize,
    ) -> Option<Self> {
        let prefix = alloc::format!("model.layers.{layer_idx}");
        let name = |suffix: &str| alloc::format!("{prefix}.{suffix}");
        let eps = config.rms_norm_eps;
        Some(Self {
            self_attn: Attention::new(config, tensors, &name("self_attn"))?,
            mlp: Mlp::new(config, tensors, &name("mlp"))?,
            input_layernorm: RmsNorm::new(
                tensors,
                &name("input_layernorm.weight"),
                eps,
            )?,
            post_attention_layernorm: RmsNorm::new(
                tensors,
                &name("post_attention_layernorm.weight"),
                eps,
            )?,
            sliding: config.sliding.get(layer_idx).copied().unwrap_or(false),
        })
    }

    fn forward(
        &self,
        hidden_states: Tensor,
        position_embeddings: (View, View),
        attention_mask: View,
        cache: &mut Cache,
        cache_position: View,
        end: usize,
    ) -> Option<Tensor> {
        let residual = hidden_states;
        let normalized = self.input_layernorm.forward_wide(residual.view())?;
        let attended = self.self_attn.forward(
            normalized.view(),
            position_embeddings,
            attention_mask,
            cache,
            cache_position,
            end,
        )?;
        let mut hidden = Tensor::empty(code::BF16, residual.sizes());
        op::add(hidden.out(), residual.view(), attended.view(), 1.0).ok()?;
        let residual = hidden;
        let normalized = self
            .post_attention_layernorm
            .forward_wide(residual.view())?;
        let mixed = self.mlp.forward(normalized.view())?;
        let mut hidden = Tensor::empty(code::BF16, residual.sizes());
        op::add(hidden.out(), residual.view(), mixed.view(), 1.0).ok()?;
        Some(hidden)
    }
}

/// `GptOssForCausalLM` over the resident checkpoint.
pub struct GptOssForCausalLM {
    config: GptOssConfig,
    embed_tokens: Embedding,
    layers: Vec<DecoderLayer>,
    norm: RmsNorm,
    lm_head: Linear,
    rotary_emb: RotaryEmbedding,
}

impl Model for GptOssForCausalLM {
    type Cache = Vec<Cache>;
    type Config = GptOssConfig;

    fn new(config: GptOssConfig, tensors: &Tensors) -> Option<Self> {
        let layers = (0..config.num_hidden_layers)
            .map(|layer_idx| DecoderLayer::new(&config, tensors, layer_idx))
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            embed_tokens: Embedding::new(tensors, "model.embed_tokens")?,
            layers,
            norm: RmsNorm::new(
                tensors,
                "model.norm.weight",
                config.rms_norm_eps,
            )?,
            lm_head: Linear::new(tensors, "lm_head", false)?,
            rotary_emb: RotaryEmbedding::new(config.head_dim, &config.rope)?,
            config,
        })
    }

    fn cache(&self, capacity: usize) -> Option<Vec<Cache>> {
        let config = &self.config;
        if capacity == 0 || capacity > config.max_position_embeddings {
            return None;
        }
        (0..config.num_hidden_layers)
            .map(|_| {
                Cache::new(
                    config.num_key_value_heads,
                    capacity,
                    config.head_dim,
                )
            })
            .collect()
    }

    /// `GptOssForCausalLM.forward` over `input_ids` at the cache positions
    /// `past..past + input_ids.len()`: the logits of the last position.
    fn forward(
        &self,
        input_ids: &[usize],
        cache: &mut Vec<Cache>,
        past: usize,
    ) -> Option<Tensor> {
        let positions = input_ids.len();
        let end = past.checked_add(positions)?;
        let capacity = *cache.first()?.keys.sizes().get(2)?;
        if positions == 0
            || end > capacity
            || input_ids.iter().any(|&id| id >= self.config.vocab_size)
        {
            return None;
        }
        // inputs_embeds = self.embed_tokens(input_ids)
        let input_ids = layer::input_ids(input_ids)?;
        let mut hidden_states = self.embed_tokens.forward(input_ids.view())?;
        // cache_position = torch.arange(past_seen_tokens, past_seen_tokens +
        // inputs_embeds.shape[1]); position_ids = cache_position.unsqueeze(0)
        let cache_position = layer::cache_position(past, positions)?;
        // causal_mask_mapping: full and sliding-window masks
        let full_attention =
            layer::attention_mask(cache_position.view(), end, None)?;
        let sliding_attention = layer::attention_mask(
            cache_position.view(),
            end,
            Some(self.config.sliding_window),
        )?;
        // position_embeddings = self.rotary_emb(hidden_states, position_ids)
        let (cos, sin) = self
            .rotary_emb
            .forward(cache_position.view().unsqueeze(0))?;
        for (decoder_layer, cache) in self.layers.iter().zip(cache.iter_mut()) {
            let attention_mask = if decoder_layer.sliding {
                sliding_attention.view()
            } else {
                full_attention.view()
            };
            hidden_states = decoder_layer.forward(
                hidden_states,
                (cos.view(), sin.view()),
                attention_mask,
                cache,
                cache_position.view(),
                end,
            )?;
        }
        let hidden_states = self.norm.forward_wide(hidden_states.view())?;
        // logits = self.lm_head(hidden_states[:, -logits_to_keep:, :])
        self.lm_head.forward(hidden_states.view().slice(
            1,
            positions - 1,
            positions,
            1,
        ))
    }
}
