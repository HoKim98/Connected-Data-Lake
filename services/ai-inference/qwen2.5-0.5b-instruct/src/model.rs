//! Qwen2 decoder in the structure of its reference,
//! `furiosa.models.language.architecture.qwen2` (`Qwen2ForCausalLM`: the
//! SiLU-gated MLP, biased query, key and value projections, the rotary
//! matrices of the published `cos_sin_cache`, full causal attention, the RMS
//! norm and the tied output head), its attention in the eager form of
//! `transformers`' `modeling_qwen2` (`eager_attention_forward`): one
//! `wasm_direct_core::math::op` call per reference operator, in the
//! reference order and dtypes, over the shared blocks of
//! `cdl_model_ai_inference::layer` and `cdl_model_ai_inference::rotary`.

use alloc::vec::Vec;

use cdl_model_ai_inference::{
    layer::{self, Cache, Embedding, Linear, RmsNorm, parameter, repeat_kv},
    model::{Model, Tensors},
    rotary::RotaryEmbeddingLayer,
};
use wasm_direct_core::math::{
    kernel::code,
    op::{self, Tensor, View},
};

use crate::{
    config::Qwen2Config,
    consts::{IS_NEOX_STYLE, LOGIT_SCALE},
};

/// `Qwen2MLP`.
struct Qwen2Mlp {
    gate_proj: Linear,
    up_proj: Linear,
    down_proj: Linear,
}

impl Qwen2Mlp {
    fn new(tensors: &Tensors, prefix: &str) -> Option<Self> {
        let name = |suffix: &str| alloc::format!("{prefix}.{suffix}");
        Some(Self {
            gate_proj: Linear::new(tensors, &name("gate_proj"), false)?,
            up_proj: Linear::new(tensors, &name("up_proj"), false)?,
            down_proj: Linear::new(tensors, &name("down_proj"), false)?,
        })
    }

    fn forward(&self, x: View) -> Option<Tensor> {
        // x = self.act_fn(self.gate_proj(x)) * self.up_proj(x)
        let gate = self.gate_proj.forward(x)?;
        let mut act = Tensor::empty(code::BF16, gate.sizes());
        op::silu(act.out(), gate.view()).ok()?;
        let up = self.up_proj.forward(x)?;
        let mut gated = Tensor::empty(code::BF16, up.sizes());
        op::mul(gated.out(), act.view(), up.view()).ok()?;
        // x = self.down_proj(x)
        self.down_proj.forward(gated.view())
    }
}

/// `Qwen2Attention` with its `AttentionLayer`.
struct Qwen2Attention {
    q_proj: Linear,
    k_proj: Linear,
    v_proj: Linear,
    o_proj: Linear,
    rotary_emb: RotaryEmbeddingLayer,
    num_heads: usize,
    num_kv_heads: usize,
    head_dim: usize,
    num_key_value_groups: usize,
    scaling: f64,
}

impl Qwen2Attention {
    fn new(
        config: &Qwen2Config,
        tensors: &Tensors,
        prefix: &str,
    ) -> Option<Self> {
        let name = |suffix: &str| alloc::format!("{prefix}.{suffix}");
        let num_heads = config.num_attention_heads;
        // self.num_kv_heads = max(1, num_kv_heads)
        let num_kv_heads = config.num_key_value_heads.max(1);
        // self.head_dim = self.hidden_size // self.num_heads
        let head_dim = config.hidden_size.checked_div(num_heads)?;
        Some(Self {
            q_proj: Linear::new(tensors, &name("q_proj"), true)?,
            k_proj: Linear::new(tensors, &name("k_proj"), true)?,
            v_proj: Linear::new(tensors, &name("v_proj"), true)?,
            o_proj: Linear::new(tensors, &name("o_proj"), false)?,
            // self.rotary_emb = RotaryEmbedding(self.head_dim,
            // rotary_dim=self.head_dim, ..., is_neox_style=True)
            rotary_emb: RotaryEmbeddingLayer::new(
                tensors,
                &name("rotary_emb"),
                head_dim,
                head_dim,
                IS_NEOX_STYLE,
            )?,
            num_heads,
            num_kv_heads,
            head_dim,
            num_key_value_groups: num_heads.checked_div(num_kv_heads)?,
            // self.scaling = self.head_dim**-0.5
            scaling: 1.0
                / core::f64::math::sqrt(f64::from(
                    u32::try_from(head_dim).ok()?,
                )),
        })
    }

    fn forward(
        &self,
        position_ids: View,
        hidden_states: View,
        cache: &mut Cache,
        cache_position: View,
        end: usize,
        attention_mask: View,
    ) -> Option<Tensor> {
        // q = self.q_proj(hidden_states); k = self.k_proj(hidden_states);
        // v = self.v_proj(hidden_states)
        let q = self.q_proj.forward(hidden_states)?;
        let k = self.k_proj.forward(hidden_states)?;
        let v = self.v_proj.forward(hidden_states)?;
        // q, k = self.rotary_emb(position_ids, q, k)
        let (q, k) =
            self.rotary_emb.forward(position_ids, q.view(), k.view())?;
        // attn_output = self.attn(q, k, v, kv_cache, attention_metadata,
        // attention_mask)
        let attn_output = self.attn(
            q.view(),
            k.view(),
            v.view(),
            cache,
            cache_position,
            end,
            attention_mask,
        )?;
        // output = self.o_proj(attn_output)
        self.o_proj.forward(attn_output.view())
    }

    /// `AttentionLayer.forward` over `[1, positions, heads * head_dim]`
    /// projections, in the eager form of `modeling_qwen2`: the static cache
    /// update, `repeat_kv`, the scaled scores, the additive causal mask, the
    /// binary32 softmax and the weighted values, `[1, positions, heads *
    /// head_dim]`.
    #[expect(
        clippy::too_many_arguments,
        reason = "the reference signature with the static cache's position \
                  and extent"
    )]
    fn attn(
        &self,
        query: View,
        key: View,
        value: View,
        cache: &mut Cache,
        cache_position: View,
        end: usize,
        attention_mask: View,
    ) -> Option<Tensor> {
        let positions = query.extents[1];
        let (heads, width) = (self.num_heads, self.head_dim);
        // query_states = query.view(hidden_shape).transpose(1, 2)
        let query_states =
            query.view(&[1, positions, heads, width]).transpose(1, 2);
        let key_states = key
            .view(&[1, positions, self.num_kv_heads, width])
            .transpose(1, 2);
        let value_states = value
            .view(&[1, positions, self.num_kv_heads, width])
            .transpose(1, 2);
        // key_states, value_states = past_key_value.update(key_states,
        // value_states, self.layer_idx)
        let (keys, values) =
            cache.update(key_states, value_states, cache_position, end)?;
        // key_states = repeat_kv(key, module.num_key_value_groups)
        let key_states = repeat_kv(keys, self.num_key_value_groups)?;
        let value_states = repeat_kv(values, self.num_key_value_groups)?;
        let scores_shape = [1, heads, positions, end];
        // attn_weights = torch.matmul(query, key_states.transpose(2, 3)) *
        // scaling
        let mut scores = Tensor::empty(code::BF16, &scores_shape);
        op::matmul(
            scores.out(),
            query_states,
            key_states.view().transpose(2, 3),
        )
        .ok()?;
        let mut scaled = Tensor::empty(code::BF16, &scores_shape);
        op::mul_scalar(scaled.out(), scores.view(), self.scaling).ok()?;
        // attn_weights = attn_weights + causal_mask
        let mut masked = Tensor::empty(code::BF16, &scores_shape);
        op::add(masked.out(), scaled.view(), attention_mask, 1.0).ok()?;
        // attn_weights = nn.functional.softmax(attn_weights, dim=-1,
        // dtype=torch.float32).to(query.dtype)
        let mut widened = Tensor::empty(code::F32, &scores_shape);
        op::copy(widened.out(), masked.view()).ok()?;
        let mut probs = Tensor::empty(code::F32, &scores_shape);
        op::softmax(probs.out(), widened.view(), 3, false).ok()?;
        let mut attn_weights = Tensor::empty(code::BF16, &scores_shape);
        op::copy(attn_weights.out(), probs.view()).ok()?;
        // attn_output = torch.matmul(attn_weights, value_states)
        let mut attended =
            Tensor::empty(code::BF16, &[1, heads, positions, width]);
        op::matmul(attended.out(), attn_weights.view(), value_states.view())
            .ok()?;
        // attn_output = attn_output.transpose(1, 2).contiguous()
        let mut transposed =
            Tensor::empty(code::BF16, &[1, positions, heads, width]);
        op::copy(transposed.out(), attended.view().transpose(1, 2)).ok()?;
        // attn_output = attn_output.reshape(*input_shape, -1).contiguous()
        Some(transposed.reshaped(&[1, positions, heads * width]))
    }
}

/// `Qwen2Decoder`.
struct Qwen2Decoder {
    self_attn: Qwen2Attention,
    mlp: Qwen2Mlp,
    input_layernorm: RmsNorm,
    post_attention_layernorm: RmsNorm,
}

impl Qwen2Decoder {
    fn new(
        config: &Qwen2Config,
        tensors: &Tensors,
        prefix: &str,
    ) -> Option<Self> {
        let name = |suffix: &str| alloc::format!("{prefix}.{suffix}");
        let eps = config.rms_norm_eps;
        Some(Self {
            self_attn: Qwen2Attention::new(
                config,
                tensors,
                &name("self_attn"),
            )?,
            mlp: Qwen2Mlp::new(tensors, &name("mlp"))?,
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
        })
    }

    fn forward(
        &self,
        position_ids: View,
        hidden_states: Tensor,
        cache: &mut Cache,
        cache_position: View,
        end: usize,
        attention_mask: View,
    ) -> Option<Tensor> {
        // residual = hidden_states
        let residual = hidden_states;
        // hidden_states = self.input_layernorm(hidden_states)
        let normalized = self.input_layernorm.forward(residual.view())?;
        // hidden_states = self.self_attn(...)
        let attended = self.self_attn.forward(
            position_ids,
            normalized.view(),
            cache,
            cache_position,
            end,
            attention_mask,
        )?;
        // hidden_states = residual + hidden_states
        let mut hidden = Tensor::empty(code::BF16, residual.sizes());
        op::add(hidden.out(), residual.view(), attended.view(), 1.0).ok()?;
        // residual = hidden_states
        let residual = hidden;
        // hidden_states = self.post_attention_layernorm(hidden_states)
        let normalized =
            self.post_attention_layernorm.forward(residual.view())?;
        // hidden_states = self.mlp(hidden_states)
        let mixed = self.mlp.forward(normalized.view())?;
        // hidden_states = hidden_states + residual
        let mut hidden = Tensor::empty(code::BF16, residual.sizes());
        op::add(hidden.out(), mixed.view(), residual.view(), 1.0).ok()?;
        Some(hidden)
    }
}

/// `Qwen2Model`.
struct Qwen2Model {
    embed_tokens: Embedding,
    layers: Vec<Qwen2Decoder>,
    norm: RmsNorm,
}

impl Qwen2Model {
    fn new(config: &Qwen2Config, tensors: &Tensors) -> Option<Self> {
        // The tied checkpoint publishes the shared embedding once, under the
        // output head's name.
        let weight =
            parameter(tensors, "model.embed_tokens.weight").or_else(|| {
                config
                    .tie_word_embeddings
                    .then(|| parameter(tensors, "lm_head.weight"))
                    .flatten()
            })?;
        let layers = (0..config.num_hidden_layers)
            .map(|idx| {
                Qwen2Decoder::new(
                    config,
                    tensors,
                    &alloc::format!("model.layers.{idx}"),
                )
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            embed_tokens: Embedding { weight },
            layers,
            norm: RmsNorm::new(
                tensors,
                "model.norm.weight",
                config.rms_norm_eps,
            )?,
        })
    }

    fn forward(
        &self,
        input_ids: View,
        position_ids: View,
        kv_caches: &mut [Cache],
        cache_position: View,
        end: usize,
        attention_mask: View,
    ) -> Option<Tensor> {
        // hidden_states = self.get_input_embeddings(input_ids)
        let mut hidden_states = self.embed_tokens.forward(input_ids)?;
        // for i, layer in enumerate(self.layers): hidden_states =
        // layer(position_ids, hidden_states, kv_caches[i], ...)
        for (layer, kv_cache) in self.layers.iter().zip(kv_caches.iter_mut()) {
            hidden_states = layer.forward(
                position_ids,
                hidden_states,
                kv_cache,
                cache_position,
                end,
                attention_mask,
            )?;
        }
        // hidden_states = self.norm(hidden_states)
        self.norm.forward(hidden_states.view())
    }
}

/// `Qwen2ForCausalLM` over the resident checkpoint.
pub struct Qwen2ForCausalLM {
    config: Qwen2Config,
    model: Qwen2Model,
    lm_head: Linear,
}

impl Qwen2ForCausalLM {
    /// `compute_logits`: `LogitsProcessor.forward` over the tied head,
    /// `lm_head(hidden_states)[..., :org_vocab_size]` (the published head
    /// holds `vocab_size` rows) times `logit_scale`.
    fn compute_logits(&self, hidden_states: View) -> Option<Tensor> {
        let logits = self.lm_head.forward(hidden_states)?;
        // if self.scale != 1.0: logits *= self.scale
        if self.config.logit_scale == LOGIT_SCALE {
            return Some(logits);
        }
        let mut scaled = Tensor::empty(code::BF16, logits.sizes());
        op::mul_scalar(scaled.out(), logits.view(), self.config.logit_scale)
            .ok()?;
        Some(scaled)
    }
}

impl Model for Qwen2ForCausalLM {
    type Cache = Vec<Cache>;
    type Config = Qwen2Config;

    fn new(config: Qwen2Config, tensors: &Tensors) -> Option<Self> {
        let model = Qwen2Model::new(&config, tensors)?;
        // if self.config.tie_word_embeddings: self.lm_head =
        // self.lm_head.tie_weights(self.model.embed_tokens)
        let lm_head = if config.tie_word_embeddings {
            Linear {
                weight: model.embed_tokens.weight,
                bias: None,
            }
        } else {
            Linear::new(tensors, "lm_head", false)?
        };
        Some(Self {
            config,
            model,
            lm_head,
        })
    }

    fn cache(&self, capacity: usize) -> Option<Vec<Cache>> {
        let config = &self.config;
        if capacity == 0 || capacity > config.max_position_embeddings {
            return None;
        }
        let head_dim =
            config.hidden_size.checked_div(config.num_attention_heads)?;
        (0..config.num_hidden_layers)
            .map(|_| {
                Cache::new(
                    config.num_key_value_heads.max(1),
                    capacity,
                    head_dim,
                )
            })
            .collect()
    }

    /// `Qwen2ForCausalLM.forward` over `input_ids` at the cache positions
    /// `past..past + input_ids.len()` under the full causal mask: the logits
    /// of the last position.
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
        let input_ids = layer::input_ids(input_ids)?;
        // position_ids = cache_position.unsqueeze(0)
        let cache_position = layer::cache_position(past, positions)?;
        let position_ids = cache_position.view().unsqueeze(0);
        // FullAttentionMask
        let attention_mask =
            layer::attention_mask(cache_position.view(), end, None)?;
        // model_output = self.model(input_ids, position_ids, kv_caches,
        // attention_metadata, attention_masks)
        let model_output = self.model.forward(
            input_ids.view(),
            position_ids,
            cache,
            cache_position.view(),
            end,
            attention_mask.view(),
        )?;
        // self.compute_logits(model_output[:, -logits_to_keep:, :])
        self.compute_logits(model_output.view().slice(
            1,
            positions - 1,
            positions,
            1,
        ))
    }
}
