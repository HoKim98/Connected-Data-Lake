//! `GptOssConfig`: the decoder shape the checkpoint's `config.json` states.

use alloc::vec::Vec;

use cdl_model_ai_inference::{
    config::{Config, Value, flag, real, size, strings},
    layer::Rope,
};

use crate::consts::*;

/// The fields the forward pass reads.
pub struct GptOssConfig {
    /// Residual stream width.
    pub hidden_size: usize,
    /// Width of one expert's hidden branch.
    pub intermediate_size: usize,
    /// Decoder layers.
    pub num_hidden_layers: usize,
    /// Query heads.
    pub num_attention_heads: usize,
    /// Key and value heads.
    pub num_key_value_heads: usize,
    /// Width of one attention head.
    pub head_dim: usize,
    /// Experts of every layer.
    pub num_local_experts: usize,
    /// Experts one token activates.
    pub num_experts_per_tok: usize,
    /// Normalization floor.
    pub rms_norm_eps: f64,
    /// Positions a sliding-window layer attends to.
    pub sliding_window: usize,
    /// Whether each layer attends through the sliding window
    /// (`layer_types`).
    pub sliding: Vec<bool>,
    /// The rotary frequencies: `rope_theta` and the YaRN `rope_scaling`.
    pub rope: Rope,
    /// Whether the attention projections carry a bias.
    pub attention_bias: bool,
    /// Token vocabulary.
    pub vocab_size: usize,
    /// Positions the released weights reach.
    pub max_position_embeddings: usize,
    /// Saturation bound inside the clamped gated activation.
    pub swiglu_limit: f64,
}

impl Config for GptOssConfig {
    fn parse(value: &Value) -> Option<Self> {
        let hidden_size = size(value, "hidden_size")?;
        let num_attention_heads = size(value, "num_attention_heads")?;
        let num_hidden_layers = size(value, "num_hidden_layers")?;
        // layer_types = ["sliding_attention" if bool((i + 1) % 2) else
        // "full_attention" for i in range(num_hidden_layers)]
        let sliding = match strings(value, "layer_types") {
            Some(types) => types
                .into_iter()
                .map(|kind| kind == SLIDING_ATTENTION)
                .collect(),
            None => {
                (0..num_hidden_layers).map(|layer| layer % 2 == 0).collect()
            }
        };
        Some(Self {
            hidden_size,
            intermediate_size: size(value, "intermediate_size")?,
            num_hidden_layers,
            num_attention_heads,
            num_key_value_heads: size(value, "num_key_value_heads")
                .unwrap_or(num_attention_heads),
            head_dim: size(value, "head_dim")
                .or_else(|| hidden_size.checked_div(num_attention_heads))?,
            num_local_experts: size(value, "num_local_experts")?,
            num_experts_per_tok: size(value, "num_experts_per_tok")
                .or_else(|| size(value, "experts_per_token"))?,
            rms_norm_eps: real(value, "rms_norm_eps")?,
            sliding_window: size(value, "sliding_window")
                .unwrap_or(SLIDING_WINDOW),
            sliding,
            rope: Rope::parse(value)?,
            attention_bias: flag(value, "attention_bias")
                .unwrap_or(ATTENTION_BIAS),
            vocab_size: size(value, "vocab_size")?,
            max_position_embeddings: size(value, "max_position_embeddings")?,
            swiglu_limit: real(value, "swiglu_limit").unwrap_or(SWIGLU_LIMIT),
        })
    }
}
