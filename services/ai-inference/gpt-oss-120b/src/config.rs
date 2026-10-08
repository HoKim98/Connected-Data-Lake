//! `GptOssConfig`: the decoder shape the checkpoint's `config.json` states.

use alloc::vec::Vec;
use serde_json::Value;

/// The fields the forward pass reads.
pub struct Config {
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
    /// Whether each layer attends through the sliding window.
    pub sliding: Vec<bool>,
    /// Rotary frequency base.
    pub rope_theta: f64,
    /// YaRN interpolation factor.
    pub rope_factor: f64,
    /// YaRN fast correction bound.
    pub rope_beta_fast: f64,
    /// YaRN slow correction bound.
    pub rope_beta_slow: f64,
    /// Context the rotary frequencies were trained at.
    pub rope_original_max_position_embeddings: f64,
    /// Whether the YaRN correction range rounds to whole dimensions.
    pub rope_truncate: bool,
    /// Token vocabulary.
    pub vocab_size: usize,
    /// Positions the released weights reach.
    pub max_position_embeddings: usize,
    /// Saturation bound inside the clamped gated activation.
    pub swiglu_limit: f64,
}

impl Config {
    /// Reads the fields from a parsed `config.json`.
    pub fn parse(value: &Value) -> Option<Self> {
        let size = |key: &str| {
            value
                .get(key)
                .and_then(Value::as_u64)
                .map(|size| size as usize)
        };
        let real =
            |value: &Value, key: &str| value.get(key).and_then(Value::as_f64);
        let hidden_size = size("hidden_size")?;
        let num_attention_heads = size("num_attention_heads")?;
        let num_hidden_layers = size("num_hidden_layers")?;
        let rope = value
            .get("rope_scaling")
            .or_else(|| value.get("rope_parameters"))?;
        let sliding = match value.get("layer_types").and_then(Value::as_array) {
            Some(types) => types
                .iter()
                .map(|kind| kind.as_str() == Some("sliding_attention"))
                .collect(),
            None => {
                (0..num_hidden_layers).map(|layer| layer % 2 == 0).collect()
            }
        };
        Some(Self {
            hidden_size,
            intermediate_size: size("intermediate_size")?,
            num_hidden_layers,
            num_attention_heads,
            num_key_value_heads: size("num_key_value_heads")
                .unwrap_or(num_attention_heads),
            head_dim: size("head_dim")
                .unwrap_or(hidden_size / num_attention_heads),
            num_local_experts: size("num_local_experts")?,
            num_experts_per_tok: size("num_experts_per_tok")
                .or_else(|| size("experts_per_token"))?,
            rms_norm_eps: real(value, "rms_norm_eps")?,
            sliding_window: size("sliding_window").unwrap_or(0),
            sliding,
            rope_theta: real(value, "rope_theta")
                .or_else(|| real(rope, "rope_theta"))?,
            rope_factor: real(rope, "factor")?,
            rope_beta_fast: real(rope, "beta_fast").unwrap_or(32.0),
            rope_beta_slow: real(rope, "beta_slow").unwrap_or(1.0),
            rope_original_max_position_embeddings: real(
                rope,
                "original_max_position_embeddings",
            )?,
            rope_truncate: rope
                .get("truncate")
                .and_then(Value::as_bool)
                .unwrap_or(true),
            vocab_size: size("vocab_size")?,
            max_position_embeddings: size("max_position_embeddings")?,
            swiglu_limit: real(value, "swiglu_limit").unwrap_or(7.0),
        })
    }
}
