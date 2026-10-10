//! `Qwen2Config`: the decoder shape the checkpoint's `config.json` states.

use cdl_model_ai_inference::config::{Config, Value, flag, real, size};

use crate::consts::*;

/// The fields the forward pass reads.
pub struct Qwen2Config {
    /// Residual stream width.
    pub hidden_size: usize,
    /// Width of the gated MLP branch.
    pub intermediate_size: usize,
    /// Decoder layers.
    pub num_hidden_layers: usize,
    /// Query heads.
    pub num_attention_heads: usize,
    /// Key and value heads.
    pub num_key_value_heads: usize,
    /// Positions the released weights reach.
    pub max_position_embeddings: usize,
    /// Normalization floor.
    pub rms_norm_eps: f64,
    /// Token vocabulary.
    pub vocab_size: usize,
    /// Whether the output head shares the input embedding.
    pub tie_word_embeddings: bool,
    /// The factor every logit takes.
    pub logit_scale: f64,
}

impl Config for Qwen2Config {
    fn parse(value: &Value) -> Option<Self> {
        // Qwen2MLP: if hidden_act != "silu": raise ValueError
        if value.get("hidden_act").and_then(Value::as_str) != Some(HIDDEN_ACT) {
            return None;
        }
        let num_attention_heads = size(value, "num_attention_heads")?;
        Some(Self {
            hidden_size: size(value, "hidden_size")?,
            intermediate_size: size(value, "intermediate_size")?,
            num_hidden_layers: size(value, "num_hidden_layers")?,
            num_attention_heads,
            num_key_value_heads: size(value, "num_key_value_heads")
                .unwrap_or(num_attention_heads),
            max_position_embeddings: size(value, "max_position_embeddings")?,
            rms_norm_eps: real(value, "rms_norm_eps")?,
            vocab_size: size(value, "vocab_size")?,
            tie_word_embeddings: flag(value, "tie_word_embeddings")
                .unwrap_or(TIE_WORD_EMBEDDINGS),
            logit_scale: real(value, "logit_scale").unwrap_or(LOGIT_SCALE),
        })
    }
}
