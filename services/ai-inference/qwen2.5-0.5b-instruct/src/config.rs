//! `Qwen2Config`: the decoder shape the checkpoint's `config.json` states.
//!
//! Q2 = furiosa/models/language/architecture/qwen2.py. The calls below run
//! on the host CPU, which reads config.json; the official artifact holds
//! the same values in artifact.json `hf_configs`.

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
        // Q2:85 if hidden_act != "silu": raise ValueError(...)
        // CPU: one string field of config.json.
        if value.get("hidden_act").and_then(Value::as_str) != Some(HIDDEN_ACT) {
            return None;
        }
        // Q2:266 num_heads=config.num_attention_heads
        // CPU: one field of config.json.
        let num_attention_heads = size(value, "num_attention_heads")?;
        // Q2:247-253 assert config.hidden_size … (the required fields)
        // CPU: the fields of config.json.
        Some(Self {
            // Q2:255 self.hidden_size = config.hidden_size
            // CPU: one field of config.json.
            hidden_size: size(value, "hidden_size")?,
            // Q2:278 intermediate_size=config.intermediate_size
            // CPU: one field of config.json.
            intermediate_size: size(value, "intermediate_size")?,
            // Q2:395 num_layers=config.num_hidden_layers
            // CPU: one field of config.json.
            num_hidden_layers: size(value, "num_hidden_layers")?,
            num_attention_heads,
            // Q2:267 num_kv_heads=config.num_key_value_heads
            // CPU: one field of config.json.
            num_key_value_heads: size(value, "num_key_value_heads")
                // Q2:267 num_key_value_heads (the heads where it is absent)
                // CPU: one fallback.
                .unwrap_or(num_attention_heads),
            // Q2:268 max_position_embeddings=config.max_position_embeddings
            // CPU: one field of config.json.
            max_position_embeddings: size(value, "max_position_embeddings")?,
            // Q2:283 RMSNorm(self.hidden_size, eps=config.rms_norm_eps)
            // CPU: one field of config.json.
            rms_norm_eps: real(value, "rms_norm_eps")?,
            // Q2:368 self.org_vocab_size = config.vocab_size
            // CPU: one field of config.json.
            vocab_size: size(value, "vocab_size")?,
            // Q2:527 if self.config.tie_word_embeddings:
            // CPU: one field of config.json.
            tie_word_embeddings: flag(value, "tie_word_embeddings")
                // Q2:527 tie_word_embeddings (Qwen2Config default)
                // CPU: one fallback.
                .unwrap_or(TIE_WORD_EMBEDDINGS),
            // Q2:529 logit_scale = getattr(self.config, "logit_scale", 1.0)
            // CPU: one field of config.json.
            logit_scale: real(value, "logit_scale").unwrap_or(LOGIT_SCALE),
        })
    }
}
