//! `LlamaConfig`: the decoder shape the checkpoint's `config.json` states.

use cdl_model_ai_inference::config::{Config, Value, flag, real, size};

use cdl_model_ai_inference::layer::Rope;

use crate::consts::*;

/// The fields the forward pass reads.
pub struct LlamaConfig {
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
    /// Width of one attention head.
    pub head_dim: usize,
    /// Fraction of each head rotated.
    pub partial_rotary_factor: f64,
    /// Official frequency scaling for checkpoints that initialize their cache.
    pub rope: Rope,
    /// Bias on every attention projection.
    pub attention_bias: bool,
    /// Bias on the MLP projections.
    pub mlp_bias: bool,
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

impl Config for LlamaConfig {
    fn parse(value: &Value) -> Option<Self> {
        // LlamaMLP: if hidden_act != "silu": raise ValueError
        if value.get("hidden_act").and_then(Value::as_str) != Some(HIDDEN_ACT) {
            return None;
        }
        if let Some(quantization) =
            value.get("quantization_config").filter(|q| !q.is_null())
        {
            if quantization["quant_method"].as_str()? != "compressed-tensors" {
                return None;
            }
            for group in quantization["config_groups"].as_object()?.values() {
                let activation = &group["input_activations"];
                let weight = &group["weights"];
                if activation["dynamic"].as_bool()? != true
                    || activation["num_bits"].as_u64()? != 8
                    || activation["type"].as_str()? != "float"
                    || activation["symmetric"].as_bool()? != true
                    || weight["num_bits"].as_u64()? != 8
                    || weight["type"].as_str()? != "float"
                    || weight["symmetric"].as_bool()? != true
                {
                    return None;
                }
            }
        }
        let num_attention_heads = size(value, "num_attention_heads")?;
        let hidden_size = size(value, "hidden_size")?;
        Some(Self {
            hidden_size,
            // 원문 language/architecture/llama.py:194-197; CPU 설정 파싱. cache 초기화에서 사용하는 RoPE.
            rope: Rope::parse(value)?,
            head_dim: size(value, "head_dim")
                .or_else(|| hidden_size.checked_div(num_attention_heads))?,
            partial_rotary_factor: real(value, "partial_rotary_factor")
                .unwrap_or(1.0),
            attention_bias: flag(value, "attention_bias").unwrap_or(false)
                || flag(value, "bias").unwrap_or(false),
            mlp_bias: flag(value, "mlp_bias").unwrap_or(false),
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
