//! `GptOssConfig`: the decoder shape the checkpoint's `config.json` states.
//!
//! 원문 좌표:
//! HFC = transformers v4.55.0 models/gpt_oss/configuration_gpt_oss.py.
//! HF = transformers v4.55.0 models/gpt_oss/modeling_gpt_oss.py.
//! GPT = furiosa/models/language/architecture/gpt_oss.py.
//! ACT = furiosa/models/core/operators/activation.py.
//! 실행 장치: 아래 호출은 호스트 CPU가 config.json을 해석하는 일이다. 공식
//! FXB는 같은 값을 manifest.json의 model 키에 담는다.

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
        // HFC:53,75 self.hidden_size = hidden_size · GPT:295
        let hidden_size = size(value, "hidden_size")?;
        // HFC:56,78 self.num_attention_heads = … · GPT:305
        let num_attention_heads = size(value, "num_attention_heads")?;
        // HFC:50,77 self.num_hidden_layers = … · GPT:448
        let num_hidden_layers = size(value, "num_hidden_layers")?;
        // HFC:96-98 ["sliding_attention" if bool((i + 1) % 2) else
        // "full_attention" for i in range(num_hidden_layers)] · GPT:302
        let sliding = match strings(value, "layer_types") {
            // HFC:94 self.layer_types = layer_types · GPT:302 == "sliding_…"
            Some(types) => types
                // HFC:94 self.layer_types = layer_types
                // CPU: layer 종류 목록.
                .into_iter()
                // GPT:302 == "sliding_attention"
                // CPU: 층마다 sliding 여부.
                .map(|kind| kind == SLIDING_ATTENTION)
                // HFC:94 self.layer_types = layer_types
                // CPU: Vec으로 수집.
                .collect(),
            // HFC:95-98 layer_types의 기본 목록 · GPT:302
            None => {
                // HFC:96-98 bool((i + 1) % 2) for i in range(…)
                // CPU: 짝수 층이 sliding.
                (0..num_hidden_layers).map(|layer| layer % 2 == 0).collect()
            }
        };
        // HFC:74-111 GptOssConfig.__init__ 필드 · GPT:295-298
        Some(Self {
            hidden_size,
            // HFC:54,76 self.intermediate_size = … · GPT:323
            intermediate_size: size(value, "intermediate_size")?,
            num_hidden_layers,
            num_attention_heads,
            // HFC:57,86 self.num_key_value_heads = … · GPT:306
            num_key_value_heads: size(value, "num_key_value_heads")
                // HFC:83-84 num_key_value_heads = num_attention_heads
                .unwrap_or(num_attention_heads),
            // HFC:55,93 self.head_dim = head_dim · GPT:307
            head_dim: size(value, "head_dim")
                // HFC:93 hidden_size // num_attention_heads · GPT:170
                .or_else(|| hidden_size.checked_div(num_attention_heads))?,
            // HFC:51,79 self.num_local_experts = … · GPT:320
            num_local_experts: size(value, "num_local_experts")?,
            // HFC:67,81 self.num_experts_per_tok = … · GPT:321
            num_experts_per_tok: size(value, "num_experts_per_tok")
                // original/config.json "experts_per_token" · GPT:321
                .or_else(|| size(value, "experts_per_token"))?,
            // HFC:64,89 self.rms_norm_eps = rms_norm_eps · GPT:340
            rms_norm_eps: real(value, "rms_norm_eps")?,
            // HFC:58,80 self.sliding_window = sliding_window · GPT:308
            sliding_window: size(value, "sliding_window")
                // HFC:58 sliding_window: int = 128
                .unwrap_or(SLIDING_WINDOW),
            sliding,
            // HFC:59,65,90-91 rope_theta·rope_scaling · GPT:296-297
            rope: Rope::parse(value)?,
            // HFC:107 self.attention_bias = True · GPT:313
            attention_bias: flag(value, "attention_bias")
                // HFC:107 self.attention_bias = True
                .unwrap_or(ATTENTION_BIAS),
            // HFC:52,74 self.vocab_size = vocab_size · GPT:432
            vocab_size: size(value, "vocab_size")?,
            // HFC:63,108 self.max_position_embeddings = … · GPT:298
            max_position_embeddings: size(value, "max_position_embeddings")?,
            // HF:74 self.limit = 7.0 · ACT:246 limit or self.default_limit
            swiglu_limit: real(value, "swiglu_limit").unwrap_or(SWIGLU_LIMIT),
        })
    }
}
