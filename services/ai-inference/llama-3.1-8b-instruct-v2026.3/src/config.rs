//! `LlamaConfig`: the decoder shape the checkpoint's `config.json` states.
//!
//! LLAMA = furiosa/models/language/architecture/llama.py. QCT =
//! core/quantization/configs/compressed_tensors.py, QUTILS =
//! core/quantization/utils.py, CLOAD = common/load/config_loader.py. 아래
//! 호출은 호스트 CPU가 config.json을 해석하는 일이다. 공식 artifact는 같은
//! 값을 artifact.json `hf_configs`에 담는다.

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
        // LLAMA:87 if hidden_act != "silu": raise ValueError(...)
        // CPU: config.json 문자열 필드 하나.
        if value.get("hidden_act").and_then(Value::as_str) != Some(HIDDEN_ACT) {
            return None;
        }
        // LLAMA:265 quant_config: Optional[QuantizationConfig]
        // CPU: config.json의 quantization_config 필드.
        if let Some(quantization) =
            // CLOAD:20 getattr(…, "quantization_config", None)
            // CPU: config.json의 quantization_config 필드(null 제외).
            value.get("quantization_config").filter(|q| !q.is_null())
        {
            // QUTILS:30 elif quant_method == "compressed-tensors":
            // CPU: quant_method 문자열 비교.
            if quantization["quant_method"].as_str()? != "compressed-tensors" {
                return None;
            }
            // QCT:95-99 config_groups = config.get("config_groups", {})
            // CPU: config_groups의 각 group.
            for group in quantization["config_groups"].as_object()?.values() {
                let activation = &group["input_activations"];
                let weight = &group["weights"];
                // QCT:115 activation_dynamic = activations_config.get(…)
                // CPU: 활성화 dynamic 플래그.
                if !activation["dynamic"].as_bool()?
                    // QCT:111 activations_config = group_config.get(…)
                    // CPU: 활성화 num_bits 8.
                    || activation["num_bits"].as_u64()? != 8
                    // QCT:111 activations_config  ("type": "float")
                    // CPU: 활성화 type float.
                    || activation["type"].as_str()? != "float"
                    // QCT:111 activations_config  ("symmetric": true)
                    // CPU: 활성화 symmetric.
                    || !activation["symmetric"].as_bool()?
                    // QCT:106 weights_config = group_config.get("weights", {})
                    // CPU: 가중치 num_bits 8.
                    || weight["num_bits"].as_u64()? != 8
                    // QCT:106 weights_config  ("type": "float")
                    // CPU: 가중치 type float.
                    || weight["type"].as_str()? != "float"
                    // QCT:106 weights_config  ("symmetric": true)
                    // CPU: 가중치 symmetric.
                    || !weight["symmetric"].as_bool()?
                {
                    return None;
                }
            }
        }
        // LLAMA:296 num_heads=config.num_attention_heads
        // CPU: config.json 필드 하나.
        let num_attention_heads = size(value, "num_attention_heads")?;
        // LLAMA:274 self.hidden_size = config.hidden_size
        // CPU: config.json 필드 하나.
        let hidden_size = size(value, "hidden_size")?;
        // LLAMA:269-273 assert config.hidden_size … (필수 필드)
        // CPU: config.json 필드 묶음.
        Some(Self {
            hidden_size,
            // LLAMA:277-278 rope_theta·rope_scaling = …(config)
            // CPU: config.json의 RoPE 필드. cache 초기화가 사용.
            rope: Rope::parse(value)?,
            // LLAMA:298 head_dim=getattr(config, "head_dim", None)
            // CPU: config.json 필드 하나.
            head_dim: size(value, "head_dim")
                // LLAMA:149 head_dim or self.hidden_size // self.num_heads
                // CPU: 정수 나눗셈.
                .or_else(|| hidden_size.checked_div(num_attention_heads))?,
            // LLAMA:152 getattr(config, "partial_rotary_factor", 1)
            // CPU: config.json 필드 하나.
            partial_rotary_factor: real(value, "partial_rotary_factor")
                // LLAMA:152 기본값 1
                // CPU: 기본값.
                .unwrap_or(1.0),
            // LLAMA:288-289 getattr(config, "attention_bias", False) or …
            // CPU: config.json 필드 둘.
            attention_bias: flag(value, "attention_bias").unwrap_or(false)
                // LLAMA:288-289 … or getattr(config, "bias", False)
                // CPU: config.json의 bias 필드.
                || flag(value, "bias").unwrap_or(false),
            // LLAMA:291 mlp_bias = getattr(config, "mlp_bias", False)
            // CPU: config.json 필드 하나.
            mlp_bias: flag(value, "mlp_bias").unwrap_or(false),
            // LLAMA:311 intermediate_size=config.intermediate_size
            // CPU: config.json 필드 하나.
            intermediate_size: size(value, "intermediate_size")?,
            // LLAMA:417 num_layers=config.num_hidden_layers
            // CPU: config.json 필드 하나.
            num_hidden_layers: size(value, "num_hidden_layers")?,
            num_attention_heads,
            // LLAMA:275 config.num_key_value_heads or …
            // CPU: config.json 필드 하나.
            num_key_value_heads: size(value, "num_key_value_heads")
                // LLAMA:275 … or config.num_attention_heads
                // CPU: 기본값.
                .unwrap_or(num_attention_heads),
            // LLAMA:285 getattr(config, "max_position_embeddings", 8192)
            // CPU: config.json 필드 하나.
            max_position_embeddings: size(value, "max_position_embeddings")?,
            // LLAMA:317 RMSNorm(self.hidden_size, eps=config.rms_norm_eps)
            // CPU: config.json 필드 하나.
            rms_norm_eps: real(value, "rms_norm_eps")?,
            // LLAMA:410 self.org_vocab_size = config.vocab_size
            // CPU: config.json 필드 하나.
            vocab_size: size(value, "vocab_size")?,
            // LLAMA:543 if self.config.tie_word_embeddings:
            // CPU: config.json 필드 하나.
            tie_word_embeddings: flag(value, "tie_word_embeddings")
                // LLAMA:543 tie_word_embeddings 기본값
                // CPU: 기본값.
                .unwrap_or(TIE_WORD_EMBEDDINGS),
            // LLAMA:545 getattr(self.config, "logit_scale", 1.0)
            // CPU: config.json 필드 하나.
            logit_scale: real(value, "logit_scale").unwrap_or(LOGIT_SCALE),
        })
    }
}
