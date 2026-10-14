//! The literals of the GPT-OSS reference: `GptOssExperts.alpha` and the
//! `GptOssConfig` defaults a `config.json` leaves open.

/// `GptOssExperts.alpha`: the gate scale of the clamped gated activation.
pub const ALPHA: f64 = 1.702;
/// `GptOssConfig.attention_bias`.
pub const ATTENTION_BIAS: bool = true;
/// The `layer_types` entry of a sliding-window layer.
pub const SLIDING_ATTENTION: &str = "sliding_attention";
/// `GptOssConfig.sliding_window`.
pub const SLIDING_WINDOW: usize = 128;
/// `GptOssConfig.swiglu_limit`.
pub const SWIGLU_LIMIT: f64 = 7.0;
