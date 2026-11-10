//! Defaults of the Furiosa Llama definition.

/// The quantization `type` of float activations and weights (QCT:106-111).
pub const FLOAT: &str = "float";
pub const HIDDEN_ACT: &str = "silu";
pub const IS_NEOX_STYLE: bool = true;
pub const LOGIT_SCALE: f64 = 1.0;
pub const TIE_WORD_EMBEDDINGS: bool = false;
