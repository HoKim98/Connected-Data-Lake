//! The literals of the Qwen2 reference: the activation `Qwen2MLP` admits,
//! the `Qwen2Config` defaults a `config.json` leaves open, the rotary layout
//! of `Qwen2Attention` and the default system message of the published chat
//! template.

/// `Qwen2MLP`'s one activation (`hidden_act`).
pub const HIDDEN_ACT: &str = "silu";
/// `Qwen2Attention`'s rotary layout: `is_neox_style=True`.
pub const IS_NEOX_STYLE: bool = true;
/// `getattr(config, "logit_scale", 1.0)`.
pub const LOGIT_SCALE: f64 = 1.0;
/// The system message `chat_template.jinja` opens a conversation with when
/// its first message carries another role.
pub const SYSTEM: &str =
    "You are Qwen, created by Alibaba Cloud. You are a helpful assistant.";
/// `Qwen2Config.tie_word_embeddings`.
pub const TIE_WORD_EMBEDDINGS: bool = false;
