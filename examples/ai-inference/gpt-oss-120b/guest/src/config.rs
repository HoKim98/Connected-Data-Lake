//! The published GPT-OSS-120B decoder shape.
//!
//! Every constant comes from the model's own `config.json`, which the
//! open-weight release and the FuriosaAI mirror both ship. Holding them as
//! compile-time constants lets the whole forward pass be shape-checked before
//! a single byte of the checkpoint is read.

/// Residual stream width.
pub const WIDTH: usize = 2880;
/// Decoder layers.
pub const LAYERS: usize = 36;
/// Query heads.
pub const QUERY_HEADS: usize = 64;
/// Key and value heads; the layout is grouped-query.
pub const KEY_HEADS: usize = 8;
/// Width of one attention head.
pub const HEAD: usize = 64;
/// Experts held per layer.
pub const EXPERTS: usize = 128;
/// Experts one token activates.
pub const ACTIVE_EXPERTS: usize = 4;
/// Width of one expert's hidden branch.
pub const EXPERT_HIDDEN: usize = 2880;
/// Token vocabulary.
pub const VOCAB: usize = 201_088;
/// Sliding attention window, applied on alternating layers.
pub const SLIDING_WINDOW: usize = 128;
/// Rotary frequency base.
pub const ROPE_THETA: f32 = 150_000.0;
/// Rotary interpolation factor.
pub const ROPE_FACTOR: f32 = 32.0;
/// Context length the rotary frequencies were trained at.
pub const ROPE_ORIGINAL_CONTEXT: f32 = 4096.0;
/// Fast rotary correction bound.
pub const ROPE_BETA_FAST: f32 = 32.0;
/// Slow rotary correction bound.
pub const ROPE_BETA_SLOW: f32 = 1.0;
/// Context length the released weights reach.
pub const MAX_POSITIONS: usize = 131_072;
/// Gate scale inside the clamped gated activation.
pub const SWIGLU_ALPHA: f32 = 1.702;
/// Saturation bound inside the clamped gated activation.
pub const SWIGLU_LIMIT: f32 = 7.0;
/// Normalization floor.
pub const RMS_EPSILON: f32 = 1e-5;
/// Total parameter count the release publishes.
pub const PARAMETERS: u64 = 116_829_156_672;
/// Parameters one token activates.
pub const ACTIVE_PARAMETERS: u64 = 5_130_000_000;

/// Layers whose attention reads the sliding window rather than the whole
/// prefix. The release alternates, starting with the window on layer zero.
pub const fn windowed(layer: usize) -> bool {
    layer % 2 == 0
}

/// The attention score scale: one over the square root of the head width.
pub const SCORE_SCALE: f32 = 0.125;
