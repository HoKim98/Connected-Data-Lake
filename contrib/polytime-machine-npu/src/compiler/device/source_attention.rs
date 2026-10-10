//! Source-order split BF16 online attention inside one NPU task.

mod separate;

impl NativeSplitBf16OnlineAttention {
    /// Leaf lowering for the source `attention_separate` and
    /// `scatter_key_value` records of each marked closure.
    pub(crate) fn source_leaf_lowering()
    -> Box<dyn crate::compiler::descriptor::LeafLowering> {
        Box::new(separate::SeparateAttentionLeaves)
    }
}

#[derive(Copy, Clone, Debug, PartialEq)]
pub(crate) struct NativeSplitBf16OnlineAttention {
    pub(crate) capacity_tokens: u64,
    pub(crate) key_heads: u64,
    pub(crate) head_width: u64,
    pub(crate) query_heads: u64,
    pub(crate) scale: f32,
}

impl NativeSplitBf16OnlineAttention {}
