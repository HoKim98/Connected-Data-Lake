//! Bounded BF16 dense → ReLU → dense inference, with device-resident tensors.
use super::{dot, task};
use crate::Result;

pub const TASK_BYTES: usize = dot::TASK_BYTES * 2 + 1792;

/// Device windows for a 16-input, 8-hidden, 8-output network without bias.
/// All addresses are PE-visible DRAM and must be distinct and 32-byte aligned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mlp16x8x8 {
    pub input: u64,
    pub output: u64,
    pub preactivation: u64,
    /// 32 bytes: eight BF16 activations followed by eight zero BF16 values.
    /// The caller writes zero into the last 16 bytes before the first launch.
    /// The task preserves that padding, so it holds zero across launches.
    pub hidden: u64,
    /// 2048 bytes from `dot::pack_weights` for the first 8×16 matrix.
    pub first_weights: u64,
    /// 2048 bytes for the second 8×16 matrix. The first eight columns
    /// multiply the nonzero hidden inputs, and the caller writes zero into
    /// the other columns.
    pub second_weights: u64,
}

impl Mlp16x8x8 {
    /// One firmware launch drives three ordered native tensor kernels and
    /// returns eight FP32 logits, with every intermediate value resident on
    /// the accelerator. The finite, exact-BF16 numerical domain and the
    /// exclusive PE and SRAM ownership match the component kernels. The
    /// shape stays fixed at sixteen inputs, eight hidden units and eight
    /// outputs, which is the extent of the claim this encoder makes.
    pub fn encode(self) -> Result<[u8; TASK_BYTES]> {
        dot::validate_windows(&[
            (self.input, 32),
            (self.output, 32),
            (self.preactivation, 32),
            (self.hidden, 32),
            (self.first_weights, 2048),
            (self.second_weights, 2048),
        ])?;
        let mut first =
            dot::task(self.input, self.first_weights, self.preactivation)?;
        let mut activation =
            task::relu_bf16_8(self.preactivation, self.hidden)?;
        let last = dot::task(self.hidden, self.second_weights, self.output)?;
        link(&mut first, dot::EXIT_OFFSET, 3584);
        link(&mut activation, 0x1e0, 1792);
        let mut bytes = [0; TASK_BYTES];
        bytes[..3584].copy_from_slice(&first);
        bytes[3584..5376].copy_from_slice(&activation);
        bytes[5376..].copy_from_slice(&last);
        Ok(bytes)
    }
}

pub(crate) fn link(bytes: &mut [u8], exit: usize, length: u32) {
    // Both kernels restore their stack before this point. Abort on error;
    // otherwise branch over embedded descriptors/config to the next kernel.
    // A window or a branch distance outside range leaves the bytes alone, so
    // the caller keeps a task image it can inspect.
    let Ok(offset) = u32::try_from(exit) else {
        return;
    };
    let Some(distance) =
        length.checked_sub(offset).and_then(|span| span.checked_sub(4))
    else {
        return;
    };
    let Some(window) = bytes.get_mut(exit..exit + 12) else {
        return;
    };
    for (out, word) in window
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip([0xb5000040_u32, 0x14000000 | (distance / 4), 0xd61f0120])
    {
        out.copy_from_slice(&word.to_le_bytes());
    }
}

/// Caller-owned 64 KiB DRAM window the architecture probe publishes into.
/// The window sits above every other probe arena, so architecture cases and
/// other hardware probes keep separate device memory.
pub const ARCHITECTURE_PROBE_WINDOW: u64 = 0xc010_9a00_00;

/// Device address the architecture probe uploads its identity record to.
pub const ARCHITECTURE_PROBE_SOURCE: u64 = ARCHITECTURE_PROBE_WINDOW;

/// Device address a Tensor DMA task republishes the identity record at.
/// The probe reads this address back, so every case leaves a device-resident
/// receipt of the architecture it ran.
pub const ARCHITECTURE_PROBE_RESULT: u64 = ARCHITECTURE_PROBE_WINDOW + 0x8000;

/// Byte length of the architecture identity record a case publishes.
pub const IDENTITY_BYTES: usize = 32;

/// Query and key head layout an architecture projects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttentionShape {
    /// One key and value head serves each query head.
    MultiHead,
    /// A group of query heads shares one key and value head.
    GroupedQuery,
    /// Every query head shares a single key and value head.
    MultiQuery,
    /// A compressed latent carries keys and values beside a decoupled rotary
    /// key that every head shares.
    MultiHeadLatent,
    /// A gated diagonal recurrence mixes tokens in place of softmax attention.
    GatedRecurrent,
}

impl AttentionShape {
    /// Every head layout the decoder covers.
    pub const ALL: [Self; 5] = [
        Self::MultiHead,
        Self::GroupedQuery,
        Self::MultiQuery,
        Self::MultiHeadLatent,
        Self::GatedRecurrent,
    ];

    /// The name evidence rows carry for this layout.
    pub const fn label(self) -> &'static str {
        match self {
            Self::MultiHead => "multi-head",
            Self::GroupedQuery => "grouped-query",
            Self::MultiQuery => "multi-query",
            Self::MultiHeadLatent => "multi-head-latent",
            Self::GatedRecurrent => "gated-recurrent",
        }
    }

    /// The position this layout holds in `ALL`, which the identity record
    /// carries to device memory.
    pub const fn code(self) -> u8 {
        match self {
            Self::MultiHead => 0,
            Self::GroupedQuery => 1,
            Self::MultiQuery => 2,
            Self::MultiHeadLatent => 3,
            Self::GatedRecurrent => 4,
        }
    }
}

/// Token mixer a block runs in place of, or beside, softmax attention.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mixer {
    /// Softmax attention under the head layout the architecture names.
    Attention,
    /// A gated delta recurrence carrying a matrix state per value head.
    GatedDelta,
    /// A selective scan carrying a diagonal state per head.
    SelectiveScan,
    /// A gated causal convolution over a short window of positions.
    ShortConv,
    /// Attention whose keys and values come from an image encoder.
    CrossAttention,
}

impl Mixer {
    /// Every token mixer the decoder covers.
    pub const ALL: [Self; 5] = [
        Self::Attention,
        Self::GatedDelta,
        Self::SelectiveScan,
        Self::ShortConv,
        Self::CrossAttention,
    ];

    /// The name evidence rows carry for this mixer.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Attention => "attention",
            Self::GatedDelta => "gated-delta",
            Self::SelectiveScan => "selective-scan",
            Self::ShortConv => "short-conv",
            Self::CrossAttention => "cross-attention",
        }
    }

    /// The position this value holds in `ALL`.
    pub const fn code(self) -> u8 {
        match self {
            Self::Attention => 0,
            Self::GatedDelta => 1,
            Self::SelectiveScan => 2,
            Self::ShortConv => 3,
            Self::CrossAttention => 4,
        }
    }

    /// True when the mixer carries a state across positions.
    pub const fn recurrent(self) -> bool {
        matches!(self, Self::GatedDelta | Self::SelectiveScan | Self::ShortConv)
    }
}

/// Normalization an architecture applies to each query and key head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeadNorm {
    /// Heads reach the score product with their projected values.
    Absent,
    /// Each head divides by its own root mean square and scales by a weight.
    RmsNorm,
    /// Each head centers, divides by its own deviation, and scales.
    LayerNorm,
    /// Each head divides by its own root mean square and scales by one plus a
    /// learned weight.
    RmsNormUnitOffset,
    /// Query and key heads divide by their own root mean square and scale by
    /// a learned weight, and value heads divide by their own root mean square
    /// and scale by one.
    RmsNormWithValue,
    /// The whole query projection and the whole key projection each divide by
    /// their own root mean square and scale by a learned weight.
    RmsNormProjection,
    /// Each head divides by its own root mean square and reads no learned
    /// weight.
    RmsNormUnweighted,
}

impl HeadNorm {
    /// Every head normalization the decoder covers.
    pub const ALL: [Self; 7] = [
        Self::Absent,
        Self::RmsNorm,
        Self::LayerNorm,
        Self::RmsNormUnitOffset,
        Self::RmsNormWithValue,
        Self::RmsNormProjection,
        Self::RmsNormUnweighted,
    ];

    /// The name evidence rows carry for this head normalization.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::RmsNorm => "rms-norm",
            Self::LayerNorm => "layer-norm",
            Self::RmsNormUnitOffset => "rms-norm-unit-offset",
            Self::RmsNormWithValue => "rms-norm-with-value",
            Self::RmsNormProjection => "rms-norm-projection",
            Self::RmsNormUnweighted => "rms-norm-unweighted",
        }
    }

    /// The position this value holds in `ALL`.
    pub const fn code(self) -> u8 {
        match self {
            Self::Absent => 0,
            Self::RmsNorm => 1,
            Self::LayerNorm => 2,
            Self::RmsNormUnitOffset => 3,
            Self::RmsNormWithValue => 4,
            Self::RmsNormProjection => 5,
            Self::RmsNormUnweighted => 6,
        }
    }

    /// True when one learned weight covers the whole projection instead of
    /// one head.
    pub const fn projection_wide(self) -> bool {
        matches!(self, Self::RmsNormProjection)
    }

    /// True when the value heads divide by their own root mean square.
    pub const fn normalizes_values(self) -> bool {
        matches!(self, Self::RmsNormWithValue)
    }

    /// True when the head normalization reads no learned weight.
    pub const fn unweighted(self) -> bool {
        matches!(self, Self::RmsNormUnweighted)
    }
}

/// Hidden-state normalization an architecture applies around each block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Normalization {
    /// Root mean square scaling by a learned weight.
    RmsNorm,
    /// Root mean square scaling by one plus a learned weight.
    RmsNormUnitOffset,
    /// Mean subtraction, deviation scaling, learned weight and learned bias.
    LayerNorm,
    /// Mean subtraction, deviation scaling and a learned weight alone.
    LayerNormWithoutBias,
    /// Mean subtraction, deviation scaling, one plus a learned weight, and a
    /// learned bias.
    LayerNormUnitOffset,
}

impl Normalization {
    /// Every hidden-state normalization the decoder covers.
    pub const ALL: [Self; 5] = [
        Self::RmsNorm,
        Self::RmsNormUnitOffset,
        Self::LayerNorm,
        Self::LayerNormWithoutBias,
        Self::LayerNormUnitOffset,
    ];

    /// The name evidence rows carry for this normalization.
    pub const fn label(self) -> &'static str {
        match self {
            Self::RmsNorm => "rms-norm",
            Self::RmsNormUnitOffset => "rms-norm-unit-offset",
            Self::LayerNorm => "layer-norm",
            Self::LayerNormWithoutBias => "layer-norm-without-bias",
            Self::LayerNormUnitOffset => "layer-norm-unit-offset",
        }
    }

    /// The position this value holds in `ALL`.
    pub const fn code(self) -> u8 {
        match self {
            Self::RmsNorm => 0,
            Self::RmsNormUnitOffset => 1,
            Self::LayerNorm => 2,
            Self::LayerNormWithoutBias => 3,
            Self::LayerNormUnitOffset => 4,
        }
    }

    /// True when the operator centers each value on the mean of its vector.
    pub const fn centers(self) -> bool {
        matches!(
            self,
            Self::LayerNorm
                | Self::LayerNormWithoutBias
                | Self::LayerNormUnitOffset
        )
    }

    /// True when the operator reads a learned bias beside its weight.
    pub const fn offsets(self) -> bool {
        matches!(self, Self::LayerNorm | Self::LayerNormUnitOffset)
    }
}

/// Arrangement of normalization and residual addition inside a block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResidualForm {
    /// Each branch normalizes its input and adds its output to the residual.
    PreNorm,
    /// Pre-norm with a learned multiplier on each branch output.
    PreNormScaled,
    /// Pre-norm with a second normalization on each branch output.
    SandwichNorm,
    /// Attention and feed-forward read one normalization and share one sum.
    ParallelBlock,
    /// Attention and feed-forward each read their own normalization of the
    /// block input and share one sum.
    ParallelBlockSplitNorm,
    /// Each branch reads the residual and normalizes its own output.
    PostNorm,
    /// Each branch joins the residual and the sum reads one normalization.
    PostNormSum,
    /// Parallel streams predict the block input, correct it against the block
    /// output, and a gated per-layer embedding joins every stream but the
    /// active one.
    AltUpPerLayer,
}

impl ResidualForm {
    /// Every residual arrangement the decoder covers.
    pub const ALL: [Self; 8] = [
        Self::PreNorm,
        Self::PreNormScaled,
        Self::SandwichNorm,
        Self::ParallelBlock,
        Self::PostNorm,
        Self::AltUpPerLayer,
        Self::ParallelBlockSplitNorm,
        Self::PostNormSum,
    ];

    /// The name evidence rows carry for this arrangement.
    pub const fn label(self) -> &'static str {
        match self {
            Self::PreNorm => "pre-norm",
            Self::PreNormScaled => "pre-norm-scaled",
            Self::SandwichNorm => "sandwich-norm",
            Self::ParallelBlock => "parallel-block",
            Self::PostNorm => "post-norm",
            Self::AltUpPerLayer => "alt-up-per-layer",
            Self::ParallelBlockSplitNorm => "parallel-block-split-norm",
            Self::PostNormSum => "post-norm-sum",
        }
    }

    /// The position this value holds in `ALL`.
    pub const fn code(self) -> u8 {
        match self {
            Self::PreNorm => 0,
            Self::PreNormScaled => 1,
            Self::SandwichNorm => 2,
            Self::ParallelBlock => 3,
            Self::PostNorm => 4,
            Self::AltUpPerLayer => 5,
            Self::ParallelBlockSplitNorm => 6,
            Self::PostNormSum => 7,
        }
    }

    /// True when attention and the feed-forward branch read the block input
    /// and join the residual in one sum.
    pub const fn parallel(self) -> bool {
        matches!(self, Self::ParallelBlock | Self::ParallelBlockSplitNorm)
    }

    /// True when the block reads a second normalization around each branch
    /// output, which the sandwich and alternating-update arrangements share.
    pub const fn sandwiched(self) -> bool {
        matches!(self, Self::SandwichNorm | Self::AltUpPerLayer)
    }
}

/// Rows an architecture sums into the hidden state before the first block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmbeddingJoin {
    /// The token row, and a learned position row under an absolute scheme,
    /// reach the first block directly.
    Plain,
    /// A learned segment row joins the token and position rows, and one
    /// normalization reads the sum ahead of the first block.
    SegmentAndNorm,
}

impl EmbeddingJoin {
    /// Every embedding arrangement the decoder covers.
    pub const ALL: [Self; 2] = [Self::Plain, Self::SegmentAndNorm];

    /// The name evidence rows carry for this arrangement.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::SegmentAndNorm => "segment-and-norm",
        }
    }

    /// The position this value holds in `ALL`.
    pub const fn code(self) -> u8 {
        match self {
            Self::Plain => 0,
            Self::SegmentAndNorm => 1,
        }
    }

    /// True when a learned segment row joins the embedding sum.
    pub const fn segments(self) -> bool {
        matches!(self, Self::SegmentAndNorm)
    }
}

/// Unit an architecture places between the final state and the vocabulary
/// projection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VocabularyHead {
    /// The final normalization feeds the vocabulary projection directly.
    Projection,
    /// A hidden-to-hidden projection, a bias and a Gaussian-error unit stand
    /// ahead of the final normalization and the vocabulary projection.
    TransformProjection,
}

impl VocabularyHead {
    /// Every vocabulary head the decoder covers.
    pub const ALL: [Self; 2] =
        [Self::Projection, Self::TransformProjection];

    /// The name evidence rows carry for this head.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Projection => "projection",
            Self::TransformProjection => "transform-projection",
        }
    }

    /// The position this value holds in `ALL`.
    pub const fn code(self) -> u8 {
        match self {
            Self::Projection => 0,
            Self::TransformProjection => 1,
        }
    }

    /// True when a hidden-to-hidden transform stands ahead of the projection.
    pub const fn transforms(self) -> bool {
        matches!(self, Self::TransformProjection)
    }
}

/// Token-wise branch an architecture places after attention.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeedForward {
    /// Sigmoid-linear gate times an up projection.
    GatedSilu,
    /// Gaussian-error gate times an up projection.
    GatedGelu,
    /// One up projection, a Gaussian-error unit and one down projection.
    Mlp,
    /// One up projection, a squared rectifier and one down projection.
    MlpSquaredRelu,
    /// One up projection, a tanh-approximated Gaussian-error unit and one
    /// down projection.
    MlpGeluTanh,
    /// Softmax router over experts, top-k selection, renormalized weights.
    MixtureSoftmaxTopK,
    /// Softmax router with top-k experts beside an always-on shared expert.
    MixtureSoftmaxShared,
    /// Sigmoid router with a routing bias, top-k experts and a shared expert.
    MixtureSigmoidShared,
    /// Softmax router over experts whose gate clamps above, whose up
    /// projection clamps to a symmetric bound, and whose product shifts the
    /// up projection by one.
    MixtureClampedSwiglu,
    /// Sigmoid router with a routing bias and top-k experts, with no shared
    /// expert beside them.
    MixtureSigmoid,
    /// Sigmoid weight on one selected expert beside an always-on shared
    /// expert, with no renormalization.
    MixtureSigmoidTopOneShared,
    /// Sigmoid router with a routing bias, top-k experts and a shared
    /// expert, where each expert carries one up projection, a squared
    /// rectifier and one down projection.
    MixtureSigmoidSharedRelu,
}

impl FeedForward {
    /// Every feed-forward branch the decoder covers.
    pub const ALL: [Self; 12] = [
        Self::GatedSilu,
        Self::GatedGelu,
        Self::Mlp,
        Self::MlpSquaredRelu,
        Self::MlpGeluTanh,
        Self::MixtureSoftmaxTopK,
        Self::MixtureSoftmaxShared,
        Self::MixtureSigmoidShared,
        Self::MixtureClampedSwiglu,
        Self::MixtureSigmoid,
        Self::MixtureSigmoidTopOneShared,
        Self::MixtureSigmoidSharedRelu,
    ];

    /// The name evidence rows carry for this branch.
    pub const fn label(self) -> &'static str {
        match self {
            Self::GatedSilu => "gated-silu",
            Self::GatedGelu => "gated-gelu",
            Self::Mlp => "mlp-gelu",
            Self::MlpSquaredRelu => "mlp-squared-relu",
            Self::MlpGeluTanh => "mlp-gelu-tanh",
            Self::MixtureSoftmaxTopK => "mixture-softmax-top-k",
            Self::MixtureSoftmaxShared => "mixture-softmax-shared",
            Self::MixtureSigmoidShared => "mixture-sigmoid-shared",
            Self::MixtureClampedSwiglu => "mixture-clamped-swiglu",
            Self::MixtureSigmoid => "mixture-sigmoid",
            Self::MixtureSigmoidTopOneShared => {
                "mixture-sigmoid-top-one-shared"
            }
            Self::MixtureSigmoidSharedRelu => {
                "mixture-sigmoid-shared-squared-relu"
            }
        }
    }

    /// The position this value holds in `ALL`.
    pub const fn code(self) -> u8 {
        match self {
            Self::GatedSilu => 0,
            Self::GatedGelu => 1,
            Self::Mlp => 2,
            Self::MlpSquaredRelu => 3,
            Self::MlpGeluTanh => 7,
            Self::MixtureSoftmaxTopK => 4,
            Self::MixtureSoftmaxShared => 5,
            Self::MixtureSigmoidShared => 6,
            Self::MixtureClampedSwiglu => 8,
            Self::MixtureSigmoid => 9,
            Self::MixtureSigmoidTopOneShared => 10,
            Self::MixtureSigmoidSharedRelu => 11,
        }
    }

    /// True when the branch reads no gate projection.
    pub const fn ungated(self) -> bool {
        matches!(
            self,
            Self::Mlp
                | Self::MlpSquaredRelu
                | Self::MlpGeluTanh
                | Self::MixtureSigmoidSharedRelu
        )
    }

    /// True when the branch routes tokens through experts.
    pub const fn routed(self) -> bool {
        matches!(
            self,
            Self::MixtureSoftmaxTopK
                | Self::MixtureSoftmaxShared
                | Self::MixtureSigmoidShared
                | Self::MixtureClampedSwiglu
                | Self::MixtureSigmoid
                | Self::MixtureSigmoidTopOneShared
                | Self::MixtureSigmoidSharedRelu
        )
    }

    /// True when the branch adds an always-on shared expert.
    pub const fn shared_expert(self) -> bool {
        matches!(
            self,
            Self::MixtureSoftmaxShared
                | Self::MixtureSigmoidShared
                | Self::MixtureSigmoidTopOneShared
                | Self::MixtureSigmoidSharedRelu
        )
    }

    /// True when the router scores its experts through a logistic sigmoid.
    pub const fn sigmoid_router(self) -> bool {
        matches!(
            self,
            Self::MixtureSigmoidShared
                | Self::MixtureSigmoid
                | Self::MixtureSigmoidTopOneShared
                | Self::MixtureSigmoidSharedRelu
        )
    }

    /// True when the router weights one expert and reads no normalization
    /// over the selected weights.
    pub const fn top_one(self) -> bool {
        matches!(self, Self::MixtureSigmoidTopOneShared)
    }
}

/// Position encoding an architecture applies to queries and keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rotary {
    /// Inverse frequencies from the configured base alone.
    Default,
    /// Positions divided by a constant interpolation factor.
    Linear,
    /// Piecewise frequency interpolation across a low and a high band.
    Llama3,
    /// Ramped interpolation between extrapolated and interpolated bands.
    YaRN,
    /// A base raised by the ratio of the context length to its trained length.
    DynamicNtk,
    /// Rotation over a leading fraction of each head, with the tail unchanged.
    Partial,
    /// One base on windowed layers and another base on full-attention layers.
    LocalGlobal,
    /// Queries and keys reach the score product unrotated.
    NoPositional,
    /// A learned table adds a position vector to the hidden state.
    LearnedAbsolute,
    /// Per-pair frequency factors from a short and a long vector, selected by
    /// the run length.
    LongRope,
    /// Adjacent entries of each head rotate together, with entry two times a
    /// pair paired with the entry after it.
    Interleaved,
    /// Adjacent entries rotate on the windowed layers, and the full-attention
    /// layers reach the score product unrotated.
    InterleavedLocalOnly,
    /// Ramped interpolation across the bands, with adjacent head entries
    /// paired together.
    YaRNInterleaved,
    /// The two halves of each head rotate on the windowed layers, and the
    /// full-attention layers reach the score product unrotated.
    LocalOnly,
    /// Rotation over a leading fraction of each head, with adjacent entries
    /// inside that fraction paired together and the tail unchanged.
    PartialInterleaved,
}

impl Rotary {
    /// Every position encoding the decoder covers.
    pub const ALL: [Self; 15] = [
        Self::Default,
        Self::Linear,
        Self::Llama3,
        Self::YaRN,
        Self::DynamicNtk,
        Self::Partial,
        Self::LocalGlobal,
        Self::NoPositional,
        Self::LearnedAbsolute,
        Self::LongRope,
        Self::Interleaved,
        Self::InterleavedLocalOnly,
        Self::YaRNInterleaved,
        Self::LocalOnly,
        Self::PartialInterleaved,
    ];

    /// The name evidence rows carry for this position encoding.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Linear => "linear",
            Self::Llama3 => "llama3",
            Self::YaRN => "yarn",
            Self::DynamicNtk => "dynamic-ntk",
            Self::Partial => "partial",
            Self::LocalGlobal => "local-global",
            Self::NoPositional => "no-positional",
            Self::LearnedAbsolute => "learned-absolute",
            Self::LongRope => "long-rope",
            Self::Interleaved => "interleaved",
            Self::InterleavedLocalOnly => "interleaved-local-only",
            Self::YaRNInterleaved => "yarn-interleaved",
            Self::LocalOnly => "default-local-only",
            Self::PartialInterleaved => "partial-interleaved",
        }
    }

    /// The position this value holds in `ALL`.
    pub const fn code(self) -> u8 {
        match self {
            Self::Default => 0,
            Self::Linear => 1,
            Self::Llama3 => 2,
            Self::YaRN => 3,
            Self::DynamicNtk => 4,
            Self::Partial => 5,
            Self::LocalGlobal => 6,
            Self::NoPositional => 7,
            Self::LearnedAbsolute => 8,
            Self::LongRope => 9,
            Self::Interleaved => 10,
            Self::InterleavedLocalOnly => 11,
            Self::YaRNInterleaved => 12,
            Self::LocalOnly => 13,
            Self::PartialInterleaved => 14,
        }
    }

    /// True when the scheme rotates query and key pairs.
    pub const fn rotates(self) -> bool {
        !matches!(self, Self::NoPositional | Self::LearnedAbsolute)
    }

    /// True when the scheme pairs adjacent head entries instead of the two
    /// halves of each head.
    pub const fn adjacent_pairs(self) -> bool {
        matches!(
            self,
            Self::Interleaved
                | Self::InterleavedLocalOnly
                | Self::YaRNInterleaved
                | Self::PartialInterleaved
        )
    }

    /// True when the scheme ramps between the extrapolated and interpolated
    /// frequency bands.
    pub const fn ramped(self) -> bool {
        matches!(self, Self::YaRN | Self::YaRNInterleaved)
    }

    /// True when the rotation reaches the windowed layers alone.
    pub const fn local_rotary_only(self) -> bool {
        matches!(self, Self::InterleavedLocalOnly | Self::LocalOnly)
    }
}

/// Set of positions each query attends to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mask {
    /// Every position up to and including the query position.
    Causal,
    /// The most recent window of positions ending at the query position.
    SlidingWindow,
    /// A window on even layers and the full causal set on odd layers.
    AlternatingSlidingWindow,
    /// Every position in the sequence.
    Bidirectional,
    /// A window on the layers the published layer type list names, and the
    /// full causal set on the layers it leaves out. The run carries the
    /// published list, so the per-layer answer comes from the plan.
    SlidingWindowPattern,
    /// Every position inside the query position's own chunk, up to and
    /// including the query position.
    Chunked,
}

impl Mask {
    /// Every attention mask the decoder covers.
    pub const ALL: [Self; 6] = [
        Self::Causal,
        Self::SlidingWindow,
        Self::AlternatingSlidingWindow,
        Self::Bidirectional,
        Self::SlidingWindowPattern,
        Self::Chunked,
    ];

    /// The name evidence rows carry for this mask.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Causal => "causal",
            Self::SlidingWindow => "sliding-window",
            Self::AlternatingSlidingWindow => "alternating-sliding-window",
            Self::Bidirectional => "bidirectional",
            Self::SlidingWindowPattern => "sliding-window-pattern",
            Self::Chunked => "chunked",
        }
    }

    /// The position this value holds in `ALL`.
    pub const fn code(self) -> u8 {
        match self {
            Self::Causal => 0,
            Self::SlidingWindow => 1,
            Self::AlternatingSlidingWindow => 2,
            Self::Bidirectional => 3,
            Self::SlidingWindowPattern => 4,
            Self::Chunked => 5,
        }
    }

    /// True when layer `layer` limits attention to its own block of
    /// positions, which the window and the chunk each name.
    pub const fn windowed(self, layer: usize) -> bool {
        match self {
            Self::SlidingWindow => true,
            Self::AlternatingSlidingWindow => layer % 2 == 0,
            Self::Chunked => true,
            Self::Causal
            | Self::Bidirectional
            | Self::SlidingWindowPattern => false,
        }
    }

    /// True when some layer of this mask limits attention to a window.
    pub const fn windows(self) -> bool {
        matches!(
            self,
            Self::SlidingWindow
                | Self::AlternatingSlidingWindow
                | Self::SlidingWindowPattern
        )
    }
}

/// Treatment an architecture gives attention scores before the softmax.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttentionLogits {
    /// Scaled scores reach the softmax directly.
    Plain,
    /// A hyperbolic tangent bounds each score to a configured cap.
    SoftCap,
    /// A learned per-head sink joins the softmax denominator.
    Sink,
}

impl AttentionLogits {
    /// Every score treatment the decoder covers.
    pub const ALL: [Self; 3] = [Self::Plain, Self::SoftCap, Self::Sink];

    /// The name evidence rows carry for this score treatment.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::SoftCap => "soft-cap",
            Self::Sink => "sink",
        }
    }

    /// The position this value holds in `ALL`.
    pub const fn code(self) -> u8 {
        match self {
            Self::Plain => 0,
            Self::SoftCap => 1,
            Self::Sink => 2,
        }
    }
}

/// Multiplier an architecture applies to each attention score.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttentionScale {
    /// The reciprocal square root of the head width.
    InverseSqrtHead,
    /// A configured multiplier the checkpoint carries.
    Explicit,
    /// The reciprocal square root of a configured query scalar.
    InverseSqrtQueryScalar,
    /// Every score reaches the softmax with its product unchanged.
    Unit,
}

impl AttentionScale {
    /// Every score multiplier the decoder covers.
    pub const ALL: [Self; 4] = [
        Self::InverseSqrtHead,
        Self::Explicit,
        Self::InverseSqrtQueryScalar,
        Self::Unit,
    ];

    /// The name evidence rows carry for this multiplier.
    pub const fn label(self) -> &'static str {
        match self {
            Self::InverseSqrtHead => "inverse-sqrt-head",
            Self::Explicit => "explicit",
            Self::InverseSqrtQueryScalar => "inverse-sqrt-query-scalar",
            Self::Unit => "unit",
        }
    }

    /// The position this value holds in `ALL`.
    pub const fn code(self) -> u8 {
        match self {
            Self::InverseSqrtHead => 0,
            Self::Explicit => 1,
            Self::InverseSqrtQueryScalar => 2,
            Self::Unit => 3,
        }
    }
}

/// Treatment an architecture gives the vocabulary projection output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogitPolicy {
    /// The projection output stands as the logits.
    Plain,
    /// A configured constant multiplies every logit.
    Scaled,
    /// A hyperbolic tangent bounds every logit to a configured cap.
    TanhSoftCap,
}

impl LogitPolicy {
    /// Every logit treatment the decoder covers.
    pub const ALL: [Self; 3] =
        [Self::Plain, Self::Scaled, Self::TanhSoftCap];

    /// The name evidence rows carry for this logit treatment.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::Scaled => "scaled",
            Self::TanhSoftCap => "tanh-soft-cap",
        }
    }

    /// The position this value holds in `ALL`.
    pub const fn code(self) -> u8 {
        match self {
            Self::Plain => 0,
            Self::Scaled => 1,
            Self::TanhSoftCap => 2,
        }
    }
}

/// Bias terms an architecture adds to its linear projections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProjectionBias {
    /// Projections carry weights alone.
    Absent,
    /// Query, key and value projections carry a bias.
    QueryKeyValue,
    /// Every linear projection carries a bias.
    All,
}

impl ProjectionBias {
    /// Every projection bias arrangement the decoder covers.
    pub const ALL: [Self; 3] =
        [Self::Absent, Self::QueryKeyValue, Self::All];

    /// The name evidence rows carry for this arrangement.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::QueryKeyValue => "query-key-value",
            Self::All => "all",
        }
    }

    /// The position this value holds in `ALL`.
    pub const fn code(self) -> u8 {
        match self {
            Self::Absent => 0,
            Self::QueryKeyValue => 1,
            Self::All => 2,
        }
    }

    /// True when the query, key and value projections carry a bias.
    pub const fn attention(self) -> bool {
        matches!(self, Self::QueryKeyValue | Self::All)
    }

    /// True when every projection carries a bias.
    pub const fn everywhere(self) -> bool {
        matches!(self, Self::All)
    }
}

/// Encoding a published checkpoint stores its weights in. The pinned Ollama
/// manifests name one of these six file types for every model in the catalog,
/// so a run that decodes all six reaches every encoding the catalog ships.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckpointEncoding {
    /// IEEE binary16, one value per element.
    Float16,
    /// Brain float, the top sixteen bits of the binary32 value.
    BrainFloat16,
    /// Blocks of 32 values, one binary16 scale and 32 signed bytes.
    Q8Block,
    /// Blocks of 32 values, one binary16 scale and 32 packed nibbles that
    /// carry an offset of eight.
    Q4Block,
    /// Superblocks of 256 values with a binary16 scale, a binary16 minimum,
    /// eight six-bit scale and minimum pairs, and 256 packed nibbles.
    Q4KBlock,
    /// Blocks of 32 values with one eight-bit exponent scale and 32 packed
    /// four-bit floats that carry two exponent bits and one mantissa bit.
    Mxfp4Block,
}

impl CheckpointEncoding {
    /// Every checkpoint encoding the catalog ships.
    pub const ALL: [Self; 6] = [
        Self::Float16,
        Self::BrainFloat16,
        Self::Q8Block,
        Self::Q4Block,
        Self::Q4KBlock,
        Self::Mxfp4Block,
    ];

    /// The name evidence rows carry for this encoding.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Float16 => "f16",
            Self::BrainFloat16 => "bf16",
            Self::Q8Block => "q8-0",
            Self::Q4Block => "q4-0",
            Self::Q4KBlock => "q4-k-m",
            Self::Mxfp4Block => "mxfp4",
        }
    }

    /// The `file_type` spelling the pinned Ollama manifests carry, which ties
    /// this encoding to the published checkpoints that use it.
    pub const fn file_type(self) -> &'static str {
        match self {
            Self::Float16 => "F16",
            Self::BrainFloat16 => "BF16",
            Self::Q8Block => "Q8_0",
            Self::Q4Block => "Q4_0",
            Self::Q4KBlock => "Q4_K_M",
            Self::Mxfp4Block => "MXFP4",
        }
    }

    /// The position this value holds in `ALL`, which the identity record
    /// carries to device memory.
    pub const fn code(self) -> u8 {
        match self {
            Self::Float16 => 0,
            Self::BrainFloat16 => 1,
            Self::Q8Block => 2,
            Self::Q4Block => 3,
            Self::Q4KBlock => 4,
            Self::Mxfp4Block => 5,
        }
    }

    /// Count of checkpoint values one encoded block carries.
    pub const fn block_values(self) -> usize {
        match self {
            Self::Float16 | Self::BrainFloat16 => 1,
            Self::Q8Block | Self::Q4Block | Self::Mxfp4Block => 32,
            Self::Q4KBlock => 256,
        }
    }

    /// Count of bytes one encoded block occupies.
    pub const fn block_bytes(self) -> usize {
        match self {
            Self::Float16 | Self::BrainFloat16 => 2,
            Self::Q8Block => 34,
            Self::Q4Block => 18,
            Self::Q4KBlock => 144,
            Self::Mxfp4Block => 17,
        }
    }

    /// Count of bytes an encoded tensor of `values` elements occupies. The
    /// trailing block holds zero for the elements past the tensor length.
    pub const fn encoded_bytes(self, values: usize) -> usize {
        values.div_ceil(self.block_values()) * self.block_bytes()
    }

    /// The case name a dedicated encoding case carries. These cases hold the
    /// architecture axes fixed, so the encoding alone separates them.
    pub const fn case_name(self) -> &'static str {
        match self {
            Self::Float16 => "encoding-f16",
            Self::BrainFloat16 => "encoding-bf16",
            Self::Q8Block => "encoding-q8-0",
            Self::Q4Block => "encoding-q4-0",
            Self::Q4KBlock => "encoding-q4-k-m",
            Self::Mxfp4Block => "encoding-mxfp4",
        }
    }
}

/// Name of the axis that names a checkpoint encoding.
pub const ENCODING_AXIS_NAME: &str = "checkpoint_encoding";

/// Count of enumerated values across the fourteen architecture axes together
/// with the checkpoint encoding axis. A probe run covers this many axis
/// values through its cases.
pub const AXIS_VALUES: usize = ARCHITECTURE_AXIS_VALUES
    + CheckpointEncoding::ALL.len();

/// Count of enumerated values across the fourteen architecture axes alone.
pub const ARCHITECTURE_AXIS_VALUES: usize = AttentionShape::ALL.len()
    + EmbeddingJoin::ALL.len()
    + VocabularyHead::ALL.len()
    + Mixer::ALL.len()
    + HeadNorm::ALL.len()
    + Normalization::ALL.len()
    + ResidualForm::ALL.len()
    + FeedForward::ALL.len()
    + Rotary::ALL.len()
    + Mask::ALL.len()
    + AttentionLogits::ALL.len()
    + AttentionScale::ALL.len()
    + LogitPolicy::ALL.len()
    + ProjectionBias::ALL.len();

/// Names of the fourteen architecture axes, in identity-record order.
pub const AXIS_NAMES: [&str; 14] = [
    "attention_shape",
    "head_norm",
    "normalization",
    "residual_form",
    "feed_forward",
    "rotary",
    "mask",
    "attention_logits",
    "attention_scale",
    "logit_policy",
    "projection_bias",
    "embedding",
    "vocabulary_head",
    "mixer",
];

/// One decoder architecture, named by the axis values it selects and by the
/// Ollama catalog families that share those values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Architecture {
    /// Case name the probe, the evidence and the tests share.
    pub name: &'static str,
    /// Head layout of the attention branch.
    pub attention: AttentionShape,
    /// Per-head normalization on queries and keys.
    pub head_norm: HeadNorm,
    /// Hidden-state normalization around each block.
    pub normalization: Normalization,
    /// Arrangement of normalization and residual addition.
    pub residual: ResidualForm,
    /// Token-wise branch after attention.
    pub feed_forward: FeedForward,
    /// Position encoding on queries and keys.
    pub rotary: Rotary,
    /// Positions each query attends to.
    pub mask: Mask,
    /// Treatment of attention scores before the softmax.
    pub attention_logits: AttentionLogits,
    /// Multiplier on each attention score.
    pub attention_scale: AttentionScale,
    /// Treatment of the vocabulary projection output.
    pub logit_policy: LogitPolicy,
    /// Bias terms on the linear projections.
    pub projection_bias: ProjectionBias,
    /// Rows the embedding sum carries ahead of the first block.
    pub embedding: EmbeddingJoin,
    /// Unit between the final state and the vocabulary projection.
    pub vocabulary_head: VocabularyHead,
    /// Token mixer the blocks this family publishes without softmax
    /// attention run. A stack whose every block attends carries
    /// [`Mixer::Attention`].
    pub mixer: Mixer,
    /// Ollama catalog family names this architecture decodes.
    pub catalog_families: &'static [&'static str],
}

impl Architecture {
    /// The fourteen axis codes, in `AXIS_NAMES` order. The probe writes these
    /// bytes into device memory, so each case leaves its identity on the chip.
    pub const fn axis_codes(&self) -> [u8; 14] {
        [
            self.attention.code(),
            self.head_norm.code(),
            self.normalization.code(),
            self.residual.code(),
            self.feed_forward.code(),
            self.rotary.code(),
            self.mask.code(),
            self.attention_logits.code(),
            self.attention_scale.code(),
            self.logit_policy.code(),
            self.projection_bias.code(),
            self.embedding.code(),
            self.vocabulary_head.code(),
            self.mixer.code(),
        ]
    }

    /// The fourteen axis labels, in `AXIS_NAMES` order.
    pub const fn axis_labels(&self) -> [&'static str; 14] {
        [
            self.attention.label(),
            self.head_norm.label(),
            self.normalization.label(),
            self.residual.label(),
            self.feed_forward.label(),
            self.rotary.label(),
            self.mask.label(),
            self.attention_logits.label(),
            self.attention_scale.label(),
            self.logit_policy.label(),
            self.projection_bias.label(),
            self.embedding.label(),
            self.vocabulary_head.label(),
            self.mixer.label(),
        ]
    }

    /// The 32-byte identity record a case publishes to caller-owned DRAM.
    /// Byte 0 holds the case index, byte 1 the family count, bytes 2..16 the
    /// axis codes, byte 16 the checkpoint encoding code, and the trailing
    /// bytes hold a fixed architecture marker.
    pub fn identity(
        &self,
        index: u8,
        encoding: CheckpointEncoding,
    ) -> [u8; IDENTITY_BYTES] {
        let mut record = [0; IDENTITY_BYTES];
        record[0] = index;
        record[1] = u8::try_from(self.catalog_families.len()).unwrap_or(0xff);
        let codes = self.axis_codes();
        record[2..2 + codes.len()].copy_from_slice(&codes);
        record[2 + codes.len()] = encoding.code();
        record[24..].copy_from_slice(b"ARCHPROB");
        record
    }
}

/// Every decoder architecture the crate covers, in probe order.
/// The union of their axis values reaches all `AXIS_VALUES` enumerated
/// values, so one probe run exercises the whole architecture field space.
pub const ARCHITECTURES: [Architecture; 73] = [
    Architecture {
        name: "llama-grouped-query",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::GatedSilu,
        rotary: Rotary::Default,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[
            "llama",
            "exaone",
            "solar",
            "laguna",
            "muse-glimmer",
        ],
    },
    Architecture {
        name: "llama-multi-head",
        attention: AttentionShape::MultiHead,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::GatedSilu,
        rotary: Rotary::Default,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "llama-multi-query",
        attention: AttentionShape::MultiQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::GatedSilu,
        rotary: Rotary::Default,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "llama3-rope-scaling",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::GatedSilu,
        rotary: Rotary::Llama3,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "linear-rope-scaling",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::GatedSilu,
        rotary: Rotary::Linear,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "yarn-rope-scaling",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::GatedSilu,
        rotary: Rotary::YaRN,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "dynamic-ntk-rope",
        attention: AttentionShape::MultiHead,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::GatedSilu,
        rotary: Rotary::DynamicNtk,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &["internlm2"],
    },
    Architecture {
        name: "partial-rotary",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::GatedSilu,
        rotary: Rotary::Partial,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &["chatglm"],
    },
    Architecture {
        name: "llama4-no-positional-mixture",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::MixtureSoftmaxShared,
        rotary: Rotary::NoPositional,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "learned-absolute-positions",
        attention: AttentionShape::MultiQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::LayerNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::Mlp,
        rotary: Rotary::LearnedAbsolute,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::All,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &["starcoder"],
    },
    Architecture {
        name: "qwen2-projection-bias",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::GatedSilu,
        rotary: Rotary::Default,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::QueryKeyValue,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &["qwen2", "qwen25vl"],
    },
    Architecture {
        name: "qwen3-query-key-norm",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::RmsNorm,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::GatedSilu,
        rotary: Rotary::Default,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &["qwen3", "qwen35", "qwen3vl"],
    },
    Architecture {
        name: "cohere-parallel-block",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::LayerNorm,
        normalization: Normalization::LayerNormWithoutBias,
        residual: ResidualForm::ParallelBlock,
        feed_forward: FeedForward::GatedSilu,
        rotary: Rotary::Interleaved,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Scaled,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &["command-r"],
    },
    Architecture {
        name: "cohere2-sliding-interleave",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::LayerNormWithoutBias,
        residual: ResidualForm::ParallelBlock,
        feed_forward: FeedForward::GatedSilu,
        rotary: Rotary::InterleavedLocalOnly,
        mask: Mask::AlternatingSlidingWindow,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Scaled,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &["cohere2", "cohere2moe"],
    },
    Architecture {
        name: "mistral-sliding-window",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::GatedSilu,
        rotary: Rotary::Default,
        mask: Mask::SlidingWindow,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &["mistral3", "phi3"],
    },
    Architecture {
        name: "gemma-unit-offset-norm",
        attention: AttentionShape::MultiQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNormUnitOffset,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::GatedGelu,
        rotary: Rotary::Default,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtQueryScalar,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &["gemma"],
    },
    Architecture {
        name: "gemma2-soft-capped-logits",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNormUnitOffset,
        residual: ResidualForm::SandwichNorm,
        feed_forward: FeedForward::GatedGelu,
        rotary: Rotary::Default,
        mask: Mask::AlternatingSlidingWindow,
        attention_logits: AttentionLogits::SoftCap,
        attention_scale: AttentionScale::InverseSqrtQueryScalar,
        logit_policy: LogitPolicy::TanhSoftCap,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &["gemma2"],
    },
    Architecture {
        name: "gemma3-local-global-rope",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::RmsNormUnitOffset,
        normalization: Normalization::RmsNormUnitOffset,
        residual: ResidualForm::SandwichNorm,
        feed_forward: FeedForward::GatedGelu,
        rotary: Rotary::LocalGlobal,
        mask: Mask::SlidingWindowPattern,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtQueryScalar,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &["gemma3", "gemma4"],
    },
    Architecture {
        name: "granite-scaled-residual",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNormScaled,
        feed_forward: FeedForward::GatedSilu,
        rotary: Rotary::Default,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::Explicit,
        logit_policy: LogitPolicy::Scaled,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &["granite"],
    },
    Architecture {
        name: "olmo2-post-norm",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::RmsNormProjection,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PostNorm,
        feed_forward: FeedForward::GatedSilu,
        rotary: Rotary::Default,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &["olmo2", "olmo3"],
    },
    Architecture {
        name: "phi2-parallel-layernorm",
        attention: AttentionShape::MultiHead,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::LayerNorm,
        residual: ResidualForm::ParallelBlock,
        feed_forward: FeedForward::Mlp,
        rotary: Rotary::Partial,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::All,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &["phi2"],
    },
    Architecture {
        name: "nemotron-squared-relu",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::LayerNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::MlpSquaredRelu,
        rotary: Rotary::Default,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "mixtral-softmax-routing",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::MixtureSoftmaxTopK,
        rotary: Rotary::Default,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &["mixtral"],
    },
    Architecture {
        name: "granitemoe-shared-expert",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNormScaled,
        feed_forward: FeedForward::MixtureSoftmaxShared,
        rotary: Rotary::Default,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::Explicit,
        logit_policy: LogitPolicy::Scaled,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &["granitemoe"],
    },
    Architecture {
        name: "deepseek-latent-attention",
        attention: AttentionShape::MultiHeadLatent,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::MixtureSigmoidShared,
        rotary: Rotary::YaRN,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &["deepseek2", "deepseekocr"],
    },
    Architecture {
        name: "gpt-oss-attention-sink",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::MixtureClampedSwiglu,
        rotary: Rotary::YaRN,
        mask: Mask::AlternatingSlidingWindow,
        attention_logits: AttentionLogits::Sink,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::All,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &["gptoss"],
    },
    Architecture {
        name: "qwen3-next-gated-recurrent",
        attention: AttentionShape::GatedRecurrent,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::MixtureSoftmaxShared,
        rotary: Rotary::Default,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "bert-bidirectional-encoder",
        attention: AttentionShape::MultiHead,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::LayerNorm,
        residual: ResidualForm::PostNormSum,
        feed_forward: FeedForward::Mlp,
        rotary: Rotary::LearnedAbsolute,
        mask: Mask::Bidirectional,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::All,
        embedding: EmbeddingJoin::SegmentAndNorm,
        vocabulary_head: VocabularyHead::TransformProjection,
        mixer: Mixer::Attention,
        catalog_families: &["bert", "nomic-bert"],
    },
    Architecture {
        name: "starcoder2-layernorm-rope",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::LayerNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::Mlp,
        rotary: Rotary::Default,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::All,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &["starcoder2"],
    },
    Architecture {
        name: "nomic-bert-mixture",
        attention: AttentionShape::MultiHead,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::LayerNorm,
        residual: ResidualForm::PostNormSum,
        feed_forward: FeedForward::MixtureSoftmaxTopK,
        rotary: Rotary::Default,
        mask: Mask::Bidirectional,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::All,
        embedding: EmbeddingJoin::SegmentAndNorm,
        vocabulary_head: VocabularyHead::TransformProjection,
        mixer: Mixer::Attention,
        catalog_families: &["nomic-bert-moe"],
    },
    Architecture {
        name: "gemma-multi-head-unit-offset",
        attention: AttentionShape::MultiHead,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNormUnitOffset,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::GatedGelu,
        rotary: Rotary::Default,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtQueryScalar,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "gemma3-bidirectional-embedding",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::RmsNormUnitOffset,
        normalization: Normalization::RmsNormUnitOffset,
        residual: ResidualForm::SandwichNorm,
        feed_forward: FeedForward::GatedGelu,
        rotary: Rotary::LocalGlobal,
        mask: Mask::Bidirectional,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtQueryScalar,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "gemma3n-altup-per-layer",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::RmsNormWithValue,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::AltUpPerLayer,
        feed_forward: FeedForward::GatedGelu,
        rotary: Rotary::LocalGlobal,
        mask: Mask::SlidingWindowPattern,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::Unit,
        logit_policy: LogitPolicy::TanhSoftCap,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &["gemma3n"],
    },
    Architecture {
        name: "phi2-qk-layernorm",
        attention: AttentionShape::MultiHead,
        head_norm: HeadNorm::LayerNorm,
        normalization: Normalization::LayerNorm,
        residual: ResidualForm::ParallelBlock,
        feed_forward: FeedForward::Mlp,
        rotary: Rotary::Partial,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::All,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "phi2-gelu-tanh",
        attention: AttentionShape::MultiHead,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::LayerNorm,
        residual: ResidualForm::ParallelBlock,
        feed_forward: FeedForward::MlpGeluTanh,
        rotary: Rotary::Partial,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::All,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "phi2-qk-layernorm-gelu-tanh",
        attention: AttentionShape::MultiHead,
        head_norm: HeadNorm::LayerNorm,
        normalization: Normalization::LayerNorm,
        residual: ResidualForm::ParallelBlock,
        feed_forward: FeedForward::MlpGeluTanh,
        rotary: Rotary::Partial,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::All,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "phi3-long-rope",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::GatedSilu,
        rotary: Rotary::LongRope,
        mask: Mask::SlidingWindow,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "phi3-long-rope-causal",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::GatedSilu,
        rotary: Rotary::LongRope,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "stablelm-parallel-qk-norm",
        attention: AttentionShape::MultiHead,
        head_norm: HeadNorm::LayerNorm,
        normalization: Normalization::LayerNorm,
        residual: ResidualForm::ParallelBlock,
        feed_forward: FeedForward::GatedSilu,
        rotary: Rotary::Partial,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::QueryKeyValue,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &["stablelm"],
    },
    Architecture {
        name: "stablelm-pre-norm-qk-norm",
        attention: AttentionShape::MultiHead,
        head_norm: HeadNorm::LayerNorm,
        normalization: Normalization::LayerNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::GatedSilu,
        rotary: Rotary::Partial,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::QueryKeyValue,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "nemotron-partial-rotary",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::LayerNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::MlpSquaredRelu,
        rotary: Rotary::Partial,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "dynamic-ntk-grouped-query",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::GatedSilu,
        rotary: Rotary::DynamicNtk,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "granitemoe-routing",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNormScaled,
        feed_forward: FeedForward::MixtureSoftmaxTopK,
        rotary: Rotary::Default,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::Explicit,
        logit_policy: LogitPolicy::Scaled,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "qwen3moe-query-key-norm-routing",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::RmsNorm,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::MixtureSoftmaxTopK,
        rotary: Rotary::Default,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &["qwen3moe", "qwen35moe", "qwen4exp"],
    },
    Architecture {
        name: "glm4-moe-shared-routing",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::RmsNorm,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::MixtureSigmoidShared,
        rotary: Rotary::PartialInterleaved,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &["glm4moelite"],
    },
    Architecture {
        name: "olmo3-sliding-pattern",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::RmsNormProjection,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PostNorm,
        feed_forward: FeedForward::GatedSilu,
        rotary: Rotary::Default,
        mask: Mask::SlidingWindowPattern,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "exaone4-post-norm",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::RmsNorm,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PostNorm,
        feed_forward: FeedForward::GatedSilu,
        rotary: Rotary::Default,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &["exaone4"],
    },
    Architecture {
        name: "exaone4-sliding-pattern",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::RmsNorm,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PostNorm,
        feed_forward: FeedForward::GatedSilu,
        rotary: Rotary::Default,
        mask: Mask::SlidingWindowPattern,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "starcoder2-gelu-tanh",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::LayerNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::MlpGeluTanh,
        rotary: Rotary::Default,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::All,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "starcoder2-sliding-window",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::LayerNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::MlpGeluTanh,
        rotary: Rotary::Default,
        mask: Mask::SlidingWindow,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::All,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "gpt-bigcode-gelu-tanh",
        attention: AttentionShape::MultiQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::LayerNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::MlpGeluTanh,
        rotary: Rotary::LearnedAbsolute,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::All,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "cohere2-sliding-pattern",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::LayerNormWithoutBias,
        residual: ResidualForm::ParallelBlock,
        feed_forward: FeedForward::GatedSilu,
        rotary: Rotary::InterleavedLocalOnly,
        mask: Mask::SlidingWindowPattern,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Scaled,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "gemma2-sliding-pattern",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNormUnitOffset,
        residual: ResidualForm::SandwichNorm,
        feed_forward: FeedForward::GatedGelu,
        rotary: Rotary::Default,
        mask: Mask::SlidingWindowPattern,
        attention_logits: AttentionLogits::SoftCap,
        attention_scale: AttentionScale::InverseSqrtQueryScalar,
        logit_policy: LogitPolicy::TanhSoftCap,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "gpt-oss-sliding-pattern",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::MixtureClampedSwiglu,
        rotary: Rotary::YaRN,
        mask: Mask::SlidingWindowPattern,
        attention_logits: AttentionLogits::Sink,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::All,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "dbrx-layernorm-routing",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::LayerNormWithoutBias,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::MixtureSoftmaxTopK,
        rotary: Rotary::Default,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &["dbrx"],
    },
    Architecture {
        name: "nemotron-unit-offset-norm",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::LayerNormUnitOffset,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::MlpSquaredRelu,
        rotary: Rotary::Default,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &["nemotron"],
    },
    Architecture {
        name: "nemotron-unit-offset-partial-rotary",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::LayerNormUnitOffset,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::MlpSquaredRelu,
        rotary: Rotary::Partial,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "partial-rotary-projection-bias",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::GatedSilu,
        rotary: Rotary::Partial,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::QueryKeyValue,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "falcon-parallel-split-norm",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::LayerNorm,
        residual: ResidualForm::ParallelBlockSplitNorm,
        feed_forward: FeedForward::Mlp,
        rotary: Rotary::Partial,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::All,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &["falcon"],
    },
    Architecture {
        name: "glm4v-sandwich-norm",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::SandwichNorm,
        feed_forward: FeedForward::GatedSilu,
        rotary: Rotary::PartialInterleaved,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::QueryKeyValue,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &["glmocr"],
    },
    Architecture {
        name: "deepseek-latent-attention-interleaved",
        attention: AttentionShape::MultiHeadLatent,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::MixtureSigmoidShared,
        rotary: Rotary::YaRNInterleaved,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "exaone4-sliding-nope",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::RmsNorm,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PostNorm,
        feed_forward: FeedForward::GatedSilu,
        rotary: Rotary::LocalOnly,
        mask: Mask::SlidingWindowPattern,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "partial-rotary-interleaved",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::GatedSilu,
        rotary: Rotary::PartialInterleaved,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "partial-rotary-interleaved-projection-bias",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::GatedSilu,
        rotary: Rotary::PartialInterleaved,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::QueryKeyValue,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "deepseek-latent-default-rope",
        attention: AttentionShape::MultiHeadLatent,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::MixtureSigmoidShared,
        rotary: Rotary::Default,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "deepseek-latent-interleaved-rope",
        attention: AttentionShape::MultiHeadLatent,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::MixtureSigmoidShared,
        rotary: Rotary::Interleaved,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &[],
    },
    Architecture {
        name: "qwen3-next-gated-delta",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::RmsNorm,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::MixtureSoftmaxShared,
        rotary: Rotary::Partial,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::GatedDelta,
        catalog_families: &["qwen3next"],
    },
    Architecture {
        name: "nemotron-h-selective-scan",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::MlpSquaredRelu,
        rotary: Rotary::NoPositional,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::SelectiveScan,
        catalog_families: &["nemotron_h_moe"],
    },
    Architecture {
        name: "lfm2-short-conv",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::RmsNorm,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::GatedSilu,
        rotary: Rotary::Default,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::ShortConv,
        catalog_families: &["lfm2"],
    },
    Architecture {
        name: "lfm2-moe-short-conv",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::RmsNorm,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::MixtureSigmoid,
        rotary: Rotary::Default,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::ShortConv,
        catalog_families: &["lfm2moe"],
    },
    Architecture {
        name: "nemotron-h-sigmoid-routing",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::MixtureSigmoidSharedRelu,
        rotary: Rotary::NoPositional,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::SelectiveScan,
        catalog_families: &[],
    },
    Architecture {
        name: "llama4-chunked-attention",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::RmsNormUnweighted,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::MixtureSigmoidTopOneShared,
        rotary: Rotary::Default,
        mask: Mask::Chunked,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::Attention,
        catalog_families: &["llama4"],
    },
    Architecture {
        name: "mllama-cross-attention",
        attention: AttentionShape::GroupedQuery,
        head_norm: HeadNorm::Absent,
        normalization: Normalization::RmsNorm,
        residual: ResidualForm::PreNorm,
        feed_forward: FeedForward::GatedSilu,
        rotary: Rotary::Default,
        mask: Mask::Causal,
        attention_logits: AttentionLogits::Plain,
        attention_scale: AttentionScale::InverseSqrtHead,
        logit_policy: LogitPolicy::Plain,
        projection_bias: ProjectionBias::Absent,
        embedding: EmbeddingJoin::Plain,
        vocabulary_head: VocabularyHead::Projection,
        mixer: Mixer::CrossAttention,
        catalog_families: &["mllama"],
    },
];

/// One probe case: a decoder architecture together with the checkpoint
/// encoding its weights arrive in. A run covers every architecture and every
/// encoding, so the case list spans both axes in one session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Case {
    /// Case name the probe, the evidence and the tests share.
    pub name: &'static str,
    /// The decoder architecture this case runs.
    pub architecture: &'static Architecture,
    /// The checkpoint encoding this case decodes weights from.
    pub encoding: CheckpointEncoding,
}

impl Case {
    /// The 32-byte identity record this case publishes to device memory.
    pub fn identity(&self, index: u8) -> [u8; IDENTITY_BYTES] {
        self.architecture.identity(index, self.encoding)
    }

    /// The fifteen axis labels this case carries, the fourteen architecture
    /// axes followed by the checkpoint encoding.
    pub fn axis_labels(&self) -> [&'static str; 15] {
        let architecture = self.architecture.axis_labels();
        let mut labels = [self.encoding.label(); 15];
        labels[..architecture.len()].copy_from_slice(&architecture);
        labels
    }
}

/// Count of cases one probe run executes: every architecture once, followed
/// by one dedicated case for each checkpoint encoding.
pub const CASE_COUNT: usize =
    ARCHITECTURES.len() + CheckpointEncoding::ALL.len();

/// Every case a probe run executes, in run order. Each architecture takes the
/// encoding its table position selects, so the sweep reaches every encoding
/// while it reaches every architecture. The dedicated encoding cases that
/// follow hold the architecture axes fixed, so those cases separate the
/// encoding from everything else the decoder does.
pub fn cases() -> [Case; CASE_COUNT] {
    let encodings = CheckpointEncoding::ALL;
    let mut list = [Case {
        name: ARCHITECTURES[0].name,
        architecture: &ARCHITECTURES[0],
        encoding: encodings[0],
    }; CASE_COUNT];
    for (index, architecture) in ARCHITECTURES.iter().enumerate() {
        list[index] = Case {
            name: architecture.name,
            architecture,
            encoding: encodings[index % encodings.len()],
        };
    }
    for (offset, encoding) in encodings.iter().enumerate() {
        list[ARCHITECTURES.len() + offset] = Case {
            name: encoding.case_name(),
            architecture: &ARCHITECTURES[0],
            encoding: *encoding,
        };
    }
    list
}

/// The case a run name selects.
pub fn case(name: &str) -> Option<Case> {
    cases().into_iter().find(|entry| entry.name == name)
}

/// Catalog names whose manifest fetch returns a status page, paired with the
/// architecture their published lineage decodes through. The prefix match
/// keeps later releases of each lineage inside the same architecture.
pub const CATALOG_NAME_PREFIXES: [(&str, &str); 11] = [
    ("glm-", "partial-rotary"),
    ("deepseek-v4", "deepseek-latent-attention"),
    ("qwen3.8-flash-next", "qwen3moe-query-key-norm-routing"),
    ("ornith", "llama-grouped-query"),
    ("minimax-", "qwen3-next-gated-delta"),
    ("nemotron3", "nemotron-h-selective-scan"),
    ("nemotron-3-", "nemotron-h-selective-scan"),
    ("granite4.1", "granitemoe-shared-expert"),
    ("kimi-k", "deepseek-latent-attention"),
    ("mistral-large-3", "mistral-sliding-window"),
    ("wizardlm", "llama-grouped-query"),
];

/// The architecture a probe case name selects.
pub fn architecture(name: &str) -> Option<&'static Architecture> {
    ARCHITECTURES.iter().find(|entry| entry.name == name)
}

/// The architecture an Ollama manifest family name decodes through.
pub fn architecture_for_family(family: &str) -> Option<&'static Architecture> {
    ARCHITECTURES
        .iter()
        .find(|entry| entry.catalog_families.contains(&family))
}

/// The architecture a catalog entry decodes through. The manifest family
/// selects first, and the published-name prefix answers for catalog entries
/// whose manifest fetch returns a status page.
pub fn architecture_for_catalog_entry(
    model: &str,
    family: Option<&str>,
) -> Option<&'static Architecture> {
    if let Some(entry) = family.and_then(architecture_for_family) {
        return Some(entry);
    }
    CATALOG_NAME_PREFIXES
        .iter()
        .find(|(prefix, _)| model.starts_with(prefix))
        .and_then(|(_, name)| architecture(name))
}
