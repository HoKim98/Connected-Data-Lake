//! Every constant of this crate.

use ::core::marker::ConstParamTy;

/// The namespace of this extension instruction set.
pub const NAMESPACE: &str = "dense";

/// Axes one operand names at most.
pub const RANK: usize = 6;

/// The elements of one chunk of the whole fold of words over one block: each
/// chunk read in the width of its sum and summed through the sum of the
/// matrix set, the chunk sums added in order.
pub const FOLDED: usize = 1024;

/// The smallest finite bfloat16 (`torch.finfo(torch.bfloat16).min`), the
/// additive mask of a masked position.
pub const MASKED: f64 = -3.3895313892515355e38;

/// The columns of `y` one pass of the general road of a product sums.
pub(crate) const TILE: usize = 64;

/// The lanes of one vector of the vector set the panel road sums in, each
/// lane one column of `y` and one chain of sums.
pub(crate) const VECTOR: usize = 16;

/// The vectors of the columns of `y` one block of the panel road sums.
pub(crate) const VECTORS: usize = 2;

/// The rows of `b` one panel of the panel road holds, an even count, so a
/// pair of BF16 rows of `b` held along the depth fills two rows of it.
pub(crate) const STEP: usize = 256;

/// The depths of the rows of `a` one chunk of the crossed road of the dot
/// road holds widened at once, four steps of [`STEP`] depths.
pub(crate) const DEEP: usize = 4 * STEP;

/// The columns of `b` one block of the crossed road of fewer than
/// [`BANDED`] rows sums at a time, so its frame stays small for the many
/// small products of a step of a decoder.
pub(crate) const CROSS: usize = 32;

/// The bits of a BF16 pair past its two signs: a word whose bits past the
/// signs are zero holds two zeros.
pub(crate) const UNSIGNED: i32 = 0x7fff_7fff;

/// The bits of a BF16 element past its sign: the largest of them over a row
/// is the largest magnitude of the row, its exponent field seven bits up.
pub(crate) const MAGNITUDE: u32 = 0x7fff;

/// The exponent bits a BF16 element of magnitude 2^127 or more holds: an
/// infinity, a not-a-number, or a finite value whose binary32 unit in the
/// last place is 2^104 or more.
pub(crate) const HUGE: u16 = 0x7f00;

/// The base two logarithm of half the binary32 unit in the last place of a
/// magnitude of 2^127: a binary32 value of smaller magnitude added to a
/// [`HUGE`] bias rounds to that bias.
pub(crate) const ABSORBED: i32 = 103;

/// The exponent field past the bias of a binary32 or BF16 element: a field
/// `e` bounds its magnitude below 2^(e - 126).
pub(crate) const BIASED: i32 = 126;

/// The rows of `y` whose sums one panel of the panel road serves before the
/// next rows take it again.
pub(crate) const CHUNK: usize = 128;

/// The rows of `a` one group of the panel road sums over each row of the
/// panel, each row of the group one splat of its element over the lanes.
pub(crate) const GROUP: usize = 6;

/// The rows of `y` from which the dot road sums through its band road.
pub(crate) const BANDED: usize = 8;
/// The depths of `a` up to which a product of BF16 matrices of fewer than
/// [`BANDED`] rows takes the tiny road, every matrix of its batch in one loop.
pub(crate) const TINY: usize = 16;

/// The rows of `y` whose sums one panel of the band road serves before the
/// next rows take it again.
pub(crate) const BAND: usize = 512;

/// The moves of the crossed road one gathered word of the band road weighs
/// in the choice between them: a gather reads its words one lane at a time.
pub(crate) const GATHERED: usize = 4;

/// The rows one call of the row gather of the transfer set moves at most in
/// the embedding.
#[cfg(feature = "alloc")]
pub(crate) const EMBEDDED: usize = 64;

/// The largest finite float8 E4M3 (`torch.finfo(torch.float8_e4m3fn).max`),
/// the bound a dynamic activation scale maps the block's largest magnitude
/// to.
#[cfg(feature = "alloc")]
pub(crate) const E4M3_LIMIT: f64 = 448.0;

/// The floor added to a dynamic activation scale.
#[cfg(feature = "alloc")]
pub(crate) const SCALE_FLOOR: f64 = 1e-6;

/// The columns of `y` one panel of the band road holds, four vectors.
pub(crate) const SPAN: usize = 64;
/// The columns of `y` one panel of the band road holds, eight vectors, so
/// each row of `a` it widens serves twice the columns of a [`SPAN`].
pub(crate) const WIDE: usize = 128;

/// The rows of `a` one product of the matrix set on the band road sums.
pub(crate) const BLOCK: usize = 128;
/// The blocks of [`BLOCK`] columns of the streamed road whose sums one panel
/// of a step of its rows serves, eight blocks.
pub(crate) const GROUPED: usize = 8;

/// The columns of `b` one tile of one row of the dot road sums.
pub(crate) const ROW: usize = 4;

/// The bytes of the [`ROW`] columns of `b` past a tile of one row of the dot
/// road at most that the tile fetches ahead, the next [`ROW`] columns.
pub(crate) const AHEAD: usize = 8 << 10;

/// The bytes past its place in each longer column that a tile of one row of
/// the dot road fetches ahead.
pub(crate) const FETCH: usize = 2 << 10;
/// The elements of one row whose exponentials the row road of softmax holds
/// between its sum and its quotients, past which it raises each twice.
pub(crate) const HELD: usize = 4096;
/// The elements of one row whose exponentials the row road of softmax holds
/// in a buffer of their own, so a short row clears no buffer of [`HELD`].
pub(crate) const SOFT: usize = 256;
/// The fewest words of a tensor whose storage a dropped tensor keeps for the
/// next tensor of the set, so a call reuses the pages of the last one.
#[cfg(feature = "alloc")]
pub(crate) const SPARED: usize = 4 << 10;
/// The most words of a kept storage.
#[cfg(feature = "alloc")]
pub(crate) const SPARED_MOST: usize = 2 << 20;
/// The storages kept at once.
#[cfg(feature = "alloc")]
pub(crate) const SPARES: usize = 4;
/// A binary32 power below which the exponential of the math set answers
/// zero (its floor lies near -103.97).
pub(crate) const UNDER: f32 = -128.0;

/// The sixteen values an E2M1 code names, sign bit last.
pub(crate) const E2M1: [f32; 16] = [
    0.0, 0.5, 1.0, 1.5, 2.0, 3.0, 4.0, 6.0, -0.0, -0.5, -1.0, -1.5, -2.0, -3.0,
    -4.0, -6.0,
];

/// The op codes of a binary element-wise function.
#[derive(Copy, Debug, ConstParamTy)]
#[derive_const(Clone, PartialEq, Eq)]
pub enum Binary {
    Add,
    Sub,
    Mul,
    Div,
    Max,
    Min,
    Pow,
    Remainder,
    FloorDivide,
    Atan2,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    Xor,
    ShiftLeft,
    ShiftRight,
}

/// The op codes of [`__map`](crate::intrinsics::__map), those of the framework
/// operator module of wasm-direct-core.
#[derive(Copy, Debug, ConstParamTy)]
#[derive_const(Clone, PartialEq, Eq)]
pub enum Unary {
    Identity,
    Neg,
    Abs,
    Exp,
    Exp2,
    Expm1,
    Log,
    Log2,
    Log1p,
    Sqrt,
    Rsqrt,
    Reciprocal,
    Sigmoid,
    Silu,
    Tanh,
    Erf,
    GeluErf,
    GeluTanh,
    Relu,
    LeakyRelu,
    Elu,
    Softplus,
    HardSigmoid,
    HardSwish,
    Mish,
    Sin,
    Cos,
    Floor,
    Ceil,
    Round,
    RoundEven,
    Trunc,
    PowScalar,
    Clamp,
    Affine,
    Not,
    Sign,
    Square,
}

/// The op codes of [`__fold`](crate::intrinsics::__fold), those of the
/// framework operator module of wasm-direct-core.
#[derive(Copy, Debug, ConstParamTy)]
#[derive_const(Clone, PartialEq, Eq)]
pub enum Fold {
    Sum,
    Mean,
    Max,
    Min,
    Prod,
    SumSquares,
    Any,
    All,
    ArgMax,
    ArgMin,
    LogSumExp,
}

/// The encoding codes of an operand.
#[derive(Copy, Debug, ConstParamTy)]
#[derive_const(Clone, PartialEq, Eq)]
pub enum Code {
    F32,
    F64,
    Bf16,
    F16,
    F8e4m3,
    F8e5m2,
    I8,
    U8,
    I16,
    I32,
    I64,
    Bool8,
    E2m1,
    E8m0,
    I4,
    U4,
    Q4_0,
    Q8_0,
}

/// The status words of a product.
#[derive(Copy, Debug, ConstParamTy)]
#[derive_const(Clone, PartialEq, Eq)]
pub enum Status {
    /// The operator completed.
    Done,
    /// The views name a layout the operator reads nothing from.
    Malformed,
    /// The views name an encoding or an operation the operator
    /// answers nothing for.
    Unanswered,
    /// The operand extents disagree.
    Shape,
    /// An index operand names an element outside its table.
    Index,
}

/// The normalizations of [`Normalizes`](crate::Normalizes).
#[derive(Copy, Debug, ConstParamTy)]
#[derive_const(Clone, PartialEq, Eq)]
pub enum Softmax {
    /// `softmax`: each exponential over the sum.
    Plain,
    /// `log_softmax`: each difference less the logarithm of the sum.
    Log,
}

/// The precision an operator computes each step in.
#[derive(Copy, Debug, ConstParamTy)]
#[derive_const(Clone, PartialEq, Eq)]
pub enum Width {
    /// binary32.
    Single,
    /// binary64, where an operand is binary64.
    Double,
}

/// How a product of two matrices sums the products of each cell.
#[derive(Copy, Debug, ConstParamTy)]
#[derive_const(Clone, PartialEq, Eq)]
pub enum Summation {
    /// In binary32, in the order of the depths.
    Single,
    /// In binary64, in the order of the depths, where an operand is
    /// binary64.
    Double,
    /// In binary32, the BFloat16 depths of the matrices in pairs, each pair
    /// its odd depth first.
    Paired,
}

/// The channel pairs a rotary embedding turns, one function of
/// [`Layers`](crate::Layers) each: `is_interleaved` of `_apply_rotary_emb`.
#[derive(Copy, Debug, ConstParamTy)]
#[derive_const(Clone, PartialEq, Eq)]
pub enum Pairing {
    /// Channel `i` with channel `i + rotary_dim / 2` (Neox style).
    Halves,
    /// Channel `2i` with channel `2i + 1` (GPT-J style).
    Interleaved,
}

/// The fold a pooling layer takes over each window, one function of
/// [`Layers`](crate::Layers) each: `max_pool2d` and `avg_pool2d`.
#[derive(Copy, Debug, ConstParamTy)]
#[derive_const(Clone, PartialEq, Eq)]
pub enum Pooling {
    /// The mean of each window, its padding counted (`count_include_pad`).
    Average,
    /// The largest element of each window, its padding negative infinity.
    Max,
}

/// One layer function of the decoders of the `transformers` family and of
/// the layers of `torch.nn`, one function of [`Layers`](crate::Layers) each.
#[derive(Copy, Debug)]
#[derive_const(Clone, PartialEq, Eq)]
pub enum Layer {
    /// The product of the attention weights with the values, written back
    /// into the position-major order of the heads.
    AttendValues,
    /// The scaled dot-product attention of a decoder: its scores, their
    /// softmax and the product with the values.
    Attention,
    /// The scaled dot-product attention whose scores take the scale and
    /// the mask inside one product.
    AttentionBiased,
    /// The additive mask of a decoder's attention: causal, and sliding over
    /// a window where one stands.
    AttentionMask,
    /// The masked scores of the scaled dot-product attention:
    /// `query @ key.T * scale + mask`.
    AttentionScores,
    /// The scaled dot-product attention whose softmax spans one learned
    /// sink logit a head beside the keys.
    AttentionSinks,
    /// The attention of [`Self::AttentionSinks`] with one sink logit a row
    /// of each head: the query heads of a key and value head grouped as its
    /// rows.
    AttentionSinksRows,
    /// The batch normalization of `torch.nn.BatchNorm2d` in evaluation: the
    /// running statistics of each channel, its gain and its shift.
    BatchNorm,
    /// The write of one step's keys and values into the static key and
    /// value cache of a decoder layer.
    CacheUpdate,
    /// The convolution of `torch.nn.Conv1d` and `torch.nn.Conv2d`: the
    /// windows of the padded input, their product with the kernels of each
    /// group and the bias.
    Conv,
    /// The per-element gain and shift of a normalization,
    /// `x · weight + bias`: `elementwise_affine` of `torch.nn.LayerNorm`.
    ElementwiseAffine,
    /// One GPT-OSS expert over its tokens: the gate and up projection, the
    /// clamped SwiGLU and the down projection.
    Expert,
    /// The MXFP4 linear projection of one GPT-OSS expert with its bias.
    ExpertLinear,
    /// The GPT-OSS experts of each routed slot, one slot at a time.
    ExpertsActivation,
    /// The GPT-OSS experts of the routed tokens, one hit expert at a time.
    ExpertsWeight,
    /// The row of the embedding table each token id names.
    Embedding,
    /// The linear layer of float8 E4M3 weights with block scales over
    /// activations quantized dynamically a block at a time.
    LinearFp8,
    /// The clamped SwiGLU of a GPT-OSS expert:
    /// `(up.clamp(±limit) + 1) · g · σ(α · g)` of `g = gate.clamp(max=limit)`.
    GatedClamped,
    /// The SiLU-gated product of a decoder's MLP: `silu(gate) · up`.
    GatedSilu,
    /// The group normalization of `torch.nn.GroupNorm`: each group of
    /// channels normalized, then the gain and the shift of each channel.
    GroupNorm,
    /// The layer normalization of `torch.nn.LayerNorm`: its normalization,
    /// then its per-element gain and shift.
    LayerNorm,
    /// The binary32 normalization of `torch.nn.LayerNorm` before its gain:
    /// `(x - mean) · rsqrt(var + ε)` over the last axes.
    LayerNormalized,
    /// The constant padding of the last two axes, `torch.nn.functional.pad`
    /// in its constant mode.
    Pad,
    /// The pooling of `torch.nn.MaxPool2d` and `torch.nn.AvgPool2d`: the
    /// fold of `Pooling` over each window of the padded input.
    Pool(Pooling),
    /// The root-mean-square normalization of a decoder, narrowed before its
    /// gain (`weight * y.to(dtype)`).
    RmsNorm,
    /// The root-mean-square normalization of a decoder, its gain in
    /// binary32 before the narrowing (`(y * weight.float()).to(dtype)`).
    RmsNormWide,
    /// The binary32 normalization the two norms share:
    /// `x.float() * rsqrt(mean(x.float()²) + ε)`.
    RmsNormalized,
    /// The router of a GPT-OSS block: the largest logits of each token,
    /// their softmax and its renormalization.
    RouteExperts,
    /// The turn of each channel pair of the heads by its 2×2 rotation
    /// matrix: the export branch of `_apply_rotary_emb`.
    Rotary(Pairing),
    /// The rotary embedding of the `transformers` decoders from their `cos`
    /// and `sin`: `x · cos + rotate_half(x) · sin`.
    RotaryCosSin,
    /// The rotary embedding layer of the query and the key from the rotary
    /// matrices of the step's positions.
    RotaryEmbedding(Pairing),
    /// The rotary turn of the first channels of every head of one of the
    /// query and the key, the rest passed.
    RotaryHeads(Pairing),
    /// The `cos` and `sin` tables of the step's positions from the inverse
    /// frequencies of a rotary embedding.
    RotaryTables,
    /// The inverse frequencies of a rotary embedding: `1 / base^(2i / dim)`.
    RotaryFrequencies,
    /// The inverse frequencies of the Llama 3 rotary scaling.
    RotaryFrequenciesLlama3,
    /// The inverse frequencies of the YaRN rotary scaling.
    RotaryFrequenciesYarn,
    /// The 2×2 rotation matrices of every position up to a count from the
    /// inverse frequencies.
    RotaryMatrices,
    /// The powers `base^(2i / dim)` of a rotary embedding.
    RotaryPowers,
}

/// How a float written into another encoding rounds.
#[derive(Copy, Debug, ConstParamTy)]
#[derive_const(Clone, PartialEq, Eq)]
pub enum Rounding {
    /// The value as it reads.
    Kept,
    /// Toward zero, a float written into an integer.
    TowardZero,
}
