//! The tensors of the served models over the dense extension instruction
//! set of wasm-direct-core math: a strided view of every operand is a dense
//! [`Operand`], [`Tensor`] owns the storage of one, and every operator is
//! one call (or one combination of calls) of a specialized trait of the
//! dense set, its operation named at compile time.

#![expect(
    clippy::as_conversions,
    reason = "addresses, extents and strides convert as the dense set \
              converts them, with `as`"
)]

use alloc::vec;

use wasm_direct_core::math::dense::{
    Cats, Copies, Fills, Folds, Held, Layers, Maps, Normalizes, Operand,
    Products, Puts, Selects, Takes, Zips,
    consts::{
        Binary, Code, Fold, Pairing, Rounding, Softmax, Status, Summation,
        Unary, Width,
    },
};

pub use wasm_direct_core::math::dense::{Layout, Tensor};

/// Answers `Ok` for a completed operator and its [`Status`] otherwise.
#[inline(always)]
fn answered(status: Status) -> Result<(), Status> {
    match status {
        Status::Done => Ok(()),
        status => Err(status),
    }
}

/// `out = OP(x)` at the width `WIDTH` with its two scalar attributes,
/// [`Maps`].
#[inline(always)]
pub fn map<const OP: Unary, const WIDTH: Width>(
    out: Operand,
    x: Operand,
    first: f64,
    second: f64,
) -> Result<(), Status> {
    answered(Maps::<OP, WIDTH>::map(out, x, first, second))
}

/// Writes one unary operator per name: `out = OP(x)` in binary32.
macro_rules! unaries {
    ($($(#[$doc:meta])* $name:ident => $op:ident;)+) => {
        $(
            $(#[$doc])*
            #[inline(always)]
            pub fn $name(out: Operand, x: Operand) -> Result<(), Status> {
                map::<{ Unary::$op }, { Width::Single }>(out, x, 0.0, 0.0)
            }
        )+
    };
}

unaries! {
    /// `abs`.
    abs => Abs;
    /// `cos`.
    cos => Cos;
    /// `exp`.
    exp => Exp;
    /// `gelu` through the error function.
    gelu => GeluErf;
    /// `gelu` through its tanh approximation.
    gelu_tanh => GeluTanh;
    /// `log`.
    log => Log;
    /// `logical_not`.
    logical_not => Not;
    /// `neg`.
    neg => Neg;
    /// `reciprocal`.
    reciprocal => Reciprocal;
    /// `relu`.
    relu => Relu;
    /// `rsqrt`: `1 / sqrt(x)`.
    rsqrt => Rsqrt;
    /// `sigmoid`: `1 / (1 + exp(-x))`.
    sigmoid => Sigmoid;
    /// `silu`: `x / (1 + exp(-x))`.
    silu => Silu;
    /// `sin`.
    sin => Sin;
    /// `sqrt`.
    sqrt => Sqrt;
    /// `square`.
    square => Square;
    /// `tanh`.
    tanh => Tanh;
}

/// `pow(x, exponent)` with a scalar exponent.
#[inline(always)]
pub fn pow_scalar(
    out: Operand,
    x: Operand,
    exponent: f64,
) -> Result<(), Status> {
    map::<{ Unary::PowScalar }, { Width::Single }>(out, x, exponent, 0.0)
}

/// `clamp(x, low, high)`; each bound given limits its side.
#[inline(always)]
pub fn clamp(
    out: Operand,
    x: Operand,
    low: Option<f64>,
    high: Option<f64>,
) -> Result<(), Status> {
    map::<{ Unary::Clamp }, { Width::Single }>(
        out,
        x,
        low.unwrap_or(f64::NAN),
        high.unwrap_or(f64::NAN),
    )
}

/// `other - alpha · x` for a scalar `other` (`rsub`).
#[inline(always)]
pub fn rsub_scalar(
    out: Operand,
    x: Operand,
    other: f64,
    alpha: f64,
) -> Result<(), Status> {
    map::<{ Unary::Affine }, { Width::Single }>(out, x, -alpha, other)
}

/// `ln(value)` of one binary64 value through the binary64 logarithm of the
/// dense set.
#[must_use]
pub fn ln64(value: f64) -> f64 {
    let held = [value];
    let mut answer = [f64::NAN];
    let x = Operand::of(&held, Code::F64);
    let y = Operand::of_mut(&mut answer, Code::F64);
    match map::<{ Unary::Log }, { Width::Double }>(y, x, 0.0, 0.0) {
        Ok(()) => answer[0],
        Err(_) => f64::NAN,
    }
}

/// `out = a OP alpha · b` at the width `WIDTH`, `b` absent taking
/// `constant`, [`Zips`].
#[inline(always)]
pub fn zip<const OP: Binary, const WIDTH: Width>(
    out: Operand,
    a: Operand,
    b: Option<Operand>,
    constant: f64,
    alpha: f64,
) -> Result<(), Status> {
    answered(Zips::<OP, WIDTH>::zip(out, a, b, constant, alpha))
}

/// Writes one binary operator per name and its scalar form, in binary32.
macro_rules! binaries {
    ($($(#[$doc:meta])* $name:ident, $scalar:ident => $op:ident;)+) => {
        $(
            $(#[$doc])*
            #[inline(always)]
            pub fn $name(
                out: Operand,
                a: Operand,
                b: Operand,
            ) -> Result<(), Status> {
                zip::<{ Binary::$op }, { Width::Single }>(
                    out,
                    a,
                    Some(b),
                    0.0,
                    1.0,
                )
            }

            $(#[$doc])*
            /// The second operand is a scalar.
            #[inline(always)]
            pub fn $scalar(
                out: Operand,
                a: Operand,
                b: f64,
            ) -> Result<(), Status> {
                zip::<{ Binary::$op }, { Width::Single }>(out, a, None, b, 1.0)
            }
        )+
    };
}

binaries! {
    /// `bitwise_and` (`logical_and` over truth values).
    bitwise_and, bitwise_and_scalar => And;
    /// `bitwise_or` (`logical_or` over truth values).
    bitwise_or, bitwise_or_scalar => Or;
    /// `div`.
    div, div_scalar => Div;
    /// `eq`.
    eq, eq_scalar => Eq;
    /// `ge`.
    ge, ge_scalar => Ge;
    /// `gt`.
    gt, gt_scalar => Gt;
    /// `le`.
    le, le_scalar => Le;
    /// `lt`.
    lt, lt_scalar => Lt;
    /// `maximum`.
    maximum, maximum_scalar => Max;
    /// `minimum`.
    minimum, minimum_scalar => Min;
    /// `mul`.
    mul, mul_scalar => Mul;
    /// `ne`.
    ne, ne_scalar => Ne;
    /// `pow`.
    pow, pow_tensor_scalar => Pow;
}

/// `a + alpha · b`.
#[inline(always)]
pub fn add(
    out: Operand,
    a: Operand,
    b: Operand,
    alpha: f64,
) -> Result<(), Status> {
    zip::<{ Binary::Add }, { Width::Single }>(out, a, Some(b), 0.0, alpha)
}

/// `a + alpha · b` for a scalar `b`.
#[inline(always)]
pub fn add_scalar(
    out: Operand,
    a: Operand,
    b: f64,
    alpha: f64,
) -> Result<(), Status> {
    zip::<{ Binary::Add }, { Width::Single }>(out, a, None, b, alpha)
}

/// `a - alpha · b`.
#[inline(always)]
pub fn sub(
    out: Operand,
    a: Operand,
    b: Operand,
    alpha: f64,
) -> Result<(), Status> {
    zip::<{ Binary::Sub }, { Width::Single }>(out, a, Some(b), 0.0, alpha)
}

/// `a - alpha · b` for a scalar `b`.
#[inline(always)]
pub fn sub_scalar(
    out: Operand,
    a: Operand,
    b: f64,
    alpha: f64,
) -> Result<(), Status> {
    zip::<{ Binary::Sub }, { Width::Single }>(out, a, None, b, alpha)
}

/// `where(condition, a, b)`, [`Selects`].
#[inline(always)]
pub fn where_(
    out: Operand,
    condition: Operand,
    a: Operand,
    b: Operand,
) -> Result<(), Status> {
    answered(Selects::select(out, condition, a, b))
}

/// `where(condition, a, other)` for a scalar `other`.
#[inline(always)]
pub fn where_scalar_other(
    out: Operand,
    condition: Operand,
    a: Operand,
    other: f64,
) -> Result<(), Status> {
    let held = Held { value: [other] };
    where_(out, condition, a, held.view(&out))
}

/// `where(condition, a, b)` for scalars `a` and `b`.
#[inline(always)]
pub fn where_scalars(
    out: Operand,
    condition: Operand,
    a: f64,
    b: f64,
) -> Result<(), Status> {
    let first = Held { value: [a] };
    let second = Held { value: [b] };
    where_(out, condition, first.view(&out), second.view(&out))
}

/// `out = x` in the encoding of `out`, [`Copies`].
#[inline(always)]
pub fn copy(out: Operand, x: Operand) -> Result<(), Status> {
    answered(Copies::<{ Rounding::Kept }>::copy(out, x))
}

/// `full(value)`, [`Fills`].
#[inline(always)]
pub fn full(out: Operand, value: f64) -> Result<(), Status> {
    answered(Fills::fill(out, value, 0.0))
}

/// `arange(start, step)` over the elements of `out`, [`Fills`].
#[inline(always)]
pub fn arange(out: Operand, start: f64, step: f64) -> Result<(), Status> {
    answered(Fills::fill(out, start, step))
}

/// `cat(parts, axis)`: each part copied into its slice of `out`, [`Cats`].
#[inline(always)]
pub fn cat(out: Operand, parts: &[Operand], axis: usize) -> Result<(), Status> {
    answered(Cats::cat(out, parts, axis))
}

/// `alpha · (a @ b) + bias`, [`Products`].
#[inline(always)]
pub fn gemm(
    out: Operand,
    a: Operand,
    b: Operand,
    bias: Option<Operand>,
    alpha: f64,
) -> Result<(), Status> {
    answered(Products::<{ Summation::Single }>::gemm(
        out, a, b, bias, alpha,
    ))
}

/// `mm(a, b)`.
#[inline(always)]
pub fn mm(out: Operand, a: Operand, b: Operand) -> Result<(), Status> {
    gemm(out, a, b, None, 1.0)
}

/// `bmm(a, b)`.
#[inline(always)]
pub fn bmm(out: Operand, a: Operand, b: Operand) -> Result<(), Status> {
    gemm(out, a, b, None, 1.0)
}

/// `matmul(a, b)`.
#[inline(always)]
pub fn matmul(out: Operand, a: Operand, b: Operand) -> Result<(), Status> {
    gemm(out, a, b, None, 1.0)
}

/// `linear(x, weight, bias)`: `x @ weightᵀ + bias`.
#[inline(always)]
pub fn linear(
    out: Operand,
    x: Operand,
    weight: Operand,
    bias: Option<Operand>,
) -> Result<(), Status> {
    gemm(out, x, weight.transpose(0, 1), bias, 1.0)
}

/// The fold `OP` of `x` over `axes` into `out`, [`Folds`]; `out` of the
/// rank of `x` keeps the folded axes at extent one.
#[inline(always)]
pub fn fold<const OP: Fold>(
    out: Operand,
    x: Operand,
    axes: &[usize],
) -> Result<(), Status> {
    let mask = x.axes_mask(axes);
    let y = out.reduced(x, mask);
    answered(Folds::<OP, { Width::Single }>::fold(y, x, mask))
}

/// The fold `OP` of `x` over `axes` summed in binary64 and written once
/// into `out`.
fn accumulated<const OP: Fold>(
    out: Operand,
    x: Operand,
    axes: &[usize],
) -> Result<(), Status> {
    let mask = x.axes_mask(axes);
    let y = out.reduced(x, mask);
    if matches!(
        x.encoding,
        Code::I8
            | Code::U8
            | Code::I16
            | Code::I32
            | Code::I64
            | Code::Bool8
            | Code::I4
            | Code::U4
    ) || out.encoding == Code::F64
    {
        return answered(Folds::<OP, { Width::Single }>::fold(y, x, mask));
    }
    let mut sums = vec![0.0_f64; y.count()];
    let wide =
        Operand::dense(sums.as_mut_ptr() as usize as u64, Code::F64, y.sizes());
    answered(Folds::<OP, { Width::Double }>::fold(wide, x, mask))?;
    copy(y, wide)
}

/// `sum(x, axes)`, summed in binary64.
#[inline(always)]
pub fn sum(out: Operand, x: Operand, axes: &[usize]) -> Result<(), Status> {
    accumulated::<{ Fold::Sum }>(out, x, axes)
}

/// `mean(x, axes)`, summed in binary64.
#[inline(always)]
pub fn mean(out: Operand, x: Operand, axes: &[usize]) -> Result<(), Status> {
    accumulated::<{ Fold::Mean }>(out, x, axes)
}

/// `amax(x, axes)`.
#[inline(always)]
pub fn amax(out: Operand, x: Operand, axes: &[usize]) -> Result<(), Status> {
    fold::<{ Fold::Max }>(out, x, axes)
}

/// `argmax(x, axes)`.
#[inline(always)]
pub fn argmax(out: Operand, x: Operand, axes: &[usize]) -> Result<(), Status> {
    fold::<{ Fold::ArgMax }>(out, x, axes)
}

/// `softmax(x, axis)`, [`Normalizes`].
#[inline(always)]
pub fn softmax(out: Operand, x: Operand, axis: usize) -> Result<(), Status> {
    answered(
        Normalizes::<{ Softmax::Plain }, { Width::Single }>::softmax(
            out, x, axis,
        ),
    )
}

/// `log_softmax(x, axis)`, [`Normalizes`].
#[inline(always)]
pub fn log_softmax(
    out: Operand,
    x: Operand,
    axis: usize,
) -> Result<(), Status> {
    answered(Normalizes::<{ Softmax::Log }, { Width::Single }>::softmax(
        out, x, axis,
    ))
}

/// `index_select(table, axis, index)`, [`Takes`].
#[inline(always)]
pub fn index_select(
    out: Operand,
    table: Operand,
    axis: usize,
    index: Operand,
) -> Result<(), Status> {
    answered(Takes::take(out, table, axis, index))
}

/// `embedding(indices, weight)`: the row of `weight` each index names,
/// [`Layers`].
#[inline(always)]
pub fn embedding(
    out: Operand,
    weight: Operand,
    indices: Operand,
) -> Result<(), Status> {
    answered(Layers::embedding(out, weight, indices))
}

/// The `cos` and `sin` tables of `positions` by the inverse frequencies
/// `inv_freq` times `scaling` into `cos` and `sin`, [`Layers`].
#[inline(always)]
pub fn rotary_tables(
    cos: Operand,
    sin: Operand,
    positions: Operand,
    inv_freq: Operand,
    scaling: f64,
) -> Result<(), Status> {
    answered(Layers::rotary_tables(
        cos, sin, positions, inv_freq, scaling,
    ))
}

/// `_compute_default_rope_parameters`: the inverse frequencies of a head of
/// `dim` channels into `out`, [`Layers`].
#[inline(always)]
pub fn rotary_frequencies(
    out: Operand,
    dim: usize,
    base: f64,
) -> Result<(), Status> {
    answered(Layers::rotary_frequencies(out, dim, base))
}

/// `_compute_llama3_parameters`: the Llama 3 inverse frequencies into
/// `out`, [`Layers`].
#[inline(always)]
pub fn rotary_frequencies_llama3(
    out: Operand,
    dim: usize,
    base: f64,
    factor: f64,
    low: f64,
    high: f64,
    original: f64,
) -> Result<(), Status> {
    answered(Layers::rotary_frequencies_llama3(
        out, dim, base, factor, low, high, original,
    ))
}

/// `_compute_yarn_parameters`: the YaRN inverse frequencies over the ramp
/// from `low` to `high` into `out`, [`Layers`].
#[inline(always)]
pub fn rotary_frequencies_yarn(
    out: Operand,
    dim: usize,
    base: f64,
    factor: f64,
    low: f64,
    high: f64,
) -> Result<(), Status> {
    answered(Layers::rotary_frequencies_yarn(
        out, dim, base, factor, low, high,
    ))
}

/// `_make_rotary_matrix_cache` of the positions up to the first extent of
/// `out` from `inv_freq` times `scaling`, [`Layers`].
#[inline(always)]
pub fn rotary_matrices(
    out: Operand,
    inv_freq: Operand,
    scaling: f64,
) -> Result<(), Status> {
    answered(Layers::rotary_matrices(out, inv_freq, scaling))
}

/// The dynamic FP8 linear layer of `input` by the E4M3 `weight` and its
/// block scales `scale` into `out`, [`Layers`].
#[inline(always)]
pub fn linear_fp8(
    out: Operand,
    input: Operand,
    weight: Operand,
    scale: Operand,
) -> Result<(), Status> {
    answered(Layers::linear_fp8(out, input, weight, scale))
}

/// `table.index_copy_(axis, index, source)`, [`Puts`].
#[inline(always)]
pub fn index_copy(
    table: Operand,
    axis: usize,
    index: Operand,
    source: Operand,
) -> Result<(), Status> {
    answered(Puts::put(table, axis, index, source))
}

/// The RMS norm `weight * y.to(dtype)` of `x` into `out`, [`Layers`].
#[inline(always)]
pub fn rms_norm(
    out: Operand,
    x: Operand,
    weight: Operand,
    epsilon: f64,
) -> Result<(), Status> {
    answered(Layers::rms_norm(out, x, weight, epsilon))
}

/// The RMS norm `(y * weight.float()).to(dtype)` of `x` into `out`,
/// [`Layers`].
#[inline(always)]
pub fn rms_norm_wide(
    out: Operand,
    x: Operand,
    weight: Operand,
    epsilon: f64,
) -> Result<(), Status> {
    answered(Layers::rms_norm_wide(out, x, weight, epsilon))
}

/// `act_fn(gate) * up` of `LlamaMLP` with the SiLU `act_fn`, [`Layers`].
#[inline(always)]
pub fn gated_silu(
    out: Operand,
    gate: Operand,
    up: Operand,
) -> Result<(), Status> {
    answered(Layers::gated_silu(out, gate, up))
}

/// `RotaryEmbeddingOp.compute(positions, query, key)` by the rotary
/// matrices of `table` into `query_out` and `key_out`, [`Layers`].
#[expect(
    clippy::too_many_arguments,
    reason = "the operands and the shape of the layer, as the reference \
              passes them"
)]
#[inline(always)]
pub fn rotary_embedding<const PAIRING: Pairing>(
    query_out: Operand,
    key_out: Operand,
    positions: Operand,
    query: Operand,
    key: Operand,
    table: Operand,
    head_size: usize,
    rotary_dim: usize,
) -> Result<(), Status> {
    answered(Layers::rotary_embedding::<PAIRING>(
        query_out, key_out, positions, query, key, table, head_size, rotary_dim,
    ))
}

/// `apply_rotary_pos_emb` of `x` by `cos` and `sin` into `out`,
/// [`Layers`].
#[inline(always)]
pub fn rotary_cos_sin(
    out: Operand,
    x: Operand,
    cos: Operand,
    sin: Operand,
) -> Result<(), Status> {
    answered(Layers::rotary_cos_sin(out, x, cos, sin))
}

/// `scaled_dot_product_attention(query, key, value, mask, scale)` into
/// `out` `[1, positions, heads, width]`, [`Layers`].
#[inline(always)]
pub fn attention(
    out: Operand,
    query: Operand,
    key: Operand,
    value: Operand,
    mask: Operand,
    scale: f64,
) -> Result<(), Status> {
    answered(Layers::attention(out, query, key, value, mask, scale))
}

/// The attention whose scores `scale · (query @ key.T) + mask` come out of
/// one product, into `out` `[1, positions, heads, width]`, [`Layers`].
#[inline(always)]
pub fn attention_biased(
    out: Operand,
    query: Operand,
    key: Operand,
    value: Operand,
    mask: Operand,
    scale: f64,
) -> Result<(), Status> {
    answered(Layers::attention_biased(
        out, query, key, value, mask, scale,
    ))
}

/// The GPT-OSS attention with one sink logit a head beside the keys, into
/// `out` `[1, positions, heads, width]`, [`Layers`].
#[inline(always)]
pub fn attention_sinks(
    out: Operand,
    query: Operand,
    key: Operand,
    value: Operand,
    mask: Operand,
    scale: f64,
    sinks: Operand,
) -> Result<(), Status> {
    answered(Layers::attention_sinks(
        out, query, key, value, mask, scale, sinks,
    ))
}

/// The router of `GptOssMLP`: the `top_k` largest `logits` of each token,
/// their renormalized softmax into `weights` and their experts into
/// `indices`, [`Layers`].
#[inline(always)]
pub fn route_experts(
    weights: Operand,
    indices: Operand,
    logits: Operand,
) -> Result<(), Status> {
    answered(Layers::route_experts(weights, indices, logits))
}

/// `GptOssExperts.forward` one hit expert at a time into `out` `[tokens,
/// top_k, hidden]`, [`Layers`].
#[expect(
    clippy::too_many_arguments,
    reason = "the packed weights of the experts, as the reference passes them"
)]
#[inline(always)]
pub fn experts_weight_stationary(
    out: Operand,
    x: Operand,
    indices: Operand,
    gate_up_blocks: Operand,
    gate_up_scales: Operand,
    gate_up_bias: Operand,
    down_blocks: Operand,
    down_scales: Operand,
    down_bias: Operand,
    alpha: f64,
    limit: f64,
) -> Result<(), Status> {
    answered(Layers::experts_weight_stationary(
        out,
        x,
        indices,
        gate_up_blocks,
        gate_up_scales,
        gate_up_bias,
        down_blocks,
        down_scales,
        down_bias,
        alpha,
        limit,
    ))
}

/// `GptOssExperts.forward` one routed slot at a time into `out` `[tokens,
/// top_k, hidden]`, [`Layers`].
#[expect(
    clippy::too_many_arguments,
    reason = "the packed weights of the experts, as the reference passes them"
)]
#[inline(always)]
pub fn experts_activation_stationary(
    out: Operand,
    x: Operand,
    indices: Operand,
    gate_up_blocks: Operand,
    gate_up_scales: Operand,
    gate_up_bias: Operand,
    down_blocks: Operand,
    down_scales: Operand,
    down_bias: Operand,
    alpha: f64,
    limit: f64,
) -> Result<(), Status> {
    answered(Layers::experts_activation_stationary(
        out,
        x,
        indices,
        gate_up_blocks,
        gate_up_scales,
        gate_up_bias,
        down_blocks,
        down_scales,
        down_bias,
        alpha,
        limit,
    ))
}

/// `sdpa_mask`: the additive causal mask (sliding over `window` where one
/// stands) of the queries at `positions` over the keys of `mask`,
/// [`Layers`].
#[inline(always)]
pub fn attention_mask(
    mask: Operand,
    positions: Operand,
    window: Option<usize>,
) -> Result<(), Status> {
    answered(Layers::attention_mask(mask, positions, window))
}

/// `keys.index_copy_(axis, positions, key)` and
/// `values.index_copy_(axis, positions, value)`, [`Layers`].
#[inline(always)]
pub fn cache_update(
    keys: Operand,
    values: Operand,
    axis: usize,
    positions: Operand,
    key: Operand,
    value: Operand,
) -> Result<(), Status> {
    answered(Layers::cache_update(
        keys, values, axis, positions, key, value,
    ))
}
