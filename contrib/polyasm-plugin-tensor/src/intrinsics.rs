//! The low functions of this set: every `extern "polyasm" fn` of the
//! namespace [`NAMESPACE`](crate::consts::NAMESPACE) and the bodies it
//! runs.

use ::core::marker::PhantomData;
use ::core::{array, hint, mem::MaybeUninit, ptr, slice, str::FromStr};
use ::polyasm_plugin_lane::consts::{MXFP4_BLOCK, OUTSIDE};
use ::polyasm_plugin_lane::{self as lane, Window};
use ::polyasm_plugin_math as math;
use ::polyasm_plugin_matrix::{self as matrix, Shape};
use ::polyasm_plugin_memory as memory;
use ::polyasm_plugin_vector as vector;

use crate::Gemm;
use crate::consts::{HEAD_LIMIT, HIDDEN_SCORE};

/// The extents of one convolution beside its window: the images, the input
/// channels, the output channels and the channel groups, each group of
/// `outputs / groups` output channels over its own `inputs / groups` input
/// channels.
#[derive(Copy, Debug)]
#[derive_const(Clone, PartialEq, Eq)]
pub struct Convolution {
    /// The images, each a run of `inputs` input planes.
    pub images: usize,
    /// The input channels of each image.
    pub inputs: usize,
    /// The output channels of each image.
    pub outputs: usize,
    /// The channel groups.
    pub groups: usize,
    /// The geometry of the window over each plane.
    pub window: Window,
}

/// The extents of one attention call: query `i` sees the keys from the
/// window start up to `cached + i`, each query head the key head of its
/// group.
#[derive(Copy, Debug)]
#[derive_const(Clone, PartialEq, Eq)]
pub struct Attention {
    /// The query rows.
    pub queries: usize,
    /// The key rows and the value rows.
    pub keys: usize,
    /// The heads of each query row.
    pub query_heads: usize,
    /// The heads of each key row and each value row, each one serving
    /// `query_heads / key_heads` query heads in a row.
    pub key_heads: usize,
    /// The elements of one head, at most
    /// [`HEAD_LIMIT`](crate::consts::HEAD_LIMIT).
    pub head: usize,
    /// The keys ahead of the first query.
    pub cached: usize,
    /// The latest keys each query sees at most; 0 for every key up to its
    /// bound.
    pub window: usize,
}

/// Answers the score of the BF16 head `q` against the BF16 head `k`: the
/// sum of their products through [`Tensor::fused`], times `scale` and
/// rounded once to BF16 as the card commits it.
#[cfg(not(bootstrap))]
#[inline(always)]
fn score(scale: f32, q: &[u16], k: &[u16]) -> f32 {
    let mut sum = 0.0;
    for index in 0..q.len() {
        sum = <lane::Bf16 as Gemm<{ math::Tolerance::Exact }>>::fused(
            sum, q[index], k[index],
        );
    }
    <lane::Bf16 as lane::Encoding>::widen(
        <lane::Bf16 as lane::Encoding>::narrow(sum * scale),
    )
}

/// Declares the names of the functions of this set: the variants of
/// [`Name`].
macro_rules! tensor {
    ($($variant:ident = $name:ident;)+) => {
        /// One function of this set.
        #[derive(Copy, Debug)]
        #[derive_const(Clone, PartialEq, Eq)]
        pub enum Name {
            $($variant,)+
        }

        /// Answers the function of each name.
        impl FromStr for Name {
            type Err = ();

            fn from_str(name: &str) -> Result<Self, ()> {
                match name {
                    $(stringify!($name) => Ok(Self::$variant),)+
                    _ => Err(()),
                }
            }
        }
    };
}

tensor! {
    FusedBf16 = fused_bf16;
    FusedF8e4m3 = fused_f8e4m3;
    FusedF8e5m2 = fused_f8e5m2;
    FusedI8 = fused_i8;
    GemmBf16Exact = gemm_bf16_exact;
    GemmNarrowBf16Exact = gemm_narrow_bf16_exact;
    GemmScaledBf16Exact = gemm_scaled_bf16_exact;
    GemmF8e4m3Exact = gemm_f8e4m3_exact;
    GemmF8e5m2Exact = gemm_f8e5m2_exact;
    GemmI8 = gemm_i8;
    GemmGroupedBf16Exact = gemm_grouped_bf16_exact;
    GemmMxfp4Bf16Exact = gemm_mxfp4_bf16_exact;
    AttendBf16Exact = attend_bf16_exact;
    AttendHeadBf16Exact = attend_head_bf16_exact;
    AttendWideBf16Exact = attend_wide_bf16_exact;
    ConvolveBf16Exact = convolve_bf16_exact;
    ConvolveBiasBf16Exact = convolve_bias_bf16_exact;
    GemmBf16WithinMicro = gemm_bf16_within_micro;
    GemmBf16WithinMilli = gemm_bf16_within_milli;
    GemmNarrowBf16WithinMicro = gemm_narrow_bf16_within_micro;
    GemmNarrowBf16WithinMilli = gemm_narrow_bf16_within_milli;
    GemmScaledBf16WithinMicro = gemm_scaled_bf16_within_micro;
    GemmScaledBf16WithinMilli = gemm_scaled_bf16_within_milli;
    GemmF8e4m3WithinMicro = gemm_f8e4m3_within_micro;
    GemmF8e4m3WithinMilli = gemm_f8e4m3_within_milli;
    GemmF8e5m2WithinMicro = gemm_f8e5m2_within_micro;
    GemmF8e5m2WithinMilli = gemm_f8e5m2_within_milli;
    GemmGroupedBf16WithinMicro = gemm_grouped_bf16_within_micro;
    GemmGroupedBf16WithinMilli = gemm_grouped_bf16_within_milli;
    GemmMxfp4Bf16WithinMicro = gemm_mxfp4_bf16_within_micro;
    GemmMxfp4Bf16WithinMilli = gemm_mxfp4_bf16_within_milli;
    AttendBf16WithinMicro = attend_bf16_within_micro;
    AttendBf16WithinMilli = attend_bf16_within_milli;
    AttendHeadBf16WithinMicro = attend_head_bf16_within_micro;
    AttendHeadBf16WithinMilli = attend_head_bf16_within_milli;
    AttendWideBf16WithinMicro = attend_wide_bf16_within_micro;
    AttendWideBf16WithinMilli = attend_wide_bf16_within_milli;
    ConvolveBf16WithinMicro = convolve_bf16_within_micro;
    ConvolveBf16WithinMilli = convolve_bf16_within_milli;
    ConvolveBiasBf16WithinMicro = convolve_bias_bf16_within_micro;
    ConvolveBiasBf16WithinMilli = convolve_bias_bf16_within_milli;
    GemmI32 = gemm_i32;
    GemmI64 = gemm_i64;
    GemmF32Exact = gemm_f32_exact;
    GemmF64Exact = gemm_f64_exact;
    GemmScaledI32 = gemm_scaled_i32;
    GemmScaledI64 = gemm_scaled_i64;
    GemmScaledF32Exact = gemm_scaled_f32_exact;
    GemmScaledF64Exact = gemm_scaled_f64_exact;
    GemmGroupedI32 = gemm_grouped_i32;
    GemmGroupedI64 = gemm_grouped_i64;
    GemmGroupedF32Exact = gemm_grouped_f32_exact;
    GemmGroupedF64Exact = gemm_grouped_f64_exact;
    FusedI32 = fused_i32;
    FusedI64 = fused_i64;
    GemmNarrowF8e4m3Exact = gemm_narrow_f8e4m3_exact;
    GemmScaledF8e4m3Exact = gemm_scaled_f8e4m3_exact;
    GemmGroupedF8e4m3Exact = gemm_grouped_f8e4m3_exact;
    GemmNarrowF8e5m2Exact = gemm_narrow_f8e5m2_exact;
    GemmScaledF8e5m2Exact = gemm_scaled_f8e5m2_exact;
    GemmGroupedF8e5m2Exact = gemm_grouped_f8e5m2_exact;
    GemmNarrowI8 = gemm_narrow_i8;
    GemmScaledI8 = gemm_scaled_i8;
    GemmGroupedI8 = gemm_grouped_i8;
    GemmNarrowMxfp4Bf16Exact = gemm_narrow_mxfp4_bf16_exact;
    GemmScaledMxfp4Bf16Exact = gemm_scaled_mxfp4_bf16_exact;
    GemmGroupedMxfp4Bf16Exact = gemm_grouped_mxfp4_bf16_exact;
    GemmF32WithinMicro = gemm_f32_within_micro;
    GemmF32WithinMilli = gemm_f32_within_milli;
    GemmF64WithinMicro = gemm_f64_within_micro;
    GemmF64WithinMilli = gemm_f64_within_milli;
    GemmScaledF32WithinMicro = gemm_scaled_f32_within_micro;
    GemmScaledF32WithinMilli = gemm_scaled_f32_within_milli;
    GemmScaledF64WithinMicro = gemm_scaled_f64_within_micro;
    GemmScaledF64WithinMilli = gemm_scaled_f64_within_milli;
    GemmGroupedF32WithinMicro = gemm_grouped_f32_within_micro;
    GemmGroupedF32WithinMilli = gemm_grouped_f32_within_milli;
    GemmGroupedF64WithinMicro = gemm_grouped_f64_within_micro;
    GemmGroupedF64WithinMilli = gemm_grouped_f64_within_milli;
    GemmNarrowF8e4m3WithinMicro = gemm_narrow_f8e4m3_within_micro;
    GemmNarrowF8e4m3WithinMilli = gemm_narrow_f8e4m3_within_milli;
    GemmScaledF8e4m3WithinMicro = gemm_scaled_f8e4m3_within_micro;
    GemmScaledF8e4m3WithinMilli = gemm_scaled_f8e4m3_within_milli;
    GemmGroupedF8e4m3WithinMicro = gemm_grouped_f8e4m3_within_micro;
    GemmGroupedF8e4m3WithinMilli = gemm_grouped_f8e4m3_within_milli;
    GemmNarrowF8e5m2WithinMicro = gemm_narrow_f8e5m2_within_micro;
    GemmNarrowF8e5m2WithinMilli = gemm_narrow_f8e5m2_within_milli;
    GemmScaledF8e5m2WithinMicro = gemm_scaled_f8e5m2_within_micro;
    GemmScaledF8e5m2WithinMilli = gemm_scaled_f8e5m2_within_milli;
    GemmGroupedF8e5m2WithinMicro = gemm_grouped_f8e5m2_within_micro;
    GemmGroupedF8e5m2WithinMilli = gemm_grouped_f8e5m2_within_milli;
    GemmNarrowMxfp4Bf16WithinMicro = gemm_narrow_mxfp4_bf16_within_micro;
    GemmNarrowMxfp4Bf16WithinMilli = gemm_narrow_mxfp4_bf16_within_milli;
    GemmScaledMxfp4Bf16WithinMicro = gemm_scaled_mxfp4_bf16_within_micro;
    GemmScaledMxfp4Bf16WithinMilli = gemm_scaled_mxfp4_bf16_within_milli;
    GemmGroupedMxfp4Bf16WithinMicro = gemm_grouped_mxfp4_bf16_within_micro;
    GemmGroupedMxfp4Bf16WithinMilli = gemm_grouped_mxfp4_bf16_within_milli;
}

/// The write of one finished sum into its element of the product: a step of
/// compile time each instruction names, inlined into its body.
trait Commit<S> {
    /// One element of the product.
    type Element;

    /// Answers the element of the finished `sum`.
    fn commit(&self, sum: S) -> Self::Element;
}

/// Each sum written as it stands.
struct Kept;

/// Each binary32 sum rounded once to BF16, nearest even.
struct Narrowed;

/// Each binary32 sum rounded once to the encoding `E`, nearest even.
struct Encoded<E>(PhantomData<E>);

/// Each 32-bit integer sum saturated into an 8-bit integer.
struct Saturated;

/// Each sum times `alpha`, rounded once (wrapping for integers).
struct Scaled<S> {
    alpha: S,
}

impl<S> Commit<S> for Kept {
    type Element = S;

    #[inline(always)]
    fn commit(&self, sum: S) -> S {
        sum
    }
}

impl Commit<f32> for Narrowed {
    type Element = u16;

    #[inline(always)]
    fn commit(&self, sum: f32) -> u16 {
        <lane::Bf16 as lane::Encoding>::narrow(sum)
    }
}

impl<E: lane::Encoding<Wide = f32>> Commit<f32> for Encoded<E> {
    type Element = E::Bits;

    #[inline(always)]
    fn commit(&self, sum: f32) -> E::Bits {
        E::narrow(sum)
    }
}

impl Commit<i32> for Saturated {
    type Element = i8;

    #[inline(always)]
    fn commit(&self, sum: i32) -> i8 {
        <i8 as lane::Encoding>::narrow_sat(sum)
    }
}

impl Commit<i32> for Scaled<i32> {
    type Element = i32;

    #[inline(always)]
    fn commit(&self, sum: i32) -> i32 {
        sum.wrapping_mul(self.alpha)
    }
}

impl Commit<f32> for Scaled<f32> {
    type Element = f32;

    #[inline(always)]
    fn commit(&self, sum: f32) -> f32 {
        self.alpha * sum
    }
}

/// Writes into `c` the commit of the sum, from `zero`, of the products of
/// each row of `a` and each column of `b` of the extents `shape`, each
/// product summed through [`Tensor::fused`] of `E`.
#[inline(always)]
fn product<E, C>(
    shape: Shape,
    a: &[E::Factor],
    b: &[E::Factor],
    c: &mut [C::Element],
    zero: E::Sum,
    commit: C,
) where
    E: Gemm<{ math::Tolerance::Exact }, Factor: Copy, Sum: Copy>,
    C: Commit<E::Sum>,
{
    let Shape {
        rows,
        columns,
        depth,
        strides: [across, down, out],
    } = shape;
    for row in 0..rows {
        for column in 0..columns {
            let mut sum = zero;
            for index in 0..depth {
                sum = E::fused(
                    sum,
                    a[row * across + index],
                    b[index * down + column],
                );
            }
            c[row * out + column] = commit.commit(sum);
        }
    }
}

/// Answers `sum` plus the product of the BF16 elements `x` and `y`, each
/// widened through the lane set.
///
/// RNGD: one multiply-accumulate of a MAC row of the DPE: the TUC Start of
/// the Product form (unit mask 39) streams `x` (fetch conversion 8, BF16)
/// against the weight `y` the TRF holds, and the MAC row adds the product
/// into its binary32 accumulator; every product of this set runs these steps
/// a pair at a time, and polytime-machine-npu keeps one lone step on this
/// body, since one pair costs less on the host than one card call.
/// Expected: the product exact in binary32 (two 8-bit significands) and the
/// sum rounded once, bits equal.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(tensor, fused_bf16)]
pub extern "polyasm" fn __fused_bf16(sum: f32, x: u16, y: u16) -> f32 {
    sum + <lane::Bf16 as lane::Encoding>::widen(x)
        * <lane::Bf16 as lane::Encoding>::widen(y)
}

/// Answers `sum` plus the product of the FP8 E4M3 elements `x` and `y`, each
/// widened through the lane set.
///
/// RNGD: the multiply-accumulate of fused_bf16 over FP8 E4M3 elements: the
/// stream takes fetch conversion 6 (FP8 E4M3) and the TRF holds the E4M3
/// weight. Expected: the product exact in binary32 and the sum rounded once,
/// bits equal.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(tensor, fused_f8e4m3)]
pub extern "polyasm" fn __fused_f8e4m3(sum: f32, x: u8, y: u8) -> f32 {
    sum + <lane::F8e4m3 as lane::Encoding>::widen(x)
        * <lane::F8e4m3 as lane::Encoding>::widen(y)
}

/// Answers `sum` plus the product of the FP8 E5M2 elements `x` and `y`, each
/// widened through the lane set.
///
/// RNGD: the multiply-accumulate of fused_bf16 over FP8 E5M2 elements: the
/// stream takes fetch conversion 7 (FP8 E5M2) and the TRF holds the E5M2
/// weight. Expected: the product exact in binary32 and the sum rounded once,
/// bits equal.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(tensor, fused_f8e5m2)]
pub extern "polyasm" fn __fused_f8e5m2(sum: f32, x: u8, y: u8) -> f32 {
    sum + <lane::F8e5m2 as lane::Encoding>::widen(x)
        * <lane::F8e5m2 as lane::Encoding>::widen(y)
}

/// Answers `sum` plus the product of the INT8 elements `x` and `y`, the sum
/// wrapping in 32 bits.
///
/// RNGD: the multiply-accumulate of fused_bf16 over INT8 elements: the
/// stream takes fetch conversion 4 (I8) and the MAC row adds into its 32-bit
/// integer accumulator. Expected: the wrapping 32-bit sum, bits equal.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(tensor, fused_i8)]
pub extern "polyasm" fn __fused_i8(sum: i32, x: i8, y: i8) -> i32 {
    sum.wrapping_add(i32::from(x) * i32::from(y))
}

/// Writes the product `a · b` of the BF16 elements of the extents `shape` into
/// the binary32 elements of `c`.
///
/// RNGD: the TUC Start command (opcode 16) of the Register File Load form
/// (unit mask 577) loads the BF16 panel of `b` from slice SRAM into the TRF of
/// each slice, sixteen weight channels a slice; the Start of the Product form
/// (unit mask 39) streams the BF16 rows of `a` (fetch conversion 8) through
/// the DPE, whose MAC rows sum each pair in binary32, and its Commit writes
/// one 32-byte packet of eight F32 channel sums a row and entry (Output F32);
/// DMA_W commands (opcode 22) carry the panels in and the result out, and the
/// Wait command (opcode 17) on each Start closes it. Expected: each sum in
/// binary32 in the order of the DPE accumulators: equal to the fallback within
/// the rounding of the summation order, bits equal on exact sums.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(tensor, gemm_bf16_exact)]
pub extern "polyasm" fn __gemm_bf16_exact(
    shape: Shape,
    a: &[u16],
    b: &[u16],
    c: &mut [f32],
) {
    self::product::<lane::Bf16, Kept>(shape, a, b, c, 0.0, Kept);
}

/// Writes the product `a · b` of the BF16 elements of the extents `shape` into
/// the BF16 elements of `c`, each sum rounded once, nearest even.
///
/// RNGD: the product of gemm_bf16_exact whose Commit casts each sum to BF16
/// (Output Bf16, VRU cast 0x16, nearest even). Expected: each sum of
/// gemm_bf16_exact rounded once to BF16: bits equal where the binary32 sums are
/// equal.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(tensor, gemm_narrow_bf16_exact)]
pub extern "polyasm" fn __gemm_narrow_bf16_exact(
    shape: Shape,
    a: &[u16],
    b: &[u16],
    c: &mut [u16],
) {
    self::product::<lane::Bf16, Narrowed>(shape, a, b, c, 0.0, Narrowed);
}

/// Writes `alpha` times the product `a · b` of the BF16 elements of the
/// extents `shape` into the binary32 elements of `c`.
///
/// RNGD: the product of gemm_bf16_exact in the Product Epilogue form (unit mask
/// 47): the epilogue multiplies each committed sum by `alpha` in the scalar
/// word of its Mul0 unit (13). Expected: `alpha` times each sum of
/// gemm_bf16_exact, rounded once.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(tensor, gemm_scaled_bf16_exact)]
pub extern "polyasm" fn __gemm_scaled_bf16_exact(
    alpha: f32,
    shape: Shape,
    a: &[u16],
    b: &[u16],
    c: &mut [f32],
) {
    self::product::<lane::Bf16, Scaled<f32>>(
        shape,
        a,
        b,
        c,
        0.0,
        Scaled { alpha },
    );
}

/// Writes the product `a · b` of the FP8 E4M3 elements of the extents `shape`
/// into the binary32 elements of `c`.
///
/// RNGD: the product of gemm_bf16_exact over FP8 E4M3 elements: the TRF holds
/// the E4M3 panel of `b` and the stream of `a` takes fetch conversion 6 (FP8
/// E4M3); the sums in binary32, Commit F32. Expected: each sum in binary32
/// within the rounding of the summation order of the DPE.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(tensor, gemm_f8e4m3_exact)]
pub extern "polyasm" fn __gemm_f8e4m3_exact(
    shape: Shape,
    a: &[u8],
    b: &[u8],
    c: &mut [f32],
) {
    self::product::<lane::F8e4m3, Kept>(shape, a, b, c, 0.0, Kept);
}

/// Writes the product `a · b` of the FP8 E5M2 elements of the extents `shape`
/// into the binary32 elements of `c`.
///
/// RNGD: the product of gemm_bf16_exact over FP8 E5M2 elements: the TRF holds
/// the E5M2 panel of `b` and the stream of `a` takes fetch conversion 7 (FP8
/// E5M2); the sums in binary32, Commit F32. Expected: each sum in binary32
/// within the rounding of the summation order of the DPE.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(tensor, gemm_f8e5m2_exact)]
pub extern "polyasm" fn __gemm_f8e5m2_exact(
    shape: Shape,
    a: &[u8],
    b: &[u8],
    c: &mut [f32],
) {
    self::product::<lane::F8e5m2, Kept>(shape, a, b, c, 0.0, Kept);
}

/// Writes the product `a · b` of the INT8 elements of the extents `shape` into
/// the 32-bit elements of `c`, the sums wrapping.
///
/// RNGD: the product of gemm_bf16_exact over INT8 elements: the TRF holds the
/// INT8 panel of `b`, the stream of `a` takes fetch conversion 4 (I8), the MAC
/// rows sum in 32-bit integer accumulators, and the Commit writes I32.
/// Expected: each wrapping 32-bit sum: bits equal.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(tensor, gemm_i8)]
pub extern "polyasm" fn __gemm_i8(
    shape: Shape,
    a: &[i8],
    b: &[i8],
    c: &mut [i32],
) {
    self::product::<i8, Kept>(shape, a, b, c, 0, Kept);
}

/// Writes into each row of `c` the product of the row of `a` at its place and
/// the matrix of `b` its element of `routes` names: matrix `g` of `b` spans
/// `shape.depth` rows from row `g · shape.depth` on.
///
/// RNGD: the product of gemm_bf16_exact in the Product Route form (unit mask
/// 55): each row of `a` reaches the TRF panel of the matrix of `b` its route
/// names, the panels of the routed matrices loaded through the Register File
/// Load form, and the vector route adds the K-group packets ahead of Commit.
/// Expected: each row of gemm_bf16_exact against its routed matrix, equal
/// within the rounding of the summation order.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(tensor, gemm_grouped_bf16_exact)]
pub extern "polyasm" fn __gemm_grouped_bf16_exact(
    shape: Shape,
    routes: &[usize],
    a: &[u16],
    b: &[u16],
    c: &mut [f32],
) {
    let Shape {
        rows,
        depth,
        strides: [across, down, out],
        ..
    } = shape;
    for (row, &route) in routes.iter().enumerate().take(rows) {
        self::product::<lane::Bf16, Kept>(
            Shape { rows: 1, ..shape },
            &a[row * across..],
            &b[route * depth * down..],
            &mut c[row * out..],
            0.0,
            Kept,
        );
    }
}

/// Writes into each element of `c` the sum of the products of the BF16 row
/// of `a` at its row and the MXFP4 row of `b` at its column: row `n` of `b`
/// holds `shape.depth` E2M1 codes, two a byte, the low code first, from byte
/// `n · shape.strides[1]` on, under the E8M0 exponents of its blocks from
/// byte `n · pitch` of `exponents` on; each block dequantized to BF16 through
/// [`lane::Dequantize`] and each pair summed through [`Tensor::fused`].
///
/// RNGD: the product of gemm_bf16_exact over a right matrix of N rows of K that
/// the vector units dequantize ahead of the walk, as the official
/// mid_tokenwise_moe tasks dequantize their experts: dequantize_mxfp4_bf16
/// writes the BF16 rows into the scratch of the call, and the
/// weight-stationary walk of the DPE takes those rows as they stand (TRF
/// load, Product form, Commit F32), the DMA_W commands carrying the code
/// rows, the exponent rows and the result. Expected: each sum of
/// gemm_bf16_exact over the dequantized rows, equal within the rounding of the
/// summation order.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(tensor, gemm_mxfp4_bf16_exact)]
pub extern "polyasm" fn __gemm_mxfp4_bf16_exact(
    shape: Shape,
    pitch: usize,
    a: &[u16],
    b: &[u8],
    exponents: &[u8],
    c: &mut [f32],
) {
    self::quantized(shape, pitch, a, b, exponents, c, Kept);
}

/// Writes into each head of `out` the attention of the head of `q` at its
/// place over the keys of `k` and the values of `v` it sees under
/// `attention`: each score through [`score`], the finite BF16 minimum for
/// each hidden key, the exponential of each score less the largest through
/// the math set over their sum, each probability rounded once to BF16, and
/// the sum of the probabilities times the values through [`Tensor::fused`]
/// rounded once to BF16; `q` and `out` hold `queries` rows of `query_heads`
/// heads, `k` and `v` `keys` rows of `key_heads` heads, each head `head`
/// elements.
///
/// RNGD: the Attend row in the composition of the official attention tasks,
/// one key head a fused PE, the runs of key heads side by side on both
/// clusters: the transpose engine of the vector unit (route 12, Start 0x33)
/// writes the keys of its head along their lanes; the DPE takes the scores
/// of its query heads with its keys (the weight-stationary walk, the keys
/// as channel rows, the Scale word in the epilogue of the vector route and
/// the BF16 Commit, route 11, Start 0x2f), a score row a slice; the
/// alternating run of the visibility row writes the finite BF16 minimum for
/// each hidden key (past the causal bound, the cached count or the window);
/// the vector unit takes the normalized exponential of each row (the
/// largest score, the sum of the exponential values, the quotient cast into
/// BF16); and the DPE takes the product of the probabilities with the
/// values and commits the output rows in BF16. Expected: within the
/// tolerance of the official EDF attention task: the scores and the
/// probabilities rounded to BF16 as here, the exponential within the places
/// of the Exp unit, the sums within the rounding of their order.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(tensor, attend_bf16_exact)]
pub extern "polyasm" fn __attend_bf16_exact(
    attention: Attention,
    scale: f32,
    q: &[u16],
    k: &[u16],
    v: &[u16],
    out: &mut [u16],
) {
    let Attention {
        queries,
        query_heads,
        head,
        ..
    } = attention;
    for slot in 0..queries * query_heads {
        let place = slot * head;
        // The first `head` sums written zero alone, so a narrow head fills
        // its own sums and leaves the rest of the frame unwritten.
        let mut held = [const { MaybeUninit::<f32>::uninit() }; HEAD_LIMIT];
        for sum in &mut held[..head] {
            sum.write(0.0);
        }
        // SAFETY: the loop above wrote the first `head` sums.
        let totals =
            unsafe { &mut *(ptr::from_mut(&mut held[..head]) as *mut [f32]) };
        self::__attend_head_bf16_exact(attention, scale, slot, q, k, v, totals);
        for column in 0..head {
            out[place + column] =
                <lane::Bf16 as lane::Encoding>::narrow(totals[column]);
        }
    }
}

/// Adds into the first `head` elements of `totals` the attention of the head
/// of `q` at `slot` (its query row times `query_heads` plus its head) over the
/// keys of `k` and the values of `v` it sees under `attention`, in binary32:
/// each score through
/// [`score`], the finite BF16 minimum for each hidden key, the exponential of
/// each score less the largest through the math set over their sum, each
/// probability rounded once to BF16, and the sum of the probabilities times
/// the values through [`Tensor::fused`]; the head step of
/// [`__attend_bf16_exact`] and [`__attend_wide_bf16_exact`].
///
/// RNGD: one query head of the Attend row on the fused PE of its key head:
/// the transpose engine of the vector unit (route 12, Start 0x33) writes the
/// keys of the head along their lanes; the DPE takes the scores of the query
/// row with its keys (the weight-stationary walk, the Scale word in the
/// epilogue of the vector route and the BF16 Commit, route 11, Start 0x2f);
/// the alternating run of the visibility row writes the finite BF16 minimum
/// for each hidden key; the vector unit takes the normalized exponential of
/// the row (the largest score, the sum of the exponential values, the
/// quotient cast into BF16); and the DPE takes the product of the
/// probabilities with the values under the FP32 Commit, the rows added into
/// the binary32 rows the DMA_W commands carry in and out. Expected: within
/// the tolerance of the official EDF attention task: the scores and the
/// probabilities rounded to BF16 as here, the exponential within the places
/// of the Exp unit, the sums within the rounding of their order.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(tensor, attend_head_bf16_exact)]
pub extern "polyasm" fn __attend_head_bf16_exact(
    attention: Attention,
    scale: f32,
    slot: usize,
    q: &[u16],
    k: &[u16],
    v: &[u16],
    totals: &mut [f32],
) {
    let Attention {
        keys,
        query_heads,
        key_heads,
        head,
        cached,
        window,
        ..
    } = attention;
    let query = slot / query_heads;
    let query_head = slot % query_heads;
    let group = query_heads / key_heads;
    let hidden = <lane::Bf16 as lane::Encoding>::widen(HIDDEN_SCORE);
    let bound = cached + query;
    let first = if window == 0 {
        0
    } else {
        (bound + 1).saturating_sub(window)
    };
    let place = slot * head;
    let row = &q[place..][..head];
    let key_head = query_head / group;
    let mut largest = hidden;
    for key in first..keys.min(bound + 1) {
        let at = (key * key_heads + key_head) * head;
        largest = largest.max(self::score(scale, row, &k[at..][..head]));
    }
    let mut sum = 0.0;
    for key in 0..keys {
        let at = (key * key_heads + key_head) * head;
        let visible = key >= first && key <= bound;
        let score = if visible {
            self::score(scale, row, &k[at..][..head])
        } else {
            hidden
        };
        sum += <f32 as math::Elementary<{ math::Tolerance::Exact }>>::exp(
            score - largest,
        );
    }
    for key in 0..keys {
        let at = (key * key_heads + key_head) * head;
        let visible = key >= first && key <= bound;
        let score = if visible {
            self::score(scale, row, &k[at..][..head])
        } else {
            hidden
        };
        let probability = <lane::Bf16 as lane::Encoding>::narrow(
            <f32 as math::Elementary<{ math::Tolerance::Exact }>>::exp(
                score - largest,
            ) / sum,
        );
        for column in 0..head {
            totals[column] =
                <lane::Bf16 as Gemm<{ math::Tolerance::Exact }>>::fused(
                    totals[column],
                    probability,
                    v[at + column],
                );
        }
    }
}

/// Writes into each head of `out` the attention of [`__attend_bf16_exact`]
/// with each output element the binary32 sum of its head step
/// ([`__attend_head_bf16_exact`]), unrounded; `out` holds `queries` rows of
/// `query_heads` heads in binary32, each head `head` elements.
///
/// RNGD: the Attend row of `attend_bf16_exact` with the FP32 Commit of the
/// DPE: the product of the probabilities with the values commits binary32
/// output rows (the commit cast of the vector route off), the DMA_W commands
/// carrying them out at four bytes an element. Expected: each output element
/// the binary32 sum the BF16 form rounds, within the tolerance of the
/// official EDF attention task as for `attend_bf16_exact`.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(tensor, attend_wide_bf16_exact)]
pub extern "polyasm" fn __attend_wide_bf16_exact(
    attention: Attention,
    scale: f32,
    q: &[u16],
    k: &[u16],
    v: &[u16],
    out: &mut [f32],
) {
    let Attention {
        queries,
        query_heads,
        head,
        ..
    } = attention;
    for slot in 0..queries * query_heads {
        let totals = &mut out[slot * head..][..head];
        totals.fill(0.0);
        self::__attend_head_bf16_exact(attention, scale, slot, q, k, v, totals);
    }
}

/// Writes into each output plane of `y` the convolution of the BF16 input
/// planes of `x` of its group with the BF16 kernels of `w` of its output
/// channel under `convolution`, in binary32: each position the window
/// reaches through [`lane::Reach`], each pair summed through
/// [`Tensor::fused`], the positions past the input left out; `x` holds
/// `images` runs of `inputs` planes, `w` `outputs` runs of
/// `inputs / groups` kernels, `y` `images` runs of `outputs` planes.
///
/// RNGD: the Convolution row in the composition of the RNGD book: the
/// transfers of window_reach gather the patch rows of each image and group
/// as BF16 channel rows (the padding element past the input), and the
/// weight-stationary walk of the DPE takes the kernels as the rows and the
/// patch rows as the channels (TRF load, Product form, FP32 Commit), the
/// DMA_W commands carrying the planes in and out. Expected: each sum in
/// binary32 within the rounding of the summation order of the DPE.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(tensor, convolve_bf16_exact)]
pub extern "polyasm" fn __convolve_bf16_exact(
    convolution: Convolution,
    x: &[u16],
    w: &[u16],
    y: &mut [f32],
) {
    let Convolution {
        images,
        inputs,
        outputs,
        groups,
        window,
    } = convolution;
    let plane = window.input.iter().product::<usize>();
    let places = window.output.iter().product::<usize>();
    let volume = window.kernel.iter().product::<usize>();
    let width = inputs / groups;
    let share = outputs / groups;
    for image in 0..images {
        for output in 0..outputs {
            let group = output / share;
            for place in 0..places {
                let mut sum = 0.0;
                for channel in 0..width {
                    let source =
                        (image * inputs + group * width + channel) * plane;
                    let kernel = (output * width + channel) * volume;
                    for tap in 0..volume {
                        let at =
                            <Window as lane::Reach>::reach(window, place, tap);
                        if at != OUTSIDE {
                            sum = <lane::Bf16 as Gemm<
                                { math::Tolerance::Exact },
                            >>::fused(
                                sum, x[source + at], w[kernel + tap]
                            );
                        }
                    }
                }
                y[(image * outputs + output) * places + place] = sum;
            }
        }
    }
}

/// Writes into each output plane of `y` the convolution of
/// [`__convolve_bf16_exact`] plus the element of `bias` of its output channel.
///
/// RNGD: the Convolution row of convolve_bf16_exact, then the vector unit adds
/// the bias of each output channel on Clip Add, a channel a slice of the lead
/// PE. Expected: each sum of convolve_bf16_exact plus its bias, rounded once.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(tensor, convolve_bias_bf16_exact)]
pub extern "polyasm" fn __convolve_bias_bf16_exact(
    convolution: Convolution,
    x: &[u16],
    w: &[u16],
    bias: &[f32],
    y: &mut [f32],
) {
    self::__convolve_bf16_exact(convolution, x, w, y);
    let places = convolution.window.output.iter().product::<usize>();
    for plane in 0..convolution.images * convolution.outputs {
        let shift = bias[plane % convolution.outputs];
        for place in 0..places {
            y[plane * places + place] += shift;
        }
    }
}

/// Defines the instruction of each product of this set within one relative
/// bound class of its exact answer (one part in a million for `within_micro`,
/// one in a thousand for `within_milli`): a machine answers each by any means
/// that keeps that bound, such as its own order of the sums, and the fallback
/// answers exactly through the exact instruction.
///
/// RNGD: the card spells the `within_milli` class of the BF16 products, the
/// attention and the convolutions on the engines the notes of their exact
/// instructions name, each sum in the order of the DPE accumulators.
/// Expected: within one part in a thousand.
macro_rules! within {
    ($($name:ident ($($argument:ident: $ty:ty),* $(,)?) $exact:ident;)+) => {$(
        #[doc = concat!("[`", stringify!($exact), "`] within the bound class its name carries.")]
        #[cfg(not(bootstrap))]
        #[::core::polyasm::extension(tensor, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}($($argument: $ty),*) {
            self::$exact($($argument),*)
        }
    )+};
}

within! {
    gemm_f32_within_micro(shape: Shape, a: &[f32], b: &[f32], c: &mut [f32])
        __gemm_f32_exact;
    gemm_f32_within_milli(shape: Shape, a: &[f32], b: &[f32], c: &mut [f32])
        __gemm_f32_exact;
    gemm_f64_within_micro(shape: Shape, a: &[f64], b: &[f64], c: &mut [f64])
        __gemm_f64_exact;
    gemm_f64_within_milli(shape: Shape, a: &[f64], b: &[f64], c: &mut [f64])
        __gemm_f64_exact;
    gemm_scaled_f32_within_micro(alpha: f32, shape: Shape, a: &[f32], b: &[f32], c: &mut [f32])
        __gemm_scaled_f32_exact;
    gemm_scaled_f32_within_milli(alpha: f32, shape: Shape, a: &[f32], b: &[f32], c: &mut [f32])
        __gemm_scaled_f32_exact;
    gemm_scaled_f64_within_micro(alpha: f64, shape: Shape, a: &[f64], b: &[f64], c: &mut [f64])
        __gemm_scaled_f64_exact;
    gemm_scaled_f64_within_milli(alpha: f64, shape: Shape, a: &[f64], b: &[f64], c: &mut [f64])
        __gemm_scaled_f64_exact;
    gemm_grouped_f32_within_micro(shape: Shape, routes: &[usize], a: &[f32], b: &[f32], c: &mut [f32])
        __gemm_grouped_f32_exact;
    gemm_grouped_f32_within_milli(shape: Shape, routes: &[usize], a: &[f32], b: &[f32], c: &mut [f32])
        __gemm_grouped_f32_exact;
    gemm_grouped_f64_within_micro(shape: Shape, routes: &[usize], a: &[f64], b: &[f64], c: &mut [f64])
        __gemm_grouped_f64_exact;
    gemm_grouped_f64_within_milli(shape: Shape, routes: &[usize], a: &[f64], b: &[f64], c: &mut [f64])
        __gemm_grouped_f64_exact;
    gemm_narrow_f8e4m3_within_micro(shape: Shape, a: &[u8], b: &[u8], c: &mut [u8])
        __gemm_narrow_f8e4m3_exact;
    gemm_narrow_f8e4m3_within_milli(shape: Shape, a: &[u8], b: &[u8], c: &mut [u8])
        __gemm_narrow_f8e4m3_exact;
    gemm_scaled_f8e4m3_within_micro(alpha: f32, shape: Shape, a: &[u8], b: &[u8], c: &mut [f32])
        __gemm_scaled_f8e4m3_exact;
    gemm_scaled_f8e4m3_within_milli(alpha: f32, shape: Shape, a: &[u8], b: &[u8], c: &mut [f32])
        __gemm_scaled_f8e4m3_exact;
    gemm_grouped_f8e4m3_within_micro(shape: Shape, routes: &[usize], a: &[u8], b: &[u8], c: &mut [f32])
        __gemm_grouped_f8e4m3_exact;
    gemm_grouped_f8e4m3_within_milli(shape: Shape, routes: &[usize], a: &[u8], b: &[u8], c: &mut [f32])
        __gemm_grouped_f8e4m3_exact;
    gemm_narrow_f8e5m2_within_micro(shape: Shape, a: &[u8], b: &[u8], c: &mut [u8])
        __gemm_narrow_f8e5m2_exact;
    gemm_narrow_f8e5m2_within_milli(shape: Shape, a: &[u8], b: &[u8], c: &mut [u8])
        __gemm_narrow_f8e5m2_exact;
    gemm_scaled_f8e5m2_within_micro(alpha: f32, shape: Shape, a: &[u8], b: &[u8], c: &mut [f32])
        __gemm_scaled_f8e5m2_exact;
    gemm_scaled_f8e5m2_within_milli(alpha: f32, shape: Shape, a: &[u8], b: &[u8], c: &mut [f32])
        __gemm_scaled_f8e5m2_exact;
    gemm_grouped_f8e5m2_within_micro(shape: Shape, routes: &[usize], a: &[u8], b: &[u8], c: &mut [f32])
        __gemm_grouped_f8e5m2_exact;
    gemm_grouped_f8e5m2_within_milli(shape: Shape, routes: &[usize], a: &[u8], b: &[u8], c: &mut [f32])
        __gemm_grouped_f8e5m2_exact;
    gemm_narrow_mxfp4_bf16_within_micro(shape: Shape, pitch: usize, a: &[u16], b: &[u8], exponents: &[u8], c: &mut [u16])
        __gemm_narrow_mxfp4_bf16_exact;
    gemm_narrow_mxfp4_bf16_within_milli(shape: Shape, pitch: usize, a: &[u16], b: &[u8], exponents: &[u8], c: &mut [u16])
        __gemm_narrow_mxfp4_bf16_exact;
    gemm_scaled_mxfp4_bf16_within_micro(alpha: f32, shape: Shape, pitch: usize, a: &[u16], b: &[u8], exponents: &[u8], c: &mut [f32])
        __gemm_scaled_mxfp4_bf16_exact;
    gemm_scaled_mxfp4_bf16_within_milli(alpha: f32, shape: Shape, pitch: usize, a: &[u16], b: &[u8], exponents: &[u8], c: &mut [f32])
        __gemm_scaled_mxfp4_bf16_exact;
    gemm_grouped_mxfp4_bf16_within_micro(shape: Shape, routes: &[usize], pitch: usize, a: &[u16], b: &[u8], exponents: &[u8], c: &mut [f32])
        __gemm_grouped_mxfp4_bf16_exact;
    gemm_grouped_mxfp4_bf16_within_milli(shape: Shape, routes: &[usize], pitch: usize, a: &[u16], b: &[u8], exponents: &[u8], c: &mut [f32])
        __gemm_grouped_mxfp4_bf16_exact;
    gemm_bf16_within_micro(shape: Shape, a: &[u16], b: &[u16], c: &mut [f32])
        __gemm_bf16_exact;
    gemm_bf16_within_milli(shape: Shape, a: &[u16], b: &[u16], c: &mut [f32])
        __gemm_bf16_exact;
    gemm_narrow_bf16_within_micro(
        shape: Shape,
        a: &[u16],
        b: &[u16],
        c: &mut [u16],
    ) __gemm_narrow_bf16_exact;
    gemm_narrow_bf16_within_milli(
        shape: Shape,
        a: &[u16],
        b: &[u16],
        c: &mut [u16],
    ) __gemm_narrow_bf16_exact;
    gemm_scaled_bf16_within_micro(
        alpha: f32,
        shape: Shape,
        a: &[u16],
        b: &[u16],
        c: &mut [f32],
    ) __gemm_scaled_bf16_exact;
    gemm_scaled_bf16_within_milli(
        alpha: f32,
        shape: Shape,
        a: &[u16],
        b: &[u16],
        c: &mut [f32],
    ) __gemm_scaled_bf16_exact;
    gemm_f8e4m3_within_micro(shape: Shape, a: &[u8], b: &[u8], c: &mut [f32])
        __gemm_f8e4m3_exact;
    gemm_f8e4m3_within_milli(shape: Shape, a: &[u8], b: &[u8], c: &mut [f32])
        __gemm_f8e4m3_exact;
    gemm_f8e5m2_within_micro(shape: Shape, a: &[u8], b: &[u8], c: &mut [f32])
        __gemm_f8e5m2_exact;
    gemm_f8e5m2_within_milli(shape: Shape, a: &[u8], b: &[u8], c: &mut [f32])
        __gemm_f8e5m2_exact;
    gemm_grouped_bf16_within_micro(
        shape: Shape,
        routes: &[usize],
        a: &[u16],
        b: &[u16],
        c: &mut [f32],
    ) __gemm_grouped_bf16_exact;
    gemm_grouped_bf16_within_milli(
        shape: Shape,
        routes: &[usize],
        a: &[u16],
        b: &[u16],
        c: &mut [f32],
    ) __gemm_grouped_bf16_exact;
    gemm_mxfp4_bf16_within_micro(
        shape: Shape,
        pitch: usize,
        a: &[u16],
        b: &[u8],
        exponents: &[u8],
        c: &mut [f32],
    ) __gemm_mxfp4_bf16_exact;
    gemm_mxfp4_bf16_within_milli(
        shape: Shape,
        pitch: usize,
        a: &[u16],
        b: &[u8],
        exponents: &[u8],
        c: &mut [f32],
    ) __gemm_mxfp4_bf16_exact;
    attend_bf16_within_micro(
        attention: Attention,
        scale: f32,
        q: &[u16],
        k: &[u16],
        v: &[u16],
        out: &mut [u16],
    ) __attend_bf16_exact;
    attend_bf16_within_milli(
        attention: Attention,
        scale: f32,
        q: &[u16],
        k: &[u16],
        v: &[u16],
        out: &mut [u16],
    ) __attend_bf16_exact;
    attend_head_bf16_within_micro(
        attention: Attention,
        scale: f32,
        slot: usize,
        q: &[u16],
        k: &[u16],
        v: &[u16],
        totals: &mut [f32],
    ) __attend_head_bf16_exact;
    attend_head_bf16_within_milli(
        attention: Attention,
        scale: f32,
        slot: usize,
        q: &[u16],
        k: &[u16],
        v: &[u16],
        totals: &mut [f32],
    ) __attend_head_bf16_exact;
    attend_wide_bf16_within_micro(
        attention: Attention,
        scale: f32,
        q: &[u16],
        k: &[u16],
        v: &[u16],
        out: &mut [f32],
    ) __attend_wide_bf16_exact;
    attend_wide_bf16_within_milli(
        attention: Attention,
        scale: f32,
        q: &[u16],
        k: &[u16],
        v: &[u16],
        out: &mut [f32],
    ) __attend_wide_bf16_exact;
    convolve_bf16_within_micro(
        convolution: Convolution,
        x: &[u16],
        w: &[u16],
        y: &mut [f32],
    ) __convolve_bf16_exact;
    convolve_bf16_within_milli(
        convolution: Convolution,
        x: &[u16],
        w: &[u16],
        y: &mut [f32],
    ) __convolve_bf16_exact;
    convolve_bias_bf16_within_micro(
        convolution: Convolution,
        x: &[u16],
        w: &[u16],
        bias: &[f32],
        y: &mut [f32],
    ) __convolve_bias_bf16_exact;
    convolve_bias_bf16_within_milli(
        convolution: Convolution,
        x: &[u16],
        w: &[u16],
        bias: &[f32],
        y: &mut [f32],
    ) __convolve_bias_bf16_exact;
}

/// Writes the product `a · b` of the extents `shape` into `c`, each cell the
/// sum of its products over the rows of `b` in order through `step`: zero in
/// every cell for a depth of zero; for one column of `b` and a depth of one
/// of a type of two lanes or fewer one product of one lane through `part` and
/// `step` a cell; for one column of `b` on consecutive
/// elements through [`self::columned`]; for two, four or eight
/// columns below `L`, on consecutive
/// rows of `b` through [`self::narrows`], the vectors of its rows adding
/// through `merge`; for fewer columns than one vector through
/// [`self::narrowed`]; for one row of `a` through [`self::line`] or
/// [`self::single`]; else through [`self::wider`]. A product whose extents
/// reach past its matrices traps before it writes a cell.
#[inline(always)]
fn product_wide<
    T: Copy + Default,
    const L: usize,
    const R: usize,
    const S: usize,
>(
    shape: Shape,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    (part, put): (impl Fn(&[T]) -> [T; L], impl Fn(&mut [T], [T; L])),
    (dot, add, merge): (
        impl Fn(&[T], &[T]) -> T,
        impl Fn(T, T) -> T,
        impl Fn([T; L], [T; L]) -> [T; L],
    ),
) {
    let Shape {
        rows,
        columns,
        depth,
        strides: [at, down, to],
    } = shape;
    if rows == 0 || columns == 0 {
        return;
    }
    let end = |count: usize, stride: usize, extent: usize| {
        let last = (count - 1).checked_mul(stride);
        last.and_then(|it| it.checked_add(extent)).unwrap()
    };
    let c = &mut c[..end(rows, to, columns)];
    if depth == 0 {
        for row in 0..rows {
            c[row * to..][..columns].fill(T::default());
        }
        return;
    }
    let (a, b) = (&a[..end(rows, at, depth)], &b[..end(depth, down, columns)]);
    if S <= 2 && columns == 1 && depth == 1 {
        let ys = part(b);
        for row in 0..rows {
            let xs = part(&a[row * at..][..1]);
            c[row * to] = step([T::default(); L], xs, ys)[0];
        }
        return;
    }
    if columns == 1 && down == 1 {
        let sums = (&dot, (&add, &part, &merge));
        return self::columned::<T, L, S>(shape, (a, b, c), &step, sums);
    }
    let (at, sums) = ((a, b, &mut *c), (&add, &part, &merge));
    match (columns, down == columns) {
        (2, true) if 2 < L => {
            return self::narrows::<T, L, 2>(shape, at, &step, sums);
        }
        (4, true) if 4 < L => {
            return self::narrows::<T, L, 4>(shape, at, &step, sums);
        }
        (8, true) if 8 < L => {
            return self::narrows::<T, L, 8>(shape, at, &step, sums);
        }
        _ => {}
    }
    let parts = (&part, &put);
    if columns < L {
        return self::narrowed::<T, L, R>(shape, (a, b, c), &step, parts);
    }
    if rows == 1 {
        return self::one_row::<T, L>(shape, (a, b, c), &step, (&add, parts));
    }
    let sums = (&dot, sums);
    self::wider::<T, L, R, S>(shape, (a, b, c), &step, sums, parts);
}

/// Writes the one row of `c` of the product `a · b` of the extents `shape`
/// of `L` columns or more where `a` holds one row, as [`self::product_wide`]
/// chooses: through [`self::line`] or [`self::single`], in a function out of
/// line, so the entry of [`self::product_wide`] holds neither.
#[inline(never)]
fn one_row<T: Copy + Default, const L: usize>(
    shape: Shape,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    (add, parts): (
        &impl Fn(T, T) -> T,
        (&impl Fn(&[T]) -> [T; L], &impl Fn(&mut [T], [T; L])),
    ),
) {
    let Shape {
        columns,
        strides: [_, down, _],
        ..
    } = shape;
    let at = (a, b, c);
    let (lined, dense) = crate::consts::LINED;
    let dense = down == columns && columns >= dense * L;
    match columns >= lined * L || dense {
        true if size_of_val(b) >= crate::consts::RESIDENT.start => {
            self::line::<T, L, true>(shape, at, step, parts)
        }
        true => self::line::<T, L, false>(shape, at, step, parts),
        false => self::single::<T, L>(shape, at, step, (add, parts)),
    }
}

/// Writes the product `a · b` of the extents `shape` of one column of `b` on
/// consecutive elements: for four rows or more of `a` of two, four or eight
/// elements one after the other through [`self::shorts`], for fewer
/// consecutive elements than one vector else through [`self::short`], else,
/// over a depth of two vectors or more or a type of two lanes or fewer, the
/// rows in blocks of four through [`self::columns`], then one dot product
/// through `dot` a row, in a function of its own, so the entry of
/// [`self::product_wide`] stays short.
#[inline(always)]
fn columned<T: Copy + Default, const L: usize, const S: usize>(
    shape: Shape,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    (dot, (add, part, merge)): (
        &impl Fn(&[T], &[T]) -> T,
        (
            &impl Fn(T, T) -> T,
            &impl Fn(&[T]) -> [T; L],
            &impl Fn([T; L], [T; L]) -> [T; L],
        ),
    ),
) {
    let Shape {
        rows,
        depth,
        strides: [at, _, to],
        ..
    } = shape;
    if rows >= 4 {
        let (slices, sums) = ((a, b, &mut *c), (add, part));
        match (depth, at == depth) {
            (2, true) => {
                return self::shorts::<T, L, 2>(shape, slices, step, sums);
            }
            (4, true) => {
                return self::shorts::<T, L, 4>(shape, slices, step, sums);
            }
            (8, true) => {
                return self::shorts::<T, L, 8>(shape, slices, step, sums);
            }
            _ => {}
        }
    }
    if depth < L {
        return self::short::<T, L>(shape, (a, b, c), step, (add, part));
    }
    let blocks = match depth >= 2 * L || S <= 2 {
        true => rows / 4 * 4,
        false => 0,
    };
    if blocks > 0 {
        let slices = (a, b, &mut *c);
        self::columns::<T, L>(shape, slices, step, (part, merge));
    }
    for row in blocks..rows {
        c[row * to] = dot(&a[row * at..][..depth], b);
    }
}

/// Writes the product `a · b` of the extents `shape` of `L` columns or more
/// over two rows or more of `a` through [`self::band`]: for `b` off the bound
/// of a vector of a type of eight lanes or fewer, its rows a whole count of
/// vectors apart and [`crate::consts::BOUNDED`] vectors wide or more, the
/// columns before the bound through the parts of `parts`, then the columns from
/// the bound on as a product of their own, so every vector of `b` reads on its
/// bound; where a run of four vectors of `b` spans [`crate::consts::QUADS`]
/// bytes at most, over rows that leave a block of `R` rows part filled, over
/// two blocks of `R` rows at most or a depth of [`crate::consts::SHALLOW`] rows
/// at most, in blocks of four rows the columns in runs of four vectors of `L`
/// lanes, then in blocks of `R` rows in runs of two vectors, then of one
/// vector, through [`self::tall`] for a type of eight lanes over a depth past
/// [`crate::consts::SHALLOW`] rows and a whole count of blocks of twice
/// [`crate::consts::ROWS`] rows, then the columns past the last vector through
/// [`self::last`], in a function of its own, so the entry of
/// [`self::product_wide`] stays short.
#[inline(always)]
fn wider<T: Copy + Default, const L: usize, const R: usize, const S: usize>(
    shape: Shape,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    sums: (
        &impl Fn(&[T], &[T]) -> T,
        (
            &impl Fn(T, T) -> T,
            &impl Fn(&[T]) -> [T; L],
            &impl Fn([T; L], [T; L]) -> [T; L],
        ),
    ),
    parts: (&impl Fn(&[T]) -> [T; L], &impl Fn(&mut [T], [T; L])),
) {
    let Shape {
        rows,
        columns,
        depth,
        ..
    } = shape;
    if L <= 8 && columns >= crate::consts::BOUNDED * L {
        let lead = b.as_ptr().align_offset(size_of::<[T; L]>());
        let whole = shape.strides[1].is_multiple_of(L);
        if lead > 0 && whole {
            let edge = Shape {
                columns: lead,
                ..shape
            };
            let at = (a, b, &mut *c);
            self::band::<T, L, R, 1, true>(edge, (0, lead), at, step, parts);
            let rest = Shape {
                columns: columns - lead,
                ..shape
            };
            let at = (a, &b[lead..], &mut c[lead..]);
            return self::wider::<T, L, R, S>(rest, at, step, sums, parts);
        }
    }
    let (pairs, whole) = (columns / (2 * L) * (2 * L), columns / L * L);
    let bytes = depth * 2 * L * size_of::<T>();
    let packs = R >= 8 && rows >= 4 * R && depth <= crate::consts::DEEP;
    let packs = packs && bytes >= crate::consts::PACKED;
    let fits = depth * 4 * L * size_of::<T>() <= crate::consts::QUADS;
    let strip = fits
        && (rows % R != 0 || depth <= crate::consts::SHALLOW || rows <= 2 * R);
    let quads = usize::from(strip) * (columns / (4 * L) * (4 * L));
    for column in (0..quads).step_by(4 * L) {
        let run = (column, L);
        self::band::<T, L, 4, 4, false>(
            shape,
            run,
            (a, b, &mut *c),
            step,
            parts,
        );
    }
    for column in (quads..pairs).step_by(2 * L) {
        if packs && !strip {
            let at = (a, b, &mut *c);
            self::packed::<T, L, R>(shape, column, at, step, parts);
            continue;
        }
        let run = (column, L);
        self::band::<T, L, R, 2, false>(
            shape,
            run,
            (a, b, &mut *c),
            step,
            parts,
        );
    }
    let deep = rows.is_multiple_of(2 * crate::consts::ROWS)
        && depth > crate::consts::SHALLOW;
    if whole > pairs && L == 8 && deep {
        self::tall::<T, L>(shape, pairs, (a, b, &mut *c), step, parts);
    } else if whole > pairs {
        let run = (pairs, L);
        self::band::<T, L, R, 1, false>(
            shape,
            run,
            (a, b, &mut *c),
            step,
            parts,
        );
    }
    if columns > whole {
        self::last::<T, L, R, S>(shape, whole, (a, b, c), step, sums, parts);
    }
}

/// Writes the run of `c` of one vector from `column` of the product `a · b`
/// of the extents `shape` through [`self::band`] in blocks of twice
/// [`crate::consts::ROWS`] rows, in a function of its own, so the entry of
/// [`self::wider`] stays short.
#[inline(always)]
fn tall<T: Copy + Default, const L: usize>(
    shape: Shape,
    column: usize,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    parts: (&impl Fn(&[T]) -> [T; L], &impl Fn(&mut [T], [T; L])),
) {
    let run = (column, L);
    let at = (a, b, c);
    self::band::<T, L, { 2 * crate::consts::ROWS }, 1, false>(
        shape, run, at, step, parts,
    );
}

/// Writes the product `a · b` of the extents `shape` of fewer columns than
/// one vector through [`self::band`] and the parts of `parts`, in a function
/// of its own, so the entry of [`self::product_wide`] stays short.
#[inline(always)]
fn narrowed<T: Copy + Default, const L: usize, const R: usize>(
    shape: Shape,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    parts: (&impl Fn(&[T]) -> [T; L], &impl Fn(&mut [T], [T; L])),
) {
    let run = (0, shape.columns);
    self::band::<T, L, R, 1, true>(shape, run, (a, b, c), step, parts);
}

/// Writes the columns of `c` from `whole` on, past the last vector, of the
/// product `a · b` of the extents `shape`: one, two, four or eight of them
/// over four rows or more and a depth of [`crate::consts::DEEP`] at most
/// through [`self::tails`], else through [`self::band`] and the parts of
/// `parts`, in a function of its own, so the entry of [`self::product_wide`]
/// stays short.
#[inline(always)]
fn last<T: Copy + Default, const L: usize, const R: usize, const S: usize>(
    shape: Shape,
    whole: usize,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    sums: (
        &impl Fn(&[T], &[T]) -> T,
        (
            &impl Fn(T, T) -> T,
            &impl Fn(&[T]) -> [T; L],
            &impl Fn([T; L], [T; L]) -> [T; L],
        ),
    ),
    parts: (&impl Fn(&[T]) -> [T; L], &impl Fn(&mut [T], [T; L])),
) {
    let Shape {
        rows,
        columns,
        depth,
        ..
    } = shape;
    let (fits, at) =
        (rows >= 4 && depth <= crate::consts::DEEP, (a, b, &mut *c));
    match (columns - whole, fits) {
        (1, true) if depth >= 2 * L || S <= 2 => {
            return self::tails::<T, L, 1>(shape, whole, at, step, sums);
        }
        (2, true) if L <= 8 => {
            return self::tails::<T, L, 2>(shape, whole, at, step, sums);
        }
        (4, true) if 4 < L => {
            return self::tails::<T, L, 4>(shape, whole, at, step, sums);
        }
        (8, true) if 8 < L => {
            return self::tails::<T, L, 8>(shape, whole, at, step, sums);
        }
        _ => {}
    }
    let run = (whole, columns - whole);
    self::band::<T, L, R, 1, true>(shape, run, (a, b, c), step, parts);
}

/// Writes the `C` columns of `c` from `whole` on of the product `a · b` of
/// the extents `shape` over one panel of those `C` elements of each row of
/// `b`, [`crate::consts::DEEP`] rows at most, copied one row after the other:
/// the one column through [`self::columns`] and the rows past its last block of
/// four through `dot`, two or more through [`self::narrows`], so the vectors
/// of the columns hold the cells of several rows of `c`, in a function of its
/// own, so its loops hold the registers alone.
#[inline(always)]
fn tails<T: Copy + Default, const L: usize, const C: usize>(
    shape: Shape,
    whole: usize,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    (dot, (add, part, merge)): (
        &impl Fn(&[T], &[T]) -> T,
        (
            &impl Fn(T, T) -> T,
            &impl Fn(&[T]) -> [T; L],
            &impl Fn([T; L], [T; L]) -> [T; L],
        ),
    ),
) {
    let Shape {
        rows,
        depth,
        strides: [at, down, to],
        ..
    } = shape;
    let mut panel = MaybeUninit::<[[T; C]; crate::consts::DEEP]>::uninit();
    let lines = panel.as_mut_ptr().cast::<T>();
    for k in 0..depth {
        // SAFETY: the columns from `whole` lie inside the columns of `b` and
        // the row inside its rows, the extents [`self::product_wide`] cuts `b`
        // to, and the row of the panel inside its rows, `depth` passing
        // [`crate::consts::DEEP`] nowhere.
        unsafe {
            let from = b.as_ptr().add(k * down + whole);
            ptr::copy_nonoverlapping(from, lines.add(k * C), C);
        }
    }
    let inner = Shape {
        columns: C,
        strides: [at, C, to],
        ..shape
    };
    // SAFETY: the loop above writes the first `depth` rows of the panel.
    let flat = unsafe { slice::from_raw_parts(lines, depth * C) };
    let c = &mut c[whole..];
    match C {
        1 => {
            let sums = (part, merge);
            self::columns::<T, L>(inner, (a, flat, &mut *c), step, sums);
            for row in rows / 4 * 4..rows {
                c[row * to] = dot(&a[row * at..][..depth], flat);
            }
        }
        _ => {
            let sums = (add, part, merge);
            self::narrows::<T, L, C>(inner, (a, flat, c), step, sums);
        }
    }
}

/// Writes the cells of the run of `c` of two vectors from `column` over
/// every row as [`self::band`] writes them, over one panel of the rows of
/// `b`, [`crate::consts::DEEP`] at most, the two vectors of the run of each row
/// first copied one row after the other, so every block of rows reads the
/// panel in order.
#[inline(always)]
fn packed<T: Copy + Default, const L: usize, const R: usize>(
    shape: Shape,
    column: usize,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    parts: (&impl Fn(&[T]) -> [T; L], &impl Fn(&mut [T], [T; L])),
) {
    let Shape {
        depth,
        strides: [at, down, to],
        ..
    } = shape;
    let mut panel = MaybeUninit::<[[[T; L]; 2]; crate::consts::DEEP]>::uninit();
    let rows = panel.as_mut_ptr().cast::<T>();
    for k in 0..depth {
        // SAFETY: the run lies inside the columns of `b` and the row inside
        // its rows, the extents [`self::product_wide`] cuts `b` to, and the row
        // of the panel inside its rows, `depth` passing [`crate::consts::DEEP`]
        // nowhere.
        unsafe {
            let from = b.as_ptr().add(k * down + column);
            ptr::copy_nonoverlapping(from, rows.add(k * 2 * L), 2 * L);
        }
    }
    let inner = Shape {
        strides: [at, 2 * L, to],
        ..shape
    };
    // SAFETY: the loop above writes the first `depth` rows of the panel.
    let flat = unsafe { slice::from_raw_parts(rows, depth * 2 * L) };
    let at = (a, flat, &mut c[column..]);
    self::band::<T, L, R, 2, false>(inner, (0, L), at, step, parts);
}

/// Writes the one row of `c` where `a` holds one row: for a row of `c` of
/// [`crate::consts::FOURS`] bytes at most and `b` below the first bytes of
/// [`crate::consts::RESIDENT`], for each eight rows of `b` in order the
/// elements of `a` at their places in every lane summed through `step` with
/// the vectors of those rows of `b` into the vectors of `c`, one load and one
/// store of each vector of `c` for the eight, the first eight from zero, else
/// each cell zero first, then each
/// row past the last eight alone, the lanes past the last vector through the
/// parts of `parts`, so each cell sums its rows of `b` in order and `b`
/// reads in the order of its elements, eight rows at a time for the shorter
/// rows, where `FETCH` holds each vector of a row fetching the line
/// [`crate::consts::STREAMED`] bytes past it, in a function of its own, so the
/// entry of [`self::product_wide`] stays short.
#[inline(always)]
fn line<T: Copy + Default, const L: usize, const FETCH: bool>(
    Shape {
        columns,
        depth,
        strides: [_, down, _],
        ..
    }: Shape,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    (part, put): (&impl Fn(&[T]) -> [T; L], &impl Fn(&mut [T], [T; L])),
) {
    let c = &mut c[..columns];
    let fours = !FETCH && columns * size_of::<T>() <= crate::consts::FOURS;
    let steps = if fours { depth / 8 * 8 } else { 0 };
    if steps == 0 {
        c.fill(T::default());
    }
    for k in (0..steps).step_by(8) {
        let xs: [T; 8] = array::from_fn(|j| a[k + j]);
        // SAFETY: the eight rows from `k` lie inside the depth, the extents
        // [`self::product_wide`] cuts `b` to.
        let row = |j: usize| unsafe { b.as_ptr().add((k + j) * down) };
        let rows: [*const T; 8] = array::from_fn(row);
        let (cs, rest) = c.as_chunks_mut::<L>();
        for (v, acc) in cs.iter_mut().enumerate() {
            let mut sum = if k == 0 { [T::default(); L] } else { *acc };
            for (&x, &row) in xs.iter().zip(&rows) {
                // SAFETY: the vector `v` lies inside the columns of each row.
                let y =
                    part(unsafe { slice::from_raw_parts(row.add(v * L), L) });
                sum = step(sum, [x; L], y);
            }
            *acc = sum;
        }
        if !rest.is_empty() {
            let mut sum = if k == 0 {
                [T::default(); L]
            } else {
                part(rest)
            };
            for (j, &x) in xs.iter().enumerate() {
                let start = (k + j) * down + cs.len() * L;
                sum = step(sum, [x; L], part(&b[start..][..rest.len()]));
            }
            put(rest, sum);
        }
    }
    for (k, &x) in (steps..).zip(&a[steps..depth]) {
        let (ys, tail) = b[k * down..][..columns].as_chunks::<L>();
        let (cs, rest) = c.as_chunks_mut::<L>();
        for (acc, y) in cs.iter_mut().zip(ys) {
            if FETCH {
                let at = y.as_ptr().cast::<u8>();
                <u8 as memory::Memory>::fetch(
                    at.wrapping_add(crate::consts::STREAMED),
                );
            }
            *acc = step(*acc, [x; L], *y);
        }
        if !rest.is_empty() {
            put(rest, step(part(rest), [x; L], part(tail)));
        }
    }
}

/// Writes the cells of the run of `c` of `N` vectors from the first place of
/// `run` over every row, the lanes of its last vector through the parts of
/// `parts` where `PART` holds, as many as the second place of `run` names:
/// the rows in blocks of `R` rows, then five to seven rows past them, where
/// `R` names eight, as one more block of eight whose rows past the last row
/// read and write the last row, each such cell written again holding the
/// same sum, then of four where `R` passes four, then
/// three rows past a block, where `PART` holds, as one more block of four
/// over the last four rows, each cell written twice holding the same sum,
/// else of two and one, each through [`self::block`].
#[inline(always)]
fn band<
    T: Copy + Default,
    const L: usize,
    const R: usize,
    const N: usize,
    const PART: bool,
>(
    shape: Shape,
    run: (usize, usize),
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    parts: (&impl Fn(&[T]) -> [T; L], &impl Fn(&mut [T], [T; L])),
) {
    let mut row = 0;
    while row + R <= shape.rows {
        let at = (row, run);
        self::block::<T, L, N, R, PART>(
            shape,
            at,
            (a, b, &mut *c),
            step,
            parts,
        );
        row += R;
    }
    if R == 8 && shape.rows - row >= 5 {
        let at = (row, run);
        self::block::<T, L, N, R, PART>(shape, at, (a, b, c), step, parts);
        return;
    }
    if R > 4 && shape.rows - row >= 4 {
        let at = (row, run);
        self::block::<T, L, N, 4, PART>(
            shape,
            at,
            (a, b, &mut *c),
            step,
            parts,
        );
        row += 4;
    }
    if PART && row > 0 && shape.rows - row == 3 {
        let at = (row - 1, run);
        self::block::<T, L, N, 4, PART>(shape, at, (a, b, c), step, parts);
        return;
    }
    if shape.rows - row >= 2 {
        let at = (row, run);
        self::block::<T, L, N, 2, PART>(
            shape,
            at,
            (a, b, &mut *c),
            step,
            parts,
        );
        row += 2;
    }
    if shape.rows > row {
        let at = (row, run);
        self::block::<T, L, N, 1, PART>(shape, at, (a, b, c), step, parts);
    }
}

/// Writes the cells of `G` rows of `c` from `row` over the run of `N`
/// vectors from `column`, the last of `lanes` lanes: each cell a lane of the
/// sum of its row, summed through `step` over the element of its row of `a`
/// in every lane and the vector of `b` at its place, one row of `b` a step,
/// the last vector read and written through the parts of `parts` where `PART`
/// holds, and for a run of two or four vectors of sixteen lanes every vector
/// written through them in [`self::stores`], the rows in two halves of their
/// own loops, so each loop unrolls whole, each row read from its own start, so
/// the address of its element is one add a step; a row of the block past the
/// last row reads and writes the last row.
#[inline(always)]
fn block<
    T: Copy + Default,
    const L: usize,
    const N: usize,
    const G: usize,
    const PART: bool,
>(
    Shape {
        rows,
        depth,
        strides: [at, down, to],
        ..
    }: Shape,
    (row, (column, lanes)): (usize, (usize, usize)),
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    (part, put): (&impl Fn(&[T]) -> [T; L], &impl Fn(&mut [T], [T; L])),
) {
    let mut sums = [[[T::default(); L]; N]; G];
    let place = |g: usize| (row + g).min(rows - 1);
    // SAFETY: the rows lie inside the rows of `a`, the extents
    // [`self::product_wide`] cuts `a` to.
    let xs: [*const T; G] =
        array::from_fn(|g| unsafe { a.as_ptr().add(place(g) * at) });
    // SAFETY: [`self::product_wide`] writes every cell of a depth of zero
    // before it reaches a block, so the loop below runs once or more.
    unsafe { hint::assert_unchecked(depth > 0) };
    for k in 0..depth {
        let line = k * down + column;
        // SAFETY: the run lies inside the columns of `b` and `k` inside its
        // rows, the extents [`self::product_wide`] cuts `b` to. Each run one
        // partial load of the vector set, the whole runs too: a copy of `L`
        // lanes out of linear memory reads them apart, one or a few at a
        // time.
        let ys: [[T; L]; N] = array::from_fn(|v| unsafe {
            let start = line + v * L;
            match PART && v + 1 == N {
                true => part(b.get_unchecked(start..start + lanes)),
                false => part(b.get_unchecked(start..start + L)),
            }
        });
        let (top, bottom) = sums.split_at_mut(G / 2);
        for (sum, &from) in top.iter_mut().zip(&xs) {
            // SAFETY: `k` lies inside the columns of `a`, the extents
            // [`self::product_wide`] cuts `a` to.
            let x = [unsafe { *from.add(k) }; L];
            for (acc, &y) in sum.iter_mut().zip(&ys) {
                *acc = step(*acc, x, y);
            }
        }
        for (sum, &from) in bottom.iter_mut().zip(&xs[G / 2..]) {
            // SAFETY: as for the rows above.
            let x = [unsafe { *from.add(k) }; L];
            for (acc, &y) in sum.iter_mut().zip(&ys) {
                *acc = step(*acc, x, y);
            }
        }
    }
    if (N == 2 || N == 4) && L >= 16 {
        let (top, bottom) = sums.split_at(G / 2);
        for (g, sum) in top.iter().enumerate() {
            self::stores::<T, L, N>(&mut *c, place(g) * to + column, sum, put);
        }
        for (g, sum) in (G / 2..).zip(bottom) {
            self::stores::<T, L, N>(&mut *c, place(g) * to + column, sum, put);
        }
        return;
    }
    for (g, sum) in sums.iter().enumerate() {
        let place = place(g) * to + column;
        for (v, &s) in sum.iter().enumerate() {
            // SAFETY: the row and the run lie inside the cells of `c`, the
            // extents [`self::product_wide`] cuts `c` to.
            unsafe {
                let cell = place + v * L;
                match PART && v + 1 == N {
                    true => put(c.get_unchecked_mut(cell..cell + lanes), s),
                    false => put(c.get_unchecked_mut(cell..cell + L), s),
                }
            }
        }
    }
}

/// Writes each vector of `sum` into the cells of `c` from `place` through
/// `put`, so each write stays one store of a vector.
#[inline(always)]
fn stores<T: Copy, const L: usize, const N: usize>(
    c: &mut [T],
    place: usize,
    sum: &[[T; L]; N],
    put: &impl Fn(&mut [T], [T; L]),
) {
    for (v, &s) in sum.iter().enumerate() {
        let cell = place + v * L;
        // SAFETY: the row and the run lie inside the cells of `c`, the
        // extents [`self::product_wide`] cuts `c` to.
        put(unsafe { c.get_unchecked_mut(cell..cell + L) }, s);
    }
}

/// Writes the cells of the rows of `c` in blocks of four of the product `a ·
/// b` of the extents `shape` for one column of `b` on consecutive elements
/// through [`self::column`], fetching ahead where `a` spans
/// [`crate::consts::STRIDED`] bytes or more, in a function of its own, so its
/// loops hold the registers alone.
#[inline(always)]
fn columns<T: Copy + Default, const L: usize>(
    shape: Shape,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    sums: (&impl Fn(&[T]) -> [T; L], &impl Fn([T; L], [T; L]) -> [T; L]),
) {
    let far = size_of_val(a) >= crate::consts::STRIDED;
    // eight lanes and fewer keep the one body of a lead the column decides
    // at run time; sixteen lanes take the peeled body off the fetch road
    // alone, from twice the column, and off the vector bound alone, the
    // plain body else with its lead a constant zero
    let bytes = shape.depth * size_of::<T>();
    let lead = b.as_ptr().align_offset(size_of::<[T; L]>());
    let peeled = match L <= 8 {
        true => true,
        false => !far && bytes >= 2 * crate::consts::PEELED && lead != 0,
    };
    for row in (0..shape.rows / 4 * 4).step_by(4) {
        let at = (a, b, &mut *c);
        match (far, peeled) {
            (true, true) => {
                self::column::<T, L, true, true>(shape, row, at, step, sums)
            }
            (true, false) => {
                self::column::<T, L, true, false>(shape, row, at, step, sums)
            }
            (false, true) => {
                self::column::<T, L, false, true>(shape, row, at, step, sums)
            }
            (false, false) => {
                self::column::<T, L, false, false>(shape, row, at, step, sums)
            }
        }
    }
}

/// Writes the cells of four rows of the one column of `c` from `row`, where
/// `b` holds that column on consecutive elements: each cell, where `PEEL`
/// holds (the choice of [`self::columns`] for a column of
/// [`crate::consts::PEELED`] bytes or more of a type of eight lanes or fewer,
/// or of twice that of sixteen lanes where `FETCH` stays off), the elements
/// of its row of `a` and of `b` before the first vector of `b` on its bound
/// as one vector of the first chain through `part`, then the sum
/// of the vectors of its row of `a` and of `b` through `step` in two chains
/// of `L` lanes, a pair of vectors a step, each step fetching the pair of the
/// four
/// rows past them where `FETCH` holds, the rows in two halves of their own
/// loops,
/// so each loop unrolls whole, then the elements past the last pair,
/// where they remain, as one vector of the first chain through `part`, and of
/// the second where they pass one vector, where the two chains add through
/// `merge`, then the vectors of the four rows in pairs of lanes through
/// `merge`, two rows into one vector and those two into one, then that
/// vector with its lanes swapped inside each run of the lanes of one row, so
/// the first lane of each run holds the cell of its row.
#[inline(always)]
fn column<
    T: Copy + Default,
    const L: usize,
    const FETCH: bool,
    const PEEL: bool,
>(
    Shape {
        depth,
        strides: [at, _, to],
        ..
    }: Shape,
    row: usize,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    (part, merge): (
        &impl Fn(&[T]) -> [T; L],
        &impl Fn([T; L], [T; L]) -> [T; L],
    ),
) {
    let peeled = L > 8 || depth * size_of::<T>() >= crate::consts::PEELED;
    let lead = match PEEL && peeled {
        true => b.as_ptr().align_offset(size_of::<[T; L]>()).min(depth),
        false => 0,
    };
    let pairs = lead + (depth - lead) / (2 * L) * (2 * L);
    let mut sums = [[[T::default(); L]; 2]; 4];
    if lead > 0 {
        let ys = part(&b[..lead]);
        for (g, sum) in sums.iter_mut().enumerate() {
            sum[0] = step(sum[0], part(&a[(row + g) * at..][..lead]), ys);
        }
    }
    for k in (lead..pairs).step_by(2 * L) {
        // SAFETY: the pair lies inside the depth, the extents
        // [`self::product_wide`] cuts `a` and `b` to.
        let ys: [[T; L]; 2] = array::from_fn(|v| unsafe {
            part(b.get_unchecked(k + v * L..k + v * L + L))
        });
        let (top, bottom) = sums.split_at_mut(2);
        if FETCH {
            // sixteen lanes the first line of each pair alone, the line past
            // it to the adjacent fetch of the cache
            let lines = match L >= 16 {
                true => 1,
                false => 2,
            };
            for g in 4..8 {
                for v in 0..lines {
                    let next = (row + g) * at + k + v * L;
                    <u8 as memory::Memory>::fetch(
                        a.as_ptr().wrapping_add(next).cast(),
                    );
                }
            }
        }
        for (g, sum) in top.iter_mut().enumerate() {
            for (v, acc) in sum.iter_mut().enumerate() {
                // SAFETY: the pair lies inside the row `row + g` of `a`, the
                // extents [`self::product_wide`] cuts `a` to.
                let x = unsafe {
                    let at = (row + g) * at + k + v * L;
                    part(a.get_unchecked(at..at + L))
                };
                *acc = step(*acc, x, ys[v]);
            }
        }
        for (g, sum) in (2..).zip(bottom.iter_mut()) {
            for (v, acc) in sum.iter_mut().enumerate() {
                // SAFETY: as for the rows above.
                let x = unsafe {
                    let at = (row + g) * at + k + v * L;
                    part(a.get_unchecked(at..at + L))
                };
                *acc = step(*acc, x, ys[v]);
            }
        }
    }
    let rest = |from: &[T], v: usize| {
        let start = (pairs + v * L).min(depth);
        // SAFETY: `start` and the end lie inside the depth, which `from`
        // holds.
        part(unsafe { from.get_unchecked(start..(start + L).min(depth)) })
    };
    let ys = [rest(b, 0), rest(b, 1)];
    // The rows in a plain loop over the sums, no closure that holds them out
    // of line, so the sums stay values of the loop above.
    let mut rows = [[T::default(); L]; 4];
    for (g, (cells, &[mut p, mut q])) in rows.iter_mut().zip(&sums).enumerate()
    {
        if pairs < depth {
            let cell = (row + g) * at;
            // SAFETY: the row `row + g` lies inside the rows of `a`, the
            // extents [`self::product_wide`] cuts `a` to.
            let xs = unsafe { a.get_unchecked(cell..cell + depth) };
            p = step(p, rest(xs, 0), ys[0]);
            if pairs + L < depth {
                q = step(q, rest(xs, 1), ys[1]);
            }
        }
        *cells = merge(p, q);
    }
    let pair = |x: [T; L], y: [T; L]| {
        let half = |odd: usize| -> [T; L] {
            array::from_fn(|k| match k < L / 2 {
                true => x[2 * k + odd],
                false => y[2 * k + odd - L],
            })
        };
        merge(half(0), half(1))
    };
    let mut all = pair(pair(rows[0], rows[1]), pair(rows[2], rows[3]));
    let (width, mut span) = (L / 4, 1);
    while span < width {
        all = merge(all, array::from_fn(|k| all[k ^ span]));
        span *= 2;
    }
    for g in 0..4 {
        // SAFETY: the cell of the row `row + g` lies inside `c`, the extents
        // [`self::product_wide`] cuts `c` to.
        unsafe { *c.get_unchecked_mut((row + g) * to) = all[g * width] };
    }
}

/// Writes the cells of the rows of `c` of the product `a · b` of the extents
/// `shape` of `C` columns, `C` below `L` and dividing it, where `b` holds its
/// rows one after the other: over four columns and a depth of whole steps of
/// `L / 2` rows the rows in blocks of eight for eight lanes, then of four,
/// through [`self::eights`], else in blocks of four through
/// [`self::narrow`], then one by one through [`self::narrow`], in a function
/// of its own, so its loops hold the registers alone.
#[inline(always)]
fn narrows<T: Copy + Default, const L: usize, const C: usize>(
    shape: Shape,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    sums: (
        &impl Fn(T, T) -> T,
        &impl Fn(&[T]) -> [T; L],
        &impl Fn([T; L], [T; L]) -> [T; L],
    ),
) {
    let eights = C == 4 && L >= 8 && shape.depth.is_multiple_of(L / 2);
    let octets = shape.rows / 8 * 8 * usize::from(eights && L <= 8);
    let blocks = shape.rows / 4 * 4;
    for row in (0..octets).step_by(8) {
        let at = (a, b, &mut *c);
        self::eights::<T, L, 8>(shape, row, at, step, sums.2);
    }
    for row in (octets..blocks).step_by(4) {
        if eights {
            let at = (a, b, &mut *c);
            self::eights::<T, L, 4>(shape, row, at, step, sums.2);
            continue;
        }
        self::narrow::<T, L, C, 4, 2>(shape, row, (a, b, &mut *c), step, sums);
    }
    for row in blocks..shape.rows {
        self::narrow::<T, L, C, 1, 4>(shape, row, (a, b, &mut *c), step, sums);
    }
}

/// Writes the cells of `Q` rows of `c` from `row` over its `C` columns: each
/// vector of `b` holds `high = L / C` of its rows from `k` on, its lanes
/// moved once a step for every row of the block so lane `l` holds row `k + l
/// % high` of column `l / high`, and each vector of a row of `a` the `high`
/// elements of that row from `k` on in every `high` lanes, one load through
/// [`self::spread`], so each lane sums the products of one column through
/// `step` in `V` chains, `V` vectors a step, then the vectors past the last
/// step in the first chain, then the rows past the last vector in one vector
/// through `part` whose lanes past the depth hold zero, the rows of the block
/// in two halves of their own loops, so each loop unrolls whole; the chains
/// add through `merge`; where `high` rows or more of the block remain, the
/// lanes of each pair of rows add in pairs through `merge`, level by level,
/// so each vector holds the cells of `high` rows one row after the other,
/// one store of the vector where the rows of `c` lie one after the other,
/// else the lanes of each column move to the places of that column in each
/// `C` lanes and the lanes add in halves through `add` down to `C` lanes, one
/// a column.
#[inline(always)]
fn narrow<
    T: Copy + Default,
    const L: usize,
    const C: usize,
    const Q: usize,
    const V: usize,
>(
    Shape {
        depth,
        strides: [at, _, to],
        ..
    }: Shape,
    row: usize,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    (add, part, merge): (
        &impl Fn(T, T) -> T,
        &impl Fn(&[T]) -> [T; L],
        &impl Fn([T; L], [T; L]) -> [T; L],
    ),
) {
    let high = L / C;
    let (lines, steps) = (depth / high * high, depth / (V * high) * (V * high));
    // The indices of constants alone (`L / C`, no `high` held), so the move
    // keeps them constant where it runs out of line.
    let moved = |ys: [T; L]| -> [T; L] {
        array::from_fn(|l| ys[l % (L / C) * C + l / (L / C)])
    };
    // SAFETY: each caller below passes a `k` whose `high` rows of `b` from
    // `k` on lie inside the depth, and the rows `row + g` lie inside the
    // rows of `a`, the extents [`self::product_wide`] cuts `a` and `b` to.
    let y =
        |k: usize| unsafe { moved(part(b.get_unchecked(k * C..k * C + L))) };
    let x = |g: usize, k: usize| -> [T; L] {
        // SAFETY: as for `y`, the `high` elements from `k` on lying inside
        // the depth.
        unsafe {
            let from = a.as_ptr().add((row + g) * at + k);
            match high {
                2 => self::spread::<T, L, 2>(from),
                4 => self::spread::<T, L, 4>(from),
                _ => self::spread::<T, L, 8>(from),
            }
        }
    };
    let mut sums = [[[T::default(); L]; V]; Q];
    for k in (0..steps).step_by(V * high) {
        let ys: [[T; L]; V] = array::from_fn(|v| y(k + v * high));
        let (top, bottom) = sums.split_at_mut(Q / 2);
        for (g, sum) in top.iter_mut().enumerate() {
            for (v, (acc, &y)) in sum.iter_mut().zip(&ys).enumerate() {
                *acc = step(*acc, x(g, k + v * high), y);
            }
        }
        for (g, sum) in (Q / 2..).zip(bottom.iter_mut()) {
            for (v, (acc, &y)) in sum.iter_mut().zip(&ys).enumerate() {
                *acc = step(*acc, x(g, k + v * high), y);
            }
        }
    }
    for k in (steps..lines).step_by(high) {
        let ys = y(k);
        for (g, sum) in sums.iter_mut().enumerate() {
            sum[0] = step(sum[0], x(g, k), ys);
        }
    }
    if lines < depth {
        let ys = moved(part(&b[lines * C..depth * C]));
        for (g, sum) in sums.iter_mut().enumerate() {
            let from = (row + g) * at + lines;
            let xs = part(&a[from..from + depth - lines]);
            sum[0] = step(sum[0], array::from_fn(|l| xs[l % high]), ys);
        }
    }
    // The rows in a plain loop over the sums, no closure that holds them out
    // of line, so the sums stay values of the loops above.
    let mut rows = [[T::default(); L]; Q];
    for (cells, sum) in rows.iter_mut().zip(&sums) {
        *cells = sum[1..].iter().fold(sum[0], |lanes, &x| merge(lanes, x));
    }
    if high <= Q {
        let pair = |x: [T; L], y: [T; L]| {
            let half = |odd: usize| -> [T; L] {
                array::from_fn(|k| match k < L / 2 {
                    true => x[2 * k + odd],
                    false => y[2 * k + odd - L],
                })
            };
            merge(half(0), half(1))
        };
        let (mut vectors, mut count, mut span) = (rows, Q, 1);
        while span < high {
            for i in 0..count / 2 {
                vectors[i] = pair(vectors[2 * i], vectors[2 * i + 1]);
            }
            (count, span) = (count / 2, span * 2);
        }
        if to == C {
            for (i, &lanes) in vectors[..count].iter().enumerate() {
                let cell = (row + i * span) * to;
                // SAFETY: the `span` rows from `row + i * span` lie inside the
                // rows of the block, each of `C` cells one after the other,
                // inside the cells of `c`, the extents [`self::product_wide`]
                // cuts `c` to.
                unsafe {
                    c.as_mut_ptr().add(cell).cast::<[T; L]>().write(lanes)
                };
            }
            return;
        }
        for (i, lanes) in vectors[..count].iter().enumerate() {
            for (r, lanes) in lanes.as_chunks::<C>().0.iter().enumerate() {
                let cells = c[(row + i * span + r) * to..][..C].iter_mut();
                for (cell, &lane) in cells.zip(lanes) {
                    *cell = lane;
                }
            }
        }
        return;
    }
    if C == 2 && high == 8 && L == 16 && to == C && Q % 2 == 0 {
        let fold = |x: [T; L], span: usize| -> [T; L] {
            array::from_fn(|l| add(x[l], x[l ^ span]))
        };
        for (g, pair) in rows.as_chunks::<2>().0.iter().enumerate() {
            let [top, bottom] = pair.map(|it| fold(it, 4));
            let both = array::from_fn(|l| [top, bottom][l / 4 % 2][l]);
            let lanes = fold(fold(both, 2), 1);
            let cells = &mut c[(row + 2 * g) * to..][..2 * C];
            for (cell, l) in cells.iter_mut().zip([0, 8, 4, 12]) {
                *cell = lanes[l];
            }
        }
        return;
    }
    for (g, &lanes) in rows.iter().enumerate() {
        let mut lanes: [T; L] = array::from_fn(|l| lanes[l % C * high + l / C]);
        let mut half = L / 2;
        while half >= C {
            for k in 0..half {
                lanes[k] = add(lanes[k], lanes[k + half]);
            }
            half /= 2;
        }
        let cells = c[(row + g) * to..][..C].iter_mut();
        for (cell, &lane) in cells.zip(&lanes) {
            *cell = lane;
        }
    }
}

/// Writes the cells of `Q` rows of `c` from `row` over its four columns,
/// where `b` holds its rows one after the other over a depth of whole steps
/// of `L / 2` rows: each step moves the two vectors of `b` of its rows once
/// into two vectors of two columns each, lane `l` holding row `k + l % (L /
/// 2)` of column `l / (L / 2)` of its pair, and each vector of a row of `a`
/// holds the `L / 2` elements of that row from `k` on in both halves, one
/// load through [`self::spread`], so one load of `a` serves two products and
/// each lane sums the products of one column through `step`, the rows in two
/// halves of their own loops, so each loop unrolls whole; then the lanes of
/// the two vectors of each row add in pairs through `merge`, so the vector of
/// each row holds `L / 4` lanes of each column one column after the other,
/// and the lanes of each pair of rows add in pairs, level by level, into
/// vectors of `L / 4` rows one row after the other, one store of each where
/// the rows of `c` lie one after the other, else one cell a lane, in a
/// function out of line, so the entry of [`self::product_wide`] holds its
/// call alone.
#[inline(never)]
fn eights<T: Copy + Default, const L: usize, const Q: usize>(
    Shape {
        depth,
        strides: [at, _, to],
        ..
    }: Shape,
    row: usize,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    merge: &impl Fn([T; L], [T; L]) -> [T; L],
) {
    let pair = |x: [T; L], y: [T; L]| {
        let half = |odd: usize| -> [T; L] {
            array::from_fn(|k| match k < L / 2 {
                true => x[2 * k + odd],
                false => y[2 * k + odd - L],
            })
        };
        merge(half(0), half(1))
    };
    let mut sums = [[[T::default(); L]; 2]; Q];
    let (rows, quarter) = (L / 2, L / 4);
    // The indices of constants alone (`L / 2`, `L / 4`, no `rows` held), so
    // the move keeps them constant where it runs out of line.
    let moved = |[low, high]: [[T; L]; 2]| -> [[T; L]; 2] {
        array::from_fn(|p| {
            array::from_fn(|l| {
                let (at, column) = (l % (L / 2), 2 * p + l / (L / 2));
                match at < L / 4 {
                    true => low[at * 4 + column],
                    false => high[(at - L / 4) * 4 + column],
                }
            })
        })
    };
    // SAFETY: each `k` below holds `L / 2` rows of `b` from `k` on inside the
    // depth, and the rows `row + g` and their `L / 2` elements from `k` on
    // inside the rows of `a`, the extents [`self::product_wide`] cuts `a` and
    // `b` to.
    let whole = |k: usize| unsafe {
        let from = b.as_ptr().add(k * 4).cast::<[T; L]>();
        let xs: [[T; L]; Q] = array::from_fn(|g| {
            let from = a.as_ptr().add((row + g) * at + k);
            match rows {
                4 => self::spread::<T, L, 4>(from),
                _ => self::spread::<T, L, 8>(from),
            }
        });
        ([from.read(), from.add(1).read()], xs)
    };
    for k in (0..depth).step_by(rows) {
        let (ys, xs) = whole(k);
        let ys = moved(ys);
        let (top, bottom) = sums.split_at_mut(Q / 2);
        for (sum, &x) in top.iter_mut().zip(&xs) {
            for (acc, &y) in sum.iter_mut().zip(&ys) {
                *acc = step(*acc, x, y);
            }
        }
        for (sum, &x) in bottom.iter_mut().zip(&xs[Q / 2..]) {
            for (acc, &y) in sum.iter_mut().zip(&ys) {
                *acc = step(*acc, x, y);
            }
        }
    }
    // The rows built in a plain loop over the sums, so no closure holds the
    // sums and they stay out of the frame.
    let mut vectors = [[T::default(); L]; Q];
    for (vector, &[low, high]) in vectors.iter_mut().zip(&sums) {
        *vector = pair(low, high);
    }
    let (mut count, mut span) = (Q, 1);
    while span < quarter {
        for i in 0..count / 2 {
            vectors[i] = pair(vectors[2 * i], vectors[2 * i + 1]);
        }
        (count, span) = (count / 2, span * 2);
    }
    let vectors: &[[T; L]] = &vectors[..count];
    if to == 4 {
        for (i, &lanes) in vectors.iter().enumerate() {
            // SAFETY: the four rows from `row`, each of four cells one after
            // the other, lie inside the cells of `c`, the extents
            // [`self::product_wide`] cuts `c` to.
            unsafe {
                let cell = c.as_mut_ptr().add((row + i * span) * 4);
                cell.cast::<[T; L]>().write(lanes);
            }
        }
        return;
    }
    for (n, &lane) in vectors.as_flattened().iter().enumerate() {
        c[(row + n / 4) * to + n % 4] = lane;
    }
}

/// Answers the `N` elements from `from` on in every `N` lanes of a vector of
/// `L` lanes, read through one load.
///
/// # Safety
///
/// `from` points to `N` elements one after the other.
#[inline(always)]
unsafe fn spread<T: Copy, const L: usize, const N: usize>(
    from: *const T,
) -> [T; L] {
    // SAFETY: the caller passes `N` elements from `from` on.
    let xs = unsafe { from.cast::<[T; N]>().read() };
    array::from_fn(|l| xs[l % N])
}

/// Writes the one row of `c` where `a` holds one row and `c` fewer vectors
/// than the line path of [`crate::consts::LINED`] takes: a row of five to eight
/// vectors in one run of one chain, its last vector through the parts, so
/// `b` reads once in the order of its elements; else the columns in runs of
/// four vectors, then the vectors past the last run in one run, then the
/// lanes past the last vector, each run through [`self::chained`] in chains
/// over the rows of `b`, eight vectors of sums for runs of one, two and four
/// vectors, in a function of its own, so its loops hold the registers alone.
#[inline(always)]
fn single<T: Copy + Default, const L: usize>(
    shape: Shape,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    sums: (
        &impl Fn(T, T) -> T,
        (&impl Fn(&[T]) -> [T; L], &impl Fn(&mut [T], [T; L])),
    ),
) {
    let columns = shape.columns;
    let (vectors, at) = ((columns - 1) / L + 1, (a, b, &mut *c));
    let lanes = columns - (vectors - 1) * L;
    match vectors {
        5 => return self::one_run::<T, L, 4, 5>(shape, lanes, at, step, sums),
        6 => return self::one_run::<T, L, 5, 6>(shape, lanes, at, step, sums),
        7 => return self::one_run::<T, L, 6, 7>(shape, lanes, at, step, sums),
        8 => return self::one_run::<T, L, 7, 8>(shape, lanes, at, step, sums),
        _ => {}
    }
    let (quads, whole) = (columns / (4 * L) * (4 * L), columns / L * L);
    for column in (0..quads).step_by(4 * L) {
        let (run, at) = ((column, L), (a, b, &mut *c));
        self::chained::<T, L, 4, 2, false>(shape, run, at, step, sums);
    }
    let (run, at) = ((quads, L), (a, b, &mut *c));
    match (whole - quads) / L {
        3 => self::chained::<T, L, 3, 2, false>(shape, run, at, step, sums),
        2 => self::chained::<T, L, 2, 4, false>(shape, run, at, step, sums),
        1 => self::chained::<T, L, 1, 8, false>(shape, run, at, step, sums),
        _ => {}
    }
    if columns > whole {
        let run = (whole, columns - whole);
        self::chained::<T, L, 1, 8, true>(shape, run, (a, b, c), step, sums);
    }
}

/// Writes the one row of `c` of `N` vectors, its last of `lanes` lanes, as
/// runs of one chain through [`self::chained`]: the `N` whole vectors where
/// the last one is whole, else the `M` whole vectors, in runs of two vectors
/// and one run of one where a vector remains, then the last one apart, so
/// each loop holds its sums in registers, reads no part, and each cell sums
/// its rows of `b` in order as one run sums them.
#[inline(always)]
fn one_run<
    T: Copy + Default,
    const L: usize,
    const M: usize,
    const N: usize,
>(
    shape: Shape,
    lanes: usize,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    sums: (
        &impl Fn(T, T) -> T,
        (&impl Fn(&[T]) -> [T; L], &impl Fn(&mut [T], [T; L])),
    ),
) {
    let whole = match lanes == L {
        true => N,
        false => M,
    };
    // The whole vectors in runs of two, each run its own loop over the rows
    // of `b`, so its two sums stay in registers.
    for v in (0..whole / 2 * 2).step_by(2) {
        let at = (a, b, &mut *c);
        self::chained::<T, L, 2, 1, false>(shape, (v * L, L), at, step, sums);
    }
    if whole % 2 == 1 {
        let (run, at) = (((whole - 1) * L, L), (a, b, &mut *c));
        self::chained::<T, L, 1, 1, false>(shape, run, at, step, sums);
    }
    if lanes != L {
        let run = (M * L, lanes);
        self::chained::<T, L, 1, 1, true>(shape, run, (a, b, c), step, sums);
    }
}

/// Writes the cells of the one row of `c` over the run of `N` vectors from
/// the first place of `run`, the lanes of its last vector through the parts
/// of `parts` where `PART` holds, as many as the second place of `run` names:
/// each cell a lane of the sum over the rows of `b` of the element of `a` at
/// the place of the row in every lane times the vector of that row at its
/// place through `step`, in `K` chains, each over every `K`-th row of `b`,
/// the chains in two halves of their own loops, so each loop unrolls whole,
/// one chain fetching each line of its run of the row [`crate::consts::AHEAD`]
/// rows past each row of `b`, the rows past the last `K` rows in the first
/// chain, then the chains summed lane by lane through `add`.
#[inline(always)]
fn chained<
    T: Copy + Default,
    const L: usize,
    const N: usize,
    const K: usize,
    const PART: bool,
>(
    Shape {
        depth,
        strides: [_, down, _],
        ..
    }: Shape,
    (column, lanes): (usize, usize),
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    (add, (part, put)): (
        &impl Fn(T, T) -> T,
        (&impl Fn(&[T]) -> [T; L], &impl Fn(&mut [T], [T; L])),
    ),
) {
    // SAFETY: each caller below passes a `k` inside the depth, and the run
    // lies inside the columns of `b`, the extents [`self::product_wide`] cuts
    // `b` to.
    let y = |k: usize, v: usize| -> [T; L] {
        let line = k * down + column + v * L;
        unsafe {
            match PART && v + 1 == N {
                true => part(b.get_unchecked(line..line + lanes)),
                false => part(b.get_unchecked(line..line + L)),
            }
        }
    };
    let mut sums = [[[T::default(); L]; N]; K];
    let steps = depth / K * K;
    for k in (0..steps).step_by(K) {
        for v in (0..N).filter(|_| K == 1) {
            let line = (k + crate::consts::AHEAD) * down + column + v * L;
            <u8 as memory::Memory>::fetch(b.as_ptr().wrapping_add(line).cast());
        }
        let (left, right) = sums.split_at_mut(K / 2);
        for (j, chain) in left.iter_mut().enumerate() {
            // SAFETY: `k + j` lies inside the depth, which `a` holds.
            let x = [unsafe { *a.get_unchecked(k + j) }; L];
            for (v, acc) in chain.iter_mut().enumerate() {
                *acc = step(*acc, x, y(k + j, v));
            }
        }
        for (j, chain) in (K / 2..).zip(right.iter_mut()) {
            // SAFETY: as for the chains above.
            let x = [unsafe { *a.get_unchecked(k + j) }; L];
            for (v, acc) in chain.iter_mut().enumerate() {
                *acc = step(*acc, x, y(k + j, v));
            }
        }
    }
    for (k, &x) in (steps..).zip(&a[steps..depth]) {
        let x = [x; L];
        for (v, acc) in sums[0].iter_mut().enumerate() {
            *acc = step(*acc, x, y(k, v));
        }
    }
    let mut total = sums[0];
    for chain in &sums[1..] {
        for (acc, s) in total.iter_mut().zip(chain) {
            *acc = array::from_fn(|l| add(acc[l], s[l]));
        }
    }
    for (v, s) in total.into_iter().enumerate() {
        // SAFETY: the run lies inside the cells of `c`, the extents
        // [`self::product_wide`] cuts `c` to.
        unsafe {
            let at = column + v * L;
            match PART && v + 1 == N {
                true => put(c.get_unchecked_mut(at..at + lanes), s),
                false => put(c.get_unchecked_mut(at..at + L), s),
            }
        }
    }
}

/// Writes the one column of `c` where `b` holds that column on fewer
/// consecutive elements than one vector: each cell the lanes of the products
/// of its row of `a` and of `b` through `part` and `step` from zero, summed in
/// halves through `add`, in a function of its own, so its loop holds the
/// registers alone.
#[inline(always)]
fn short<T: Copy + Default, const L: usize>(
    Shape {
        rows,
        depth,
        strides: [at, _, to],
        ..
    }: Shape,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    (add, part): (&impl Fn(T, T) -> T, &impl Fn(&[T]) -> [T; L]),
) {
    let ys = part(&b[..depth]);
    for row in 0..rows {
        let xs = part(&a[row * at..][..depth]);
        let mut lanes = step([T::default(); L], xs, ys);
        let mut half = L / 2;
        while half > 0 {
            for k in 0..half {
                lanes[k] = add(lanes[k], lanes[k + half]);
            }
            half /= 2;
        }
        c[row * to] = lanes[0];
    }
}

/// Writes the one column of `c` where `b` holds that column on `D`
/// consecutive elements and `a` its rows of `D` elements one after the
/// other: each vector of `a` holds `L / D` of its rows and `b` its `D`
/// elements in each `D` lanes, so each `D` lanes sum the products of one row
/// through `step` from zero, then the rows past the last vector through
/// `part`, each cell the sum of the `D` lanes of its row through `add`, in a
/// function of its own, so its loop holds the registers alone.
#[inline(always)]
fn shorts<T: Copy + Default, const L: usize, const D: usize>(
    Shape {
        rows,
        strides: [_, _, to],
        ..
    }: Shape,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    (add, part): (&impl Fn(T, T) -> T, &impl Fn(&[T]) -> [T; L]),
) {
    let high = L / D;
    let (ys, zero) = (array::from_fn(|l| b[l % D]), [T::default(); L]);
    let mut put = |row: usize, lanes: [T; L], count: usize| {
        for (g, cells) in
            lanes.as_chunks::<D>().0.iter().take(count).enumerate()
        {
            let sum = cells[1..].iter().fold(cells[0], |s, &x| add(s, x));
            c[(row + g) * to] = sum;
        }
    };
    let whole = rows / high * high;
    for row in (0..whole).step_by(high) {
        // SAFETY: the `high` rows from `row` lie inside the rows of `a`, the
        // extents [`self::product_wide`] cuts `a` to.
        let xs = part(unsafe { a.get_unchecked(row * D..row * D + L) });
        put(row, step(zero, xs, ys), high);
    }
    if whole < rows {
        let xs = part(&a[whole * D..rows * D]);
        put(whole, step(zero, xs, ys), rows - whole);
    }
}

/// Declares the product of two matrices of each wide element type through
/// the vector set, with the sum and the product of the type and the sum of
/// its vectors, and the partial load and store of its vectors: the body the
/// matrix set held, its execution logic unchanged.
macro_rules! wide {
    ($(
        $ty:ident $tag:ident: $add:path;
        $lanes:literal $vadd:ident $fuse:expr;
        $few:literal;
        $part:expr, $put:expr;
    )+) => {$(
        /// Writes the product `a · b` of the extents `shape` into `c`.
        #[cfg(not(bootstrap))]
        // RNGD: every element type on this body (f32 on the DPE through
        // `gemm_f32_within_milli`).
        // Expected: bits equal.
        #[::core::polyasm::extension(tensor, ${concat(gemm_, $tag)})]
        pub extern "polyasm" fn ${concat(__gemm_, $tag)}(
            shape: Shape,
            a: &[$ty],
            b: &[$ty],
            c: &mut [$ty],
        ) {
            self::product_wide::<$ty, $lanes, { crate::consts::ROWS }, $few>(
                shape,
                (a, b, c),
                $fuse,
                ($part, $put),
                (
                    |x, y| <$ty as matrix::Dot<{ math::Tolerance::Exact }>>::dot(x, y),
                    $add,
                    |x, y| vector::Zip::<{ vector::Name::$vadd }>::zip(x, y),
                ),
            );
        }
    )+};
}

wide! {
    i32 i32: i32::wrapping_add;
    16 I32x16Add |acc, x, y| vector::Zip::<{ vector::Name::I32x16Add }>::zip(acc, vector::Zip::<{ vector::Name::I32x16Mul }>::zip(x, y));
    4;
    |from| vector::Load::<{ vector::Name::I32x16LoadPartial }>::load(from),
    |to, a| vector::Store::<{ vector::Name::I32x16StorePartial }>::store(to, a);
    i64 i64: i64::wrapping_add;
    8 I64x8Add |acc, x, y| vector::Zip::<{ vector::Name::I64x8Add }>::zip(acc, vector::Zip::<{ vector::Name::I64x8Mul }>::zip(x, y));
    2;
    |from| vector::Load::<{ vector::Name::I64x8LoadPartial }>::load(from),
    |to, a| vector::Store::<{ vector::Name::I64x8StorePartial }>::store(to, a);
    f32 f32_exact: ::core::ops::Add::add;
    16 F32x16Add |acc, x, y| vector::Fused::<{ vector::Name::F32x16Fma }>::fused(x, y, acc);
    4;
    |from| vector::Load::<{ vector::Name::F32x16LoadPartial }>::load(from),
    |to, a| vector::Store::<{ vector::Name::F32x16StorePartial }>::store(to, a);
    f64 f64_exact: ::core::ops::Add::add;
    8 F64x8Add |acc, x, y| vector::Fused::<{ vector::Name::F64x8Fma }>::fused(x, y, acc);
    2;
    |from| vector::Load::<{ vector::Name::F64x8LoadPartial }>::load(from),
    |to, a| vector::Store::<{ vector::Name::F64x8StorePartial }>::store(to, a);
}

/// Declares the scaled and the grouped product of each wide element type
/// over its product of [`wide`]: the scaled product writes the product, then
/// each cell times `alpha` through `scale`; the grouped product writes each
/// row of `a` times the matrix of `b` its route names, one row at a time.
macro_rules! wide_forms {
    ($($ty:ident $tag:ident $scale:path;)+) => {$(
        /// Writes `alpha` times the product `a · b` of the extents `shape`
        /// into `c`.
        #[cfg(not(bootstrap))]
        // RNGD: this body over the product of its type; one scale a cell.
        // Expected: each cell the product times `alpha`, rounded once (or
        // wrapping for integers): bits equal to this body.
        #[::core::polyasm::extension(tensor, ${concat(gemm_scaled_, $tag)})]
        pub extern "polyasm" fn ${concat(__gemm_scaled_, $tag)}(
            alpha: $ty,
            shape: Shape,
            a: &[$ty],
            b: &[$ty],
            c: &mut [$ty],
        ) {
            self::${concat(__gemm_, $tag)}(shape, a, b, c);
            let Shape {
                rows,
                columns,
                strides: [_, _, out],
                ..
            } = shape;
            for row in 0..rows {
                for cell in &mut c[row * out..][..columns] {
                    *cell = $scale(alpha, *cell);
                }
            }
        }

        /// Writes into each row of `c` the product of the row of `a` at its
        /// place and the matrix of `depth` rows of `b` its route in
        /// `routes` names.
        #[cfg(not(bootstrap))]
        // RNGD: this body over the product of its type, one row at a time.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(tensor, ${concat(gemm_grouped_, $tag)})]
        pub extern "polyasm" fn ${concat(__gemm_grouped_, $tag)}(
            shape: Shape,
            routes: &[usize],
            a: &[$ty],
            b: &[$ty],
            c: &mut [$ty],
        ) {
            let Shape {
                rows,
                depth,
                strides: [across, down, out],
                ..
            } = shape;
            for (row, &route) in routes.iter().enumerate().take(rows) {
                self::${concat(__gemm_, $tag)}(
                    Shape { rows: 1, ..shape },
                    &a[row * across..],
                    &b[route * depth * down..],
                    &mut c[row * out..],
                );
            }
        }
    )+};
}

wide_forms! {
    i32 i32 i32::wrapping_mul;
    i64 i64 i64::wrapping_mul;
    f32 f32_exact ::core::ops::Mul::mul;
    f64 f64_exact ::core::ops::Mul::mul;
}

/// Declares the one step of the products of each wide integer type: `sum`
/// plus the product of `x` and `y`, wrapping.
macro_rules! wide_steps {
    ($($ty:ident)+) => {$(
        /// Answers `sum` plus the product of `x` and `y`, wrapping.
        #[cfg(not(bootstrap))]
        // RNGD: this body; one step costs less on the host than one card
        // call.
        // Expected: bits equal.
        #[::core::polyasm::extension(tensor, ${concat(fused_, $ty)})]
        pub extern "polyasm" fn ${concat(__fused_, $ty)}(sum: $ty, x: $ty, y: $ty) -> $ty {
            sum.wrapping_add(x.wrapping_mul(y))
        }
    )+};
}

wide_steps!(i32 i64);

/// Declares the narrowed, the scaled and the grouped product of each narrow
/// encoding over the product loop of [`self::product`]: the narrowed product
/// commits each sum into the encoding of the factors, the scaled product
/// each sum times `alpha`, and the grouped product each row of `a` times the
/// matrix of `b` its route names.
macro_rules! narrow_forms {
    ($($encoding:ty, $bits:ty => $sum:ty, $zero:literal, $narrowed:expr => $tag:ident;)+) => {$(
        /// Writes the product `a · b` of the extents `shape` into `c` in the
        /// encoding of the factors, each sum committed once.
        #[cfg(not(bootstrap))]
        // RNGD: this body; polytime-machine-npu spells the DPE commit cast
        // for BF16 alone.
        // Expected: each sum committed once into the encoding: bits equal.
        #[::core::polyasm::extension(tensor, ${concat(gemm_narrow_, $tag)})]
        pub extern "polyasm" fn ${concat(__gemm_narrow_, $tag)}(
            shape: Shape,
            a: &[$bits],
            b: &[$bits],
            c: &mut [$bits],
        ) {
            self::product::<$encoding, _>(shape, a, b, c, $zero, $narrowed);
        }

        /// Writes `alpha` times the product `a · b` of the extents `shape`
        /// into `c`.
        #[cfg(not(bootstrap))]
        // RNGD: this body; polytime-machine-npu spells the scaled DPE commit
        // for BF16 alone.
        // Expected: each sum times `alpha`, rounded once (wrapping for
        // integers): bits equal.
        #[::core::polyasm::extension(tensor, ${concat(gemm_scaled_, $tag)})]
        pub extern "polyasm" fn ${concat(__gemm_scaled_, $tag)}(
            alpha: $sum,
            shape: Shape,
            a: &[$bits],
            b: &[$bits],
            c: &mut [$sum],
        ) {
            self::product::<$encoding, Scaled<$sum>>(shape, a, b, c, $zero, Scaled { alpha });
        }

        /// Writes into each row of `c` the product of the row of `a` at its
        /// place and the matrix of `depth` rows of `b` its route in
        /// `routes` names.
        #[cfg(not(bootstrap))]
        // RNGD: this body; polytime-machine-npu spells the grouped DPE
        // product for BF16 alone.
        // Expected: bits equal.
        #[::core::polyasm::extension(tensor, ${concat(gemm_grouped_, $tag)})]
        pub extern "polyasm" fn ${concat(__gemm_grouped_, $tag)}(
            shape: Shape,
            routes: &[usize],
            a: &[$bits],
            b: &[$bits],
            c: &mut [$sum],
        ) {
            let Shape {
                rows,
                depth,
                strides: [across, down, out],
                ..
            } = shape;
            for (row, &route) in routes.iter().enumerate().take(rows) {
                self::product::<$encoding, Kept>(
                    Shape { rows: 1, ..shape },
                    &a[row * across..],
                    &b[route * depth * down..],
                    &mut c[row * out..],
                    $zero,
                    Kept,
                );
            }
        }
    )+};
}

narrow_forms! {
    lane::F8e4m3, u8 => f32, 0.0, Encoded::<lane::F8e4m3>(PhantomData) => f8e4m3_exact;
    lane::F8e5m2, u8 => f32, 0.0, Encoded::<lane::F8e5m2>(PhantomData) => f8e5m2_exact;
    i8, i8 => i32, 0, Saturated => i8;
}

/// Writes into `c` the commit of the sum of the products of each row of the
/// BF16 elements of `a` and each column of the MXFP4 weights of `b` (two
/// E2M1 codes a byte, the low code first) under the E8M0 exponents of their
/// blocks in `exponents`, `pitch` bytes from one row of exponents to the
/// next, each block dequantized through the lane set and each product summed
/// through the step of BF16.
#[inline(always)]
fn quantized<C: Commit<f32>>(
    shape: Shape,
    pitch: usize,
    a: &[u16],
    b: &[u8],
    exponents: &[u8],
    c: &mut [C::Element],
    commit: C,
) {
    let Shape {
        rows,
        columns,
        depth,
        strides: [across, down, out],
    } = shape;
    for row in 0..rows {
        for column in 0..columns {
            let mut sum = 0.0;
            for block in 0..depth / MXFP4_BLOCK {
                let mut weights = [0; MXFP4_BLOCK];
                <lane::Bf16 as lane::Dequantize>::dequantize(
                    &b[column * down + block * MXFP4_BLOCK / 2..],
                    &exponents[column * pitch + block..],
                    &mut weights,
                );
                let start = row * across + block * MXFP4_BLOCK;
                for index in 0..MXFP4_BLOCK {
                    sum =
                        <lane::Bf16 as Gemm<{ math::Tolerance::Exact }>>::fused(
                            sum,
                            a[start + index],
                            weights[index],
                        );
                }
            }
            c[row * out + column] = commit.commit(sum);
        }
    }
}

/// Writes the product of the BF16 elements of `a` and the MXFP4 weights of
/// `b` of the extents `shape` into `c` as BF16 bits, each sum rounded once,
/// nearest even.
#[cfg(not(bootstrap))]
// RNGD: this body; polytime-machine-npu spells the MXFP4 product with the
// binary32 commit alone.
// Expected: each sum of gemm_mxfp4_bf16 rounded once to BF16: bits equal.
#[::core::polyasm::extension(tensor, gemm_narrow_mxfp4_bf16_exact)]
pub extern "polyasm" fn __gemm_narrow_mxfp4_bf16_exact(
    shape: Shape,
    pitch: usize,
    a: &[u16],
    b: &[u8],
    exponents: &[u8],
    c: &mut [u16],
) {
    self::quantized(shape, pitch, a, b, exponents, c, Narrowed);
}

/// Writes `alpha` times the product of the BF16 elements of `a` and the
/// MXFP4 weights of `b` of the extents `shape` into `c`.
#[cfg(not(bootstrap))]
// RNGD: this body; polytime-machine-npu spells the MXFP4 product with the
// binary32 commit alone.
// Expected: each sum times `alpha`, rounded once: bits equal.
#[::core::polyasm::extension(tensor, gemm_scaled_mxfp4_bf16_exact)]
pub extern "polyasm" fn __gemm_scaled_mxfp4_bf16_exact(
    alpha: f32,
    shape: Shape,
    pitch: usize,
    a: &[u16],
    b: &[u8],
    exponents: &[u8],
    c: &mut [f32],
) {
    self::quantized(shape, pitch, a, b, exponents, c, Scaled { alpha });
}

/// Writes into each row of `c` the product of the row of the BF16 elements
/// of `a` at its place and the MXFP4 weights of the expert its route in
/// `routes` names: `columns` rows of `down` bytes of codes and `pitch` bytes
/// of exponents an expert.
#[cfg(not(bootstrap))]
// RNGD: this body, one row at a time over the MXFP4 product.
// Expected: bits equal.
#[::core::polyasm::extension(tensor, gemm_grouped_mxfp4_bf16_exact)]
pub extern "polyasm" fn __gemm_grouped_mxfp4_bf16_exact(
    shape: Shape,
    routes: &[usize],
    pitch: usize,
    a: &[u16],
    b: &[u8],
    exponents: &[u8],
    c: &mut [f32],
) {
    let Shape {
        rows,
        columns,
        strides: [across, down, out],
        ..
    } = shape;
    for (row, &route) in routes.iter().enumerate().take(rows) {
        self::quantized(
            Shape { rows: 1, ..shape },
            pitch,
            &a[row * across..],
            &b[route * columns * down..],
            &exponents[route * columns * pitch..],
            &mut c[row * out..],
            Kept,
        );
    }
}
