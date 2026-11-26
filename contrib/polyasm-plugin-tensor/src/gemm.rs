//! The products of two matrices of one element encoding within the
//! tolerance `TOLERANCE`: each form of the product its own method, each
//! element encoding its own impl.

use ::polyasm_plugin_lane::{Bf16, F8e4m3, F8e5m2, Mxfp4};
use ::polyasm_plugin_math::{self as math, Tolerance};
use ::polyasm_plugin_matrix::Shape;

use crate::intrinsics;

/// The MXFP4 weights of a product: two E2M1 codes a byte of `codes`, the low
/// code first, under the E8M0 exponents of their blocks in `exponents`,
/// `pitch` bytes from one row of exponents to the next.
#[derive(Copy, Debug)]
#[derive_const(Clone)]
pub struct Blocks<'a> {
    /// The E2M1 codes, two a byte.
    pub codes: &'a [u8],
    /// The E8M0 exponent of each block.
    pub exponents: &'a [u8],
    /// The bytes from one row of exponents to the next.
    pub pitch: usize,
}

/// The products of two matrices of one element encoding within the
/// tolerance `TOLERANCE`.
pub trait Gemm<const TOLERANCE: Tolerance> {
    /// The bits of one element of the first factor.
    type Factor;

    /// The second factor.
    type Weights<'a>;

    /// One element of the sum.
    type Sum;

    /// Answers `sum` plus the product of the factors `x` and `y`: one step
    /// of [`Gemm::gemm`], rounded once in every class.
    fn fused(sum: Self::Sum, x: Self::Factor, y: Self::Factor) -> Self::Sum;

    /// Writes `a @ b` of the shape `shape` into `c`, within `TOLERANCE` of
    /// the exact answer.
    fn gemm(
        shape: Shape,
        a: &[Self::Factor],
        b: Self::Weights<'_>,
        c: &mut [Self::Sum],
    );

    /// Writes `a @ b` of the shape `shape` into `c` in the encoding of the
    /// factors, each sum committed once, within `TOLERANCE` of the exact
    /// answer.
    fn gemm_narrow(
        shape: Shape,
        a: &[Self::Factor],
        b: Self::Weights<'_>,
        c: &mut [Self::Factor],
    );

    /// Writes `alpha · (a @ b)` of the shape `shape` into `c`, within
    /// `TOLERANCE` of the exact answer.
    fn gemm_scaled(
        alpha: Self::Sum,
        shape: Shape,
        a: &[Self::Factor],
        b: Self::Weights<'_>,
        c: &mut [Self::Sum],
    );

    /// Writes into each row of `c` the product of the row of `a` at its
    /// place and the matrix of `b` its route in `routes` names, within
    /// `TOLERANCE` of the exact answer.
    fn gemm_grouped(
        shape: Shape,
        routes: &[usize],
        a: &[Self::Factor],
        b: Self::Weights<'_>,
        c: &mut [Self::Sum],
    );
}

/// Writes the impl of [`Gemm`] for each element encoding whose second factor
/// is a slice of its elements: the step of the encoding, or the fused
/// multiply-add of the math set for a wide float; each form one instruction
/// per tolerance at compile time, the narrowed form of a wide type its
/// product, whose sum is its element.
macro_rules! impl_gemm {
    (@fused step $ty:ty, $step:ident) => {
        #[inline(always)]
        fn fused(
            sum: Self::Sum,
            x: Self::Factor,
            y: Self::Factor,
        ) -> Self::Sum {
            intrinsics::$step(sum, x, y)
        }
    };
    (@fused fma $ty:ty, $wide:ty) => {
        #[inline(always)]
        fn fused(sum: $wide, x: $wide, y: $wide) -> $wide {
            <$wide as math::Elementary<{ Tolerance::Exact }>>::fma(x, y, sum)
        }
    };
    [ $( {
        $ty:ty: $factor:ty => $sum:ty, $kind:ident $step:tt;
        gemm $g0:ident $g1:ident $g2:ident;
        narrow $n0:ident $n1:ident $n2:ident;
        scaled $s0:ident $s1:ident $s2:ident;
        grouped $r0:ident $r1:ident $r2:ident;
    } ),* $(,)? ] => {
        $(
            #[cfg(not(bootstrap))]
            impl<const TOLERANCE: Tolerance> Gemm<TOLERANCE> for $ty {
                type Factor = $factor;
                type Weights<'a> = &'a [$factor];
                type Sum = $sum;

                impl_gemm!(@fused $kind $ty, $step);

                #[inline(always)]
                fn gemm(shape: Shape, a: &[$factor], b: &[$factor], c: &mut [$sum]) {
                    match TOLERANCE {
                        Tolerance::Exact => intrinsics::$g0(shape, a, b, c),
                        Tolerance::Micro => intrinsics::$g1(shape, a, b, c),
                        Tolerance::Milli => intrinsics::$g2(shape, a, b, c),
                    }
                }

                #[inline(always)]
                fn gemm_narrow(
                    shape: Shape,
                    a: &[$factor],
                    b: &[$factor],
                    c: &mut [$factor],
                ) {
                    match TOLERANCE {
                        Tolerance::Exact => intrinsics::$n0(shape, a, b, c),
                        Tolerance::Micro => intrinsics::$n1(shape, a, b, c),
                        Tolerance::Milli => intrinsics::$n2(shape, a, b, c),
                    }
                }

                #[inline(always)]
                fn gemm_scaled(
                    alpha: $sum,
                    shape: Shape,
                    a: &[$factor],
                    b: &[$factor],
                    c: &mut [$sum],
                ) {
                    match TOLERANCE {
                        Tolerance::Exact => intrinsics::$s0(alpha, shape, a, b, c),
                        Tolerance::Micro => intrinsics::$s1(alpha, shape, a, b, c),
                        Tolerance::Milli => intrinsics::$s2(alpha, shape, a, b, c),
                    }
                }

                #[inline(always)]
                fn gemm_grouped(
                    shape: Shape,
                    routes: &[usize],
                    a: &[$factor],
                    b: &[$factor],
                    c: &mut [$sum],
                ) {
                    match TOLERANCE {
                        Tolerance::Exact => intrinsics::$r0(shape, routes, a, b, c),
                        Tolerance::Micro => intrinsics::$r1(shape, routes, a, b, c),
                        Tolerance::Milli => intrinsics::$r2(shape, routes, a, b, c),
                    }
                }
            }
        )*
    };
}

impl_gemm![
    {
        Bf16: u16 => f32, step __fused_bf16;
        gemm __gemm_bf16_exact __gemm_bf16_within_micro __gemm_bf16_within_milli;
        narrow __gemm_narrow_bf16_exact __gemm_narrow_bf16_within_micro __gemm_narrow_bf16_within_milli;
        scaled __gemm_scaled_bf16_exact __gemm_scaled_bf16_within_micro __gemm_scaled_bf16_within_milli;
        grouped __gemm_grouped_bf16_exact __gemm_grouped_bf16_within_micro __gemm_grouped_bf16_within_milli;
    },
    {
        F8e4m3: u8 => f32, step __fused_f8e4m3;
        gemm __gemm_f8e4m3_exact __gemm_f8e4m3_within_micro __gemm_f8e4m3_within_milli;
        narrow __gemm_narrow_f8e4m3_exact __gemm_narrow_f8e4m3_within_micro __gemm_narrow_f8e4m3_within_milli;
        scaled __gemm_scaled_f8e4m3_exact __gemm_scaled_f8e4m3_within_micro __gemm_scaled_f8e4m3_within_milli;
        grouped __gemm_grouped_f8e4m3_exact __gemm_grouped_f8e4m3_within_micro __gemm_grouped_f8e4m3_within_milli;
    },
    {
        F8e5m2: u8 => f32, step __fused_f8e5m2;
        gemm __gemm_f8e5m2_exact __gemm_f8e5m2_within_micro __gemm_f8e5m2_within_milli;
        narrow __gemm_narrow_f8e5m2_exact __gemm_narrow_f8e5m2_within_micro __gemm_narrow_f8e5m2_within_milli;
        scaled __gemm_scaled_f8e5m2_exact __gemm_scaled_f8e5m2_within_micro __gemm_scaled_f8e5m2_within_milli;
        grouped __gemm_grouped_f8e5m2_exact __gemm_grouped_f8e5m2_within_micro __gemm_grouped_f8e5m2_within_milli;
    },
    {
        f32: f32 => f32, fma f32;
        gemm __gemm_f32_exact __gemm_f32_within_micro __gemm_f32_within_milli;
        narrow __gemm_f32_exact __gemm_f32_within_micro __gemm_f32_within_milli;
        scaled __gemm_scaled_f32_exact __gemm_scaled_f32_within_micro __gemm_scaled_f32_within_milli;
        grouped __gemm_grouped_f32_exact __gemm_grouped_f32_within_micro __gemm_grouped_f32_within_milli;
    },
    {
        f64: f64 => f64, fma f64;
        gemm __gemm_f64_exact __gemm_f64_within_micro __gemm_f64_within_milli;
        narrow __gemm_f64_exact __gemm_f64_within_micro __gemm_f64_within_milli;
        scaled __gemm_scaled_f64_exact __gemm_scaled_f64_within_micro __gemm_scaled_f64_within_milli;
        grouped __gemm_grouped_f64_exact __gemm_grouped_f64_within_micro __gemm_grouped_f64_within_milli;
    },
];

/// Writes the impl of [`Gemm`] for each integer element type, whose sums
/// are exact: each form one instruction, the narrowed form of a wide type its
/// product, whose sum is its element.
macro_rules! impl_gemm_exact {
    [ $( {
        $ty:ty: $factor:ty => $sum:ty, $step:ident;
        gemm $g:ident; narrow $n:ident; scaled $s:ident; grouped $r:ident;
    } ),* $(,)? ] => {
        $(
            #[cfg(not(bootstrap))]
            impl Gemm<{ Tolerance::Exact }> for $ty {
                type Factor = $factor;
                type Weights<'a> = &'a [$factor];
                type Sum = $sum;

                #[inline(always)]
                fn fused(sum: $sum, x: $factor, y: $factor) -> $sum {
                    intrinsics::$step(sum, x, y)
                }

                #[inline(always)]
                fn gemm(shape: Shape, a: &[$factor], b: &[$factor], c: &mut [$sum]) {
                    intrinsics::$g(shape, a, b, c)
                }

                #[inline(always)]
                fn gemm_narrow(
                    shape: Shape,
                    a: &[$factor],
                    b: &[$factor],
                    c: &mut [$factor],
                ) {
                    intrinsics::$n(shape, a, b, c)
                }

                #[inline(always)]
                fn gemm_scaled(
                    alpha: $sum,
                    shape: Shape,
                    a: &[$factor],
                    b: &[$factor],
                    c: &mut [$sum],
                ) {
                    intrinsics::$s(alpha, shape, a, b, c)
                }

                #[inline(always)]
                fn gemm_grouped(
                    shape: Shape,
                    routes: &[usize],
                    a: &[$factor],
                    b: &[$factor],
                    c: &mut [$sum],
                ) {
                    intrinsics::$r(shape, routes, a, b, c)
                }
            }
        )*
    };
}

impl_gemm_exact![
    {
        i8: i8 => i32, __fused_i8;
        gemm __gemm_i8; narrow __gemm_narrow_i8; scaled __gemm_scaled_i8; grouped __gemm_grouped_i8;
    },
    {
        i32: i32 => i32, __fused_i32;
        gemm __gemm_i32; narrow __gemm_i32; scaled __gemm_scaled_i32; grouped __gemm_grouped_i32;
    },
    {
        i64: i64 => i64, __fused_i64;
        gemm __gemm_i64; narrow __gemm_i64; scaled __gemm_scaled_i64; grouped __gemm_grouped_i64;
    },
];

#[cfg(not(bootstrap))]
impl<const TOLERANCE: Tolerance> Gemm<TOLERANCE> for Mxfp4 {
    type Factor = u16;
    type Sum = f32;
    type Weights<'a> = Blocks<'a>;

    #[inline(always)]
    fn fused(sum: f32, x: u16, y: u16) -> f32 {
        intrinsics::__fused_bf16(sum, x, y)
    }

    #[inline(always)]
    fn gemm(shape: Shape, a: &[u16], b: Blocks<'_>, c: &mut [f32]) {
        let Blocks {
            codes,
            exponents,
            pitch,
        } = b;
        match TOLERANCE {
            Tolerance::Exact => intrinsics::__gemm_mxfp4_bf16_exact(
                shape, pitch, a, codes, exponents, c,
            ),
            Tolerance::Micro => intrinsics::__gemm_mxfp4_bf16_within_micro(
                shape, pitch, a, codes, exponents, c,
            ),
            Tolerance::Milli => intrinsics::__gemm_mxfp4_bf16_within_milli(
                shape, pitch, a, codes, exponents, c,
            ),
        }
    }

    #[inline(always)]
    fn gemm_narrow(shape: Shape, a: &[u16], b: Blocks<'_>, c: &mut [u16]) {
        let Blocks {
            codes,
            exponents,
            pitch,
        } = b;
        match TOLERANCE {
            Tolerance::Exact => intrinsics::__gemm_narrow_mxfp4_bf16_exact(
                shape, pitch, a, codes, exponents, c,
            ),
            Tolerance::Micro => {
                intrinsics::__gemm_narrow_mxfp4_bf16_within_micro(
                    shape, pitch, a, codes, exponents, c,
                )
            }
            Tolerance::Milli => {
                intrinsics::__gemm_narrow_mxfp4_bf16_within_milli(
                    shape, pitch, a, codes, exponents, c,
                )
            }
        }
    }

    #[inline(always)]
    fn gemm_scaled(
        alpha: f32,
        shape: Shape,
        a: &[u16],
        b: Blocks<'_>,
        c: &mut [f32],
    ) {
        let Blocks {
            codes,
            exponents,
            pitch,
        } = b;
        match TOLERANCE {
            Tolerance::Exact => intrinsics::__gemm_scaled_mxfp4_bf16_exact(
                alpha, shape, pitch, a, codes, exponents, c,
            ),
            Tolerance::Micro => {
                intrinsics::__gemm_scaled_mxfp4_bf16_within_micro(
                    alpha, shape, pitch, a, codes, exponents, c,
                )
            }
            Tolerance::Milli => {
                intrinsics::__gemm_scaled_mxfp4_bf16_within_milli(
                    alpha, shape, pitch, a, codes, exponents, c,
                )
            }
        }
    }

    #[inline(always)]
    fn gemm_grouped(
        shape: Shape,
        routes: &[usize],
        a: &[u16],
        b: Blocks<'_>,
        c: &mut [f32],
    ) {
        let Blocks {
            codes,
            exponents,
            pitch,
        } = b;
        match TOLERANCE {
            Tolerance::Exact => intrinsics::__gemm_grouped_mxfp4_bf16_exact(
                shape, routes, pitch, a, codes, exponents, c,
            ),
            Tolerance::Micro => {
                intrinsics::__gemm_grouped_mxfp4_bf16_within_micro(
                    shape, routes, pitch, a, codes, exponents, c,
                )
            }
            Tolerance::Milli => {
                intrinsics::__gemm_grouped_mxfp4_bf16_within_milli(
                    shape, routes, pitch, a, codes, exponents, c,
                )
            }
        }
    }
}
