//! The fused multiply-accumulate functions of a vector and two operand
//! vectors: the lane products of the operands (`fma`) or the sums of the
//! products of their pairs of lanes (`dot_bf16x32_add`,
//! `dot_bf16x32_words_add` over the pairs of the words,
//! `dot_bf16x32_words_low_add` with the low half of each word first, and
//! `dot_bf16_e2m1_add` over a BFloat16 run and E2M1 codes read from their
//! slices) added into the vector.

use crate::{F32x16, F64x8, Name, U16x32, U32x16, intrinsics};

/// The fused multiply-accumulate functions of a vector and two operand
/// vectors.
pub trait Fused<const NAME: Name> {
    /// The vector whose lanes the products read.
    type Operand;

    /// Answers the function `NAME`.
    fn fused(self, b: Self::Operand, c: Self::Operand) -> Self;
}

/// The fused multiply-accumulate functions of a vector, a run of BFloat16
/// elements and a run of the bytes of E2M1 codes, both read from their
/// slices.
pub trait Coded<const NAME: Name> {
    /// Answers the function `NAME`.
    fn coded(self, a: &[u16], codes: &[u8]) -> Self;
}

/// The first pass of the gated SiLU: the exponentials of the negated
/// BFloat16 gates of a slice into the binary32 slice it writes.
pub trait Raised<const NAME: Name> {
    /// Answers the function `NAME`.
    fn raised(&mut self, gate: &[u16]);
}

/// The second pass of the gated SiLU: the BFloat16 gates over the
/// exponentials of the first pass, times the up projection, into the slice
/// it writes.
pub trait GatedRaised<const NAME: Name> {
    /// Answers the function `NAME`.
    fn gated_raised(&mut self, gate: &[u16], raised: &[f32], up: &[u16]);
}

macro_rules! impl_fused {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        $(impl_fused!(@$rule $types $variant $name);)+
    };
    (@fused ($v:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Fused<{ Name::$variant }> for $v {
            type Operand = $v;

            #[inline(always)]
            fn fused(self, b: $v, c: $v) -> $v {
                intrinsics::${concat(__, $name)}(self, b, c)
            }
        }
    };
    (@dotadd ($v:ty => $r:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Fused<{ Name::$variant }> for $r {
            type Operand = $v;

            #[inline(always)]
            fn fused(self, b: $v, c: $v) -> $r {
                intrinsics::${concat(__, $name)}(self, b, c)
            }
        }
    };
    (@dotwords ($v:ty => $r:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Fused<{ Name::$variant }> for $r {
            type Operand = $v;

            #[inline(always)]
            fn fused(self, b: $v, c: $v) -> $r {
                intrinsics::${concat(__, $name)}(self, b, c)
            }
        }
    };
    (@dotlow ($v:ty => $r:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Fused<{ Name::$variant }> for $r {
            type Operand = $v;

            #[inline(always)]
            fn fused(self, b: $v, c: $v) -> $r {
                intrinsics::${concat(__, $name)}(self, b, c)
            }
        }
    };
    (@dotcodes ($v:ty => $r:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Coded<{ Name::$variant }> for $r {
            #[inline(always)]
            fn coded(self, a: &[u16], codes: &[u8]) -> $r {
                intrinsics::${concat(__, $name)}(self, a, codes)
            }
        }
    };
    (@siluraise ($t:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Raised<{ Name::$variant }> for [f32] {
            #[inline(always)]
            fn raised(&mut self, gate: &[$t]) {
                intrinsics::${concat(__, $name)}(self, gate)
            }
        }
    };
    (@silugated ($t:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl GatedRaised<{ Name::$variant }> for [$t] {
            #[inline(always)]
            fn gated_raised(&mut self, gate: &[$t], raised: &[f32], up: &[$t]) {
                intrinsics::${concat(__, $name)}(self, gate, raised, up)
            }
        }
    };
    (@$other:ident $types:tt $variant:ident $name:ident) => {};
}

crate::intrinsics::functions!(impl_fused);
