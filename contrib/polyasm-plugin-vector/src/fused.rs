//! The fused multiply-accumulate functions of a vector and two operand
//! vectors: the lane products of the operands (`fma`) or the sums of the
//! products of their pairs of lanes (`dot_bf16x32_add`,
//! `dot_bf16x32_words_add` over the pairs of the words, and
//! `dot_bf16x32_words_low_add` with the low half of each word first) added
//! into the vector.

use crate::{F32x16, F64x8, Name, U16x32, U32x16, intrinsics};

/// The fused multiply-accumulate functions of a vector and two operand
/// vectors.
pub trait Fused<const NAME: Name> {
    /// The vector whose lanes the products read.
    type Operand;

    /// Answers the function `NAME`.
    fn fused(self, b: Self::Operand, c: Self::Operand) -> Self;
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
    (@$other:ident $types:tt $variant:ident $name:ident) => {};
}

crate::intrinsics::functions!(impl_fused);
