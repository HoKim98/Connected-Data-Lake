//! The binary lane function of two vectors.

use crate::{
    F32x4, F32x16, F64x2, F64x8, I8x16, I16x8, I32x4, I32x16, I64x2, I64x8,
    Name, U8x16, U16x8, U32x4, U64x2, intrinsics,
};

/// The binary lane function of two vectors.
pub trait Zip<const NAME: Name> {
    /// Answers the function `NAME`.
    fn zip(self, b: Self) -> Self;
}

macro_rules! impl_zip {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        $(impl_zip!(@$rule $types $variant $name);)+
    };
    (@zip ($v:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Zip<{ Name::$variant }> for $v {
            #[inline(always)]
            fn zip(self, b: $v) -> $v {
                intrinsics::${concat(__, $name)}(self, b)
            }
        }
    };
    (@deinterleave ($v:ty) $variant:ident $name:ident) => {
        impl_zip!(@zip ($v) $variant $name);
    };
    (@foldpairs ($v:ty) $variant:ident $name:ident) => {
        impl_zip!(@zip ($v) $variant $name);
    };
    (@$other:ident $types:tt $variant:ident $name:ident) => {};
}

crate::intrinsics::functions!(impl_zip);
