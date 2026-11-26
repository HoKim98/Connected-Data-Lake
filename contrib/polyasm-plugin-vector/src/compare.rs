//! The lane comparison of two vectors.

use crate::{
    F32x4, F32x16, F64x2, I8x16, I16x8, I32x4, I32x16, I64x2, Name, U8x16,
    U16x8, U32x4, intrinsics,
};

/// The lane comparison of two vectors.
pub trait Compare<const NAME: Name> {
    /// The answer of the function.
    type Output;

    /// Answers the function `NAME`.
    fn compare(self, b: Self) -> Self::Output;
}

macro_rules! impl_compare {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        $(impl_compare!(@$rule $types $variant $name);)+
    };
    (@compare ($v:ty => $r:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Compare<{ Name::$variant }> for $v {
            type Output = $r;

            #[inline(always)]
            fn compare(self, b: $v) -> $r {
                intrinsics::${concat(__, $name)}(self, b)
            }
        }
    };
    (@compare ($v:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Compare<{ Name::$variant }> for $v {
            type Output = $v;

            #[inline(always)]
            fn compare(self, b: $v) -> $v {
                intrinsics::${concat(__, $name)}(self, b)
            }
        }
    };
    (@$other:ident $types:tt $variant:ident $name:ident) => {};
}

crate::intrinsics::functions!(impl_compare);
