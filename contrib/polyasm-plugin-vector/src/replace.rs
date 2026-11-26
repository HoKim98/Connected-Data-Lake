//! A vector with one lane replaced.

use crate::{F32x4, F64x2, I8x16, I16x8, I32x4, I64x2, Name, intrinsics};

/// A vector with one lane replaced.
pub trait Replace<const NAME: Name> {
    /// One lane of the vector.
    type Lane;

    /// Answers the function `NAME`.
    fn replace(self, lane: usize, value: Self::Lane) -> Self;
}

macro_rules! impl_replace {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        $(impl_replace!(@$rule $types $variant $name);)+
    };
    (@replace ($v:ty: $t:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Replace<{ Name::$variant }> for $v {
            type Lane = $t;

            #[inline(always)]
            fn replace(self, lane: usize, value: $t) -> $v {
                intrinsics::${concat(__, $name)}(self, lane, value)
            }
        }
    };
    (@$other:ident $types:tt $variant:ident $name:ident) => {};
}

crate::intrinsics::functions!(impl_replace);
