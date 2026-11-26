//! The widened products of half the lanes of two vectors.

use crate::{
    I8x16, I16x8, I32x4, I64x2, Name, U8x16, U16x8, U32x4, U64x2, intrinsics,
};

/// The widened products of half the lanes of two vectors.
pub trait Extmul<const NAME: Name> {
    /// The answer of the function.
    type Output;

    /// Answers the function `NAME`.
    fn extmul(self, b: Self) -> Self::Output;
}

macro_rules! impl_extmul {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        $(impl_extmul!(@$rule $types $variant $name);)+
    };
    (@extmul ($v:ty => $r:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Extmul<{ Name::$variant }> for $v {
            type Output = $r;

            #[inline(always)]
            fn extmul(self, b: $v) -> $r {
                intrinsics::${concat(__, $name)}(self, b)
            }
        }
    };
    (@$other:ident $types:tt $variant:ident $name:ident) => {};
}

crate::intrinsics::functions!(impl_extmul);
