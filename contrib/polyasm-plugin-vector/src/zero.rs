//! The lanes of a vector converted, zero past them.

use crate::{F32x4, F64x2, I32x4, Name, U32x4, intrinsics};

/// The lanes of a vector converted, zero past them.
pub trait Zero<const NAME: Name> {
    /// The answer of the function.
    type Output;

    /// Answers the function `NAME`.
    fn zero(self) -> Self::Output;
}

macro_rules! impl_zero {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        $(impl_zero!(@$rule $types $variant $name);)+
    };
    (@zero ($v:ty => $r:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Zero<{ Name::$variant }> for $v {
            type Output = $r;

            #[inline(always)]
            fn zero(self) -> $r {
                intrinsics::${concat(__, $name)}(self)
            }
        }
    };
    (@$other:ident $types:tt $variant:ident $name:ident) => {};
}

crate::intrinsics::functions!(impl_zero);
