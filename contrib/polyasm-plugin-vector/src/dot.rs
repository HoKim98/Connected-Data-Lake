//! The widened sums of the products of the pairs of lanes of two vectors.

use crate::{I16x8, I32x4, Name, intrinsics};

/// The widened sums of the products of the pairs of lanes of two vectors.
pub trait Dot<const NAME: Name> {
    /// The answer of the function.
    type Output;

    /// Answers the function `NAME`.
    fn dot(self, b: Self) -> Self::Output;
}

macro_rules! impl_dot {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        $(impl_dot!(@$rule $types $variant $name);)+
    };
    (@dot ($v:ty => $r:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Dot<{ Name::$variant }> for $v {
            type Output = $r;

            #[inline(always)]
            fn dot(self, b: $v) -> $r {
                intrinsics::${concat(__, $name)}(self, b)
            }
        }
    };
    (@$other:ident $types:tt $variant:ident $name:ident) => {};
}

crate::intrinsics::functions!(impl_dot);
