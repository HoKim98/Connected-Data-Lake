//! One value folded with each element of a slice in order.

use crate::{Name, intrinsics};

/// One value folded with each element of a slice in order.
pub trait Fold<const NAME: Name>: Sized {
    /// Answers the function `NAME`.
    fn fold(start: Self, from: &[Self]) -> Self;
}

macro_rules! impl_fold {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        $(impl_fold!(@$rule $types $variant $name);)+
    };
    (@fold ($t:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Fold<{ Name::$variant }> for $t {
            #[inline(always)]
            fn fold(start: $t, from: &[$t]) -> $t {
                intrinsics::${concat(__, $name)}(start, from)
            }
        }
    };
    (@within_fold $types:tt $variant:ident $name:ident) => {
        impl_fold!(@fold $types $variant $name);
    };
    (@$other:ident $types:tt $variant:ident $name:ident) => {};
}

crate::intrinsics::functions!(impl_fold);
