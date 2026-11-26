//! The bit-wise selection of two vectors by a third.

use crate::{Name, U64x2, intrinsics};

/// The bit-wise selection of two vectors by a third.
pub trait Blend<const NAME: Name> {
    /// Answers the function `NAME`.
    fn blend(self, b: Self, c: Self) -> Self;
}

macro_rules! impl_select {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        $(impl_select!(@$rule $types $variant $name);)+
    };
    (@select ($v:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Blend<{ Name::$variant }> for $v {
            #[inline(always)]
            fn blend(self, b: $v, c: $v) -> $v {
                intrinsics::${concat(__, $name)}(self, b, c)
            }
        }
    };
    (@$other:ident $types:tt $variant:ident $name:ident) => {};
}

crate::intrinsics::functions!(impl_select);
