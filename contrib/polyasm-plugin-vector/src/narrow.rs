//! The lanes of two vectors narrowed into one.

use crate::{
    F32x16, I8x16, I16x8, I32x4, Name, U8x16, U16x8, U16x32, intrinsics,
};

/// The lanes of two vectors narrowed into one.
pub trait Narrow<const NAME: Name> {
    /// The answer of the function.
    type Output;

    /// Answers the function `NAME`.
    fn narrow(self, b: Self) -> Self::Output;
}

macro_rules! impl_narrow {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        $(impl_narrow!(@$rule $types $variant $name);)+
    };
    (@narrow ($v:ty => $r:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Narrow<{ Name::$variant }> for $v {
            type Output = $r;

            #[inline(always)]
            fn narrow(self, b: $v) -> $r {
                intrinsics::${concat(__, $name)}(self, b)
            }
        }
    };
    (@interleave ($v:ty => $r:ty) $variant:ident $name:ident) => {
        impl_narrow!(@narrow ($v => $r) $variant $name);
    };
    (@$other:ident $types:tt $variant:ident $name:ident) => {};
}

crate::intrinsics::functions!(impl_narrow);
