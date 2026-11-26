//! The lane shift of one vector by one count.

use crate::{
    I8x16, I16x8, I32x4, I64x2, Name, U8x16, U16x8, U32x4, U64x2, intrinsics,
};

/// The lane shift of one vector by one count.
pub trait Shift<const NAME: Name> {
    /// Answers the function `NAME`.
    fn shift(self, count: u32) -> Self;
}

macro_rules! impl_shift {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        $(impl_shift!(@$rule $types $variant $name);)+
    };
    (@shift ($v:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Shift<{ Name::$variant }> for $v {
            #[inline(always)]
            fn shift(self, count: u32) -> $v {
                intrinsics::${concat(__, $name)}(self, count)
            }
        }
    };
    (@$other:ident $types:tt $variant:ident $name:ident) => {};
}

crate::intrinsics::functions!(impl_shift);
