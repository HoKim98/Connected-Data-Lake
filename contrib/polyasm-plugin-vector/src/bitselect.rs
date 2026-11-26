//! The bit-wise selection of two vectors by a mask.

use crate::{F32x16, I32x16, Name, intrinsics};

/// The bit-wise selection of two vectors by a mask.
pub trait Bitselect<const NAME: Name> {
    /// The mask of the selection.
    type Mask;

    /// Answers the function `NAME`.
    fn bitselect(self, b: Self, c: Self::Mask) -> Self;
}

macro_rules! impl_bitselect {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        $(impl_bitselect!(@$rule $types $variant $name);)+
    };
    (@bitselect ($v:ty: $m:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Bitselect<{ Name::$variant }> for $v {
            type Mask = $m;

            #[inline(always)]
            fn bitselect(self, b: $v, c: $m) -> $v {
                intrinsics::${concat(__, $name)}(self, b, c)
            }
        }
    };
    (@$other:ident $types:tt $variant:ident $name:ident) => {};
}

crate::intrinsics::functions!(impl_bitselect);
