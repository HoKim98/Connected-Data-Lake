//! The bits of the comparison of the elements of two slices.

use crate::{Name, intrinsics};

/// The bits of the comparison of the elements of two slices.
pub trait PairMask<const NAME: Name> {
    /// The bits of the answer.
    type Bits;

    /// Answers the function `NAME`.
    fn pair_mask(&self, b: &Self) -> Self::Bits;
}

macro_rules! impl_masks {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        $(impl_masks!(@$rule $types $variant $name);)+
    };
    (@masks ($t:ty: $m:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl PairMask<{ Name::$variant }> for [$t] {
            type Bits = $m;

            #[inline(always)]
            fn pair_mask(&self, b: &[$t]) -> $m {
                intrinsics::${concat(__, $name)}(self, b)
            }
        }
    };
    (@$other:ident $types:tt $variant:ident $name:ident) => {};
}

crate::intrinsics::functions!(impl_masks);
