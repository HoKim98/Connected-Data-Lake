//! The bits of the comparison of each element of a slice with one value.

use crate::{Name, intrinsics};

/// The bits of the comparison of each element of a slice with one value.
pub trait ValueMask<const NAME: Name> {
    /// One element of the slice.
    type Element;
    /// The bits of the answer.
    type Bits;

    /// Answers the function `NAME`.
    fn value_mask(&self, value: Self::Element) -> Self::Bits;
}

macro_rules! impl_mask {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        $(impl_mask!(@$rule $types $variant $name);)+
    };
    (@mask ($t:ty: $m:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl ValueMask<{ Name::$variant }> for [$t] {
            type Element = $t;
            type Bits = $m;

            #[inline(always)]
            fn value_mask(&self, value: $t) -> $m {
                intrinsics::${concat(__, $name)}(self, value)
            }
        }
    };
    (@$other:ident $types:tt $variant:ident $name:ident) => {};
}

crate::intrinsics::functions!(impl_mask);
