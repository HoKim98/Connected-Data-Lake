//! One value plus the elements of a table the indices name.

use crate::{Name, intrinsics};

/// One value plus the elements of a table the indices name.
pub trait Summed<const NAME: Name>: Sized {
    /// Answers the function `NAME`.
    fn summed(start: Self, from: &[Self], indices: &[u32]) -> Self;
}

macro_rules! impl_summed {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        $(impl_summed!(@$rule $types $variant $name);)+
    };
    (@summed ($t:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Summed<{ Name::$variant }> for $t {
            #[inline(always)]
            fn summed(start: $t, from: &[$t], indices: &[u32]) -> $t {
                intrinsics::${concat(__, $name)}(start, from, indices)
            }
        }
    };
    (@$other:ident $types:tt $variant:ident $name:ident) => {};
}

crate::intrinsics::functions!(impl_summed);
