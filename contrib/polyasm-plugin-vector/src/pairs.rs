//! The binary function of each pair of elements of two slices.

use crate::{Name, intrinsics};

/// The binary function of each pair of elements of two slices.
pub trait Pairs<const NAME: Name>: Sized {
    /// Answers the function `NAME`.
    fn pairs(to: &mut [Self], a: &[Self], b: &[Self]);
}

macro_rules! impl_pairs {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        $(impl_pairs!(@$rule $types $variant $name);)+
    };
    (@pairs ($t:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Pairs<{ Name::$variant }> for $t {
            #[inline(always)]
            fn pairs(to: &mut [$t], a: &[$t], b: &[$t]) {
                intrinsics::${concat(__, $name)}(to, a, b)
            }
        }
    };
    (@$other:ident $types:tt $variant:ident $name:ident) => {};
}

crate::intrinsics::functions!(impl_pairs);
