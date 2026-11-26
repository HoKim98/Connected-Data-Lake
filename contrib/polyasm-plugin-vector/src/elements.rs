//! The unary function of each element of a slice.

use crate::{Name, intrinsics};

/// The unary function of each element of a slice.
pub trait Elements<const NAME: Name>: Sized {
    /// Answers the function `NAME`.
    fn elements(to: &mut [Self], from: &[Self]);
}

macro_rules! impl_elements {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        $(impl_elements!(@$rule $types $variant $name);)+
    };
    (@elements ($t:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Elements<{ Name::$variant }> for $t {
            #[inline(always)]
            fn elements(to: &mut [$t], from: &[$t]) {
                intrinsics::${concat(__, $name)}(to, from)
            }
        }
    };
    (@$other:ident $types:tt $variant:ident $name:ident) => {};
}

crate::intrinsics::functions!(impl_elements);
