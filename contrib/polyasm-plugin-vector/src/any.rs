//! Whether any lane of a vector holds a bit.

use crate::{Name, U64x2, intrinsics};

/// Whether any lane of a vector holds a bit.
pub trait AnyTrue<const NAME: Name> {
    /// Answers the function `NAME`.
    fn any_true(self) -> bool;
}

macro_rules! impl_any {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        $(impl_any!(@$rule $types $variant $name);)+
    };
    (@any ($v:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl AnyTrue<{ Name::$variant }> for $v {
            #[inline(always)]
            fn any_true(self) -> bool {
                intrinsics::${concat(__, $name)}(self)
            }
        }
    };
    (@$other:ident $types:tt $variant:ident $name:ident) => {};
}

crate::intrinsics::functions!(impl_any);
