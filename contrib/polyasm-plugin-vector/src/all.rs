//! Whether every lane of a vector holds a bit.

use crate::{I8x16, I16x8, I32x4, I64x2, Name, intrinsics};

/// Whether every lane of a vector holds a bit.
pub trait AllTrue<const NAME: Name> {
    /// Answers the function `NAME`.
    fn all_true(self) -> bool;
}

macro_rules! impl_all {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        $(impl_all!(@$rule $types $variant $name);)+
    };
    (@all ($v:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl AllTrue<{ Name::$variant }> for $v {
            #[inline(always)]
            fn all_true(self) -> bool {
                intrinsics::${concat(__, $name)}(self)
            }
        }
    };
    (@$other:ident $types:tt $variant:ident $name:ident) => {};
}

crate::intrinsics::functions!(impl_all);
