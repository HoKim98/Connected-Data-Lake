//! The lanes of one vector the sixteen lane indices name, zero past its last
//! lane.

use crate::{I8x16, Name, U8x16, intrinsics};

/// The lanes of one vector the sixteen lane indices name, zero past its last
/// lane.
pub trait Swizzle<const NAME: Name> {
    /// Answers the function `NAME`.
    fn swizzle(self, lanes: U8x16) -> Self;
}

macro_rules! impl_swizzle {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        $(impl_swizzle!(@$rule $types $variant $name);)+
    };
    (@swizzle ($v:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Swizzle<{ Name::$variant }> for $v {
            #[inline(always)]
            fn swizzle(self, lanes: U8x16) -> $v {
                intrinsics::${concat(__, $name)}(self, lanes)
            }
        }
    };
    (@$other:ident $types:tt $variant:ident $name:ident) => {};
}

crate::intrinsics::functions!(impl_swizzle);
