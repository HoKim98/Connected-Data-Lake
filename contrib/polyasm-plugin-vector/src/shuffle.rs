//! The lanes of two vectors the sixteen lane indices name.

use crate::{I8x16, Name, U8x16, intrinsics};

/// The lanes of two vectors the sixteen lane indices name.
pub trait Shuffle<const NAME: Name> {
    /// Answers the function `NAME`.
    fn shuffle(self, b: Self, lanes: U8x16) -> Self;
}

macro_rules! impl_shuffle {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        $(impl_shuffle!(@$rule $types $variant $name);)+
    };
    (@shuffle ($v:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Shuffle<{ Name::$variant }> for $v {
            #[inline(always)]
            fn shuffle(self, b: $v, lanes: U8x16) -> $v {
                intrinsics::${concat(__, $name)}(self, b, lanes)
            }
        }
    };
    (@$other:ident $types:tt $variant:ident $name:ident) => {};
}

crate::intrinsics::functions!(impl_shuffle);
