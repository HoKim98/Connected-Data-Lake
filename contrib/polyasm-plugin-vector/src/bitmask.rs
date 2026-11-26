//! The top bit of each lane of a vector.

use crate::{I8x16, I16x8, I32x4, I64x2, Name, intrinsics};

/// The top bit of each lane of a vector.
pub trait Bitmask<const NAME: Name> {
    /// Answers the function `NAME`.
    fn bitmask(self) -> u32;
}

macro_rules! impl_bitmask {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        $(impl_bitmask!(@$rule $types $variant $name);)+
    };
    (@bitmask ($v:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Bitmask<{ Name::$variant }> for $v {
            #[inline(always)]
            fn bitmask(self) -> u32 {
                intrinsics::${concat(__, $name)}(self)
            }
        }
    };
    (@$other:ident $types:tt $variant:ident $name:ident) => {};
}

crate::intrinsics::functions!(impl_bitmask);
