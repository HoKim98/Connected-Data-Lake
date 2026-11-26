//! The widened sums of the pairs of lanes of a vector.

use crate::{I8x16, I16x8, I32x4, Name, U8x16, U16x8, U32x4, intrinsics};

/// The widened sums of the pairs of lanes of a vector.
pub trait Extadd<const NAME: Name> {
    /// The answer of the function.
    type Output;

    /// Answers the function `NAME`.
    fn extadd(self) -> Self::Output;
}

macro_rules! impl_extadd {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        $(impl_extadd!(@$rule $types $variant $name);)+
    };
    (@extadd ($v:ty => $r:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Extadd<{ Name::$variant }> for $v {
            type Output = $r;

            #[inline(always)]
            fn extadd(self) -> $r {
                intrinsics::${concat(__, $name)}(self)
            }
        }
    };
    (@$other:ident $types:tt $variant:ident $name:ident) => {};
}

crate::intrinsics::functions!(impl_extadd);
