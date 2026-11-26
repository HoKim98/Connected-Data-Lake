//! Half the lanes of a vector widened.

use crate::{
    F32x4, F64x2, I8x16, I16x8, I32x4, I64x2, Name, U8x16, U16x8, U32x4, U64x2,
    intrinsics,
};

/// Half the lanes of a vector widened.
pub trait Extend<const NAME: Name> {
    /// The answer of the function.
    type Output;

    /// Answers the function `NAME`.
    fn extend(self) -> Self::Output;
}

macro_rules! impl_extend {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        $(impl_extend!(@$rule $types $variant $name);)+
    };
    (@extend ($v:ty => $r:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Extend<{ Name::$variant }> for $v {
            type Output = $r;

            #[inline(always)]
            fn extend(self) -> $r {
                intrinsics::${concat(__, $name)}(self)
            }
        }
    };
    (@$other:ident $types:tt $variant:ident $name:ident) => {};
}

crate::intrinsics::functions!(impl_extend);
