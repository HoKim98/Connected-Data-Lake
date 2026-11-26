//! One lane of a vector.

use crate::{
    F32x4, F64x2, I8x16, I16x8, I32x4, I64x2, Name, U8x16, U16x8, intrinsics,
};

/// One lane of a vector.
pub trait Extract<const NAME: Name> {
    /// One lane of the vector.
    type Lane;

    /// Answers the function `NAME`.
    fn extract(self, lane: usize) -> Self::Lane;
}

macro_rules! impl_extract {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        $(impl_extract!(@$rule $types $variant $name);)+
    };
    (@extract ($v:ty => $r:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Extract<{ Name::$variant }> for $v {
            type Lane = $r;

            #[inline(always)]
            fn extract(self, lane: usize) -> $r {
                intrinsics::${concat(__, $name)}(self, lane)
            }
        }
    };
    (@extract ($v:ty: $t:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Extract<{ Name::$variant }> for $v {
            type Lane = $t;

            #[inline(always)]
            fn extract(self, lane: usize) -> $t {
                intrinsics::${concat(__, $name)}(self, lane)
            }
        }
    };
    (@$other:ident $types:tt $variant:ident $name:ident) => {};
}

crate::intrinsics::functions!(impl_extract);
