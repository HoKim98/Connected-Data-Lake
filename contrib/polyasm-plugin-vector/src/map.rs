//! The unary lane function of one vector.

use crate::{
    F32x4, F32x16, F64x2, I8x16, I16x8, I32x4, I64x2, Name, U8x16, U16x16,
    U16x32, U32x4, U64x2, intrinsics,
};

/// The unary lane function of one vector.
pub trait Map<const NAME: Name> {
    /// The answer of the function.
    type Output;

    /// Answers the function `NAME`.
    fn map(self) -> Self::Output;
}

macro_rules! impl_map {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        $(impl_map!(@$rule $types $variant $name);)+
    };
    (@map ($v:ty => $r:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Map<{ Name::$variant }> for $v {
            type Output = $r;

            #[inline(always)]
            fn map(self) -> $r {
                intrinsics::${concat(__, $name)}(self)
            }
        }
    };
    (@map ($v:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Map<{ Name::$variant }> for $v {
            type Output = $v;

            #[inline(always)]
            fn map(self) -> $v {
                intrinsics::${concat(__, $name)}(self)
            }
        }
    };
    (@apply ($v:ty => $r:ty) $variant:ident $name:ident) => {
        impl_map!(@map ($v => $r) $variant $name);
    };
    (@unpack ($v:ty => $r:ty) $variant:ident $name:ident) => {
        impl_map!(@map ($v => $r) $variant $name);
    };
    (@$other:ident $types:tt $variant:ident $name:ident) => {};
}

crate::intrinsics::functions!(impl_map);
