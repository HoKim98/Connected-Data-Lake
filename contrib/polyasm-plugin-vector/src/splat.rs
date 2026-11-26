//! The vector whose every lane holds one value.

use crate::{F32x4, F64x2, I8x16, I16x8, I32x4, I64x2, Name, intrinsics};

/// The vector whose every lane holds one value.
pub trait Splat<const NAME: Name> {
    /// The vector of the lanes.
    type Lanes;

    /// Answers the function `NAME`.
    fn splat(self) -> Self::Lanes;
}

macro_rules! impl_splat {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        $(impl_splat!(@$rule $types $variant $name);)+
    };
    (@splat ($v:ty: $t:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Splat<{ Name::$variant }> for $t {
            type Lanes = $v;

            #[inline(always)]
            fn splat(self) -> $v {
                intrinsics::${concat(__, $name)}(self)
            }
        }
    };
    (@$other:ident $types:tt $variant:ident $name:ident) => {};
}

crate::intrinsics::functions!(impl_splat);
