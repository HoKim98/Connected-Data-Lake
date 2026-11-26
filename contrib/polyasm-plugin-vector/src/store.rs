//! The lanes of a vector written into the elements of a slice.

use crate::{F32x16, F64x8, I32x16, I64x8, Name, intrinsics};

/// The lanes of a vector written into the elements of a slice.
pub trait Store<const NAME: Name> {
    /// The vector of the lanes.
    type Lanes;

    /// Answers the function `NAME`.
    fn store(&mut self, a: Self::Lanes);
}

macro_rules! impl_store {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        $(impl_store!(@$rule $types $variant $name);)+
    };
    (@store ($v:ty: $t:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Store<{ Name::$variant }> for [$t] {
            type Lanes = $v;

            #[inline(always)]
            fn store(&mut self, a: $v) {
                intrinsics::${concat(__, $name)}(self, a)
            }
        }
    };
    (@storenarrow ($v:ty: $t:ty) $variant:ident $name:ident) => {
        impl_store!(@store ($v: $t) $variant $name);
    };
    (@$other:ident $types:tt $variant:ident $name:ident) => {};
}

crate::intrinsics::functions!(impl_store);
