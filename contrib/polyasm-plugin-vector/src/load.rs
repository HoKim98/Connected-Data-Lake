//! The lanes of the elements of a slice, zero past its last element.

use crate::{F32x16, F64x8, I32x16, I64x8, Name, intrinsics};

/// The lanes of the elements of a slice, zero past its last element.
pub trait Load<const NAME: Name> {
    /// The vector of the lanes.
    type Lanes;

    /// Answers the function `NAME`.
    fn load(&self) -> Self::Lanes;
}

macro_rules! impl_load {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        $(impl_load!(@$rule $types $variant $name);)+
    };
    (@load ($v:ty: $t:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Load<{ Name::$variant }> for [$t] {
            type Lanes = $v;

            #[inline(always)]
            fn load(&self) -> $v {
                intrinsics::${concat(__, $name)}(self)
            }
        }
    };
    (@loadwide ($v:ty: $t:ty) $variant:ident $name:ident) => {
        impl_load!(@load ($v: $t) $variant $name);
    };
    (@$other:ident $types:tt $variant:ident $name:ident) => {};
}

crate::intrinsics::functions!(impl_load);
