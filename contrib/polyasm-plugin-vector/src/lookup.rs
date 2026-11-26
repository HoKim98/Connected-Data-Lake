//! The sixteen elements of a slice the sixteen indices name.

use crate::{Name, U32x16, intrinsics};

/// The sixteen elements of a slice the sixteen indices name.
pub trait Lookup<const NAME: Name> {
    /// The vector of the lanes.
    type Lanes;

    /// Answers the function `NAME`.
    fn lookup(&self, indices: &U32x16) -> Self::Lanes;
}

macro_rules! impl_lookup {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        $(impl_lookup!(@$rule $types $variant $name);)+
    };
    (@lookup ($v:ty: $t:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Lookup<{ Name::$variant }> for [$t] {
            type Lanes = $v;

            #[inline(always)]
            fn lookup(&self, indices: &U32x16) -> $v {
                intrinsics::${concat(__, $name)}(self, indices)
            }
        }
    };
    (@$other:ident $types:tt $variant:ident $name:ident) => {};
}

crate::intrinsics::functions!(impl_lookup);
