//! The elements of a table the indices name.

use crate::{Name, intrinsics};

/// The elements of a table the indices name.
pub trait Gather<const NAME: Name>: Sized {
    /// Answers the function `NAME`.
    fn gather(to: &mut [Self], from: &[Self], indices: &[u32]);
}

macro_rules! impl_gather {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        $(impl_gather!(@$rule $types $variant $name);)+
    };
    (@gather ($t:ty) $variant:ident $name:ident) => {
        #[cfg(not(bootstrap))]
        impl Gather<{ Name::$variant }> for $t {
            #[inline(always)]
            fn gather(to: &mut [$t], from: &[$t], indices: &[u32]) {
                intrinsics::${concat(__, $name)}(to, from, indices)
            }
        }
    };
    (@$other:ident $types:tt $variant:ident $name:ident) => {};
}

crate::intrinsics::functions!(impl_gather);
