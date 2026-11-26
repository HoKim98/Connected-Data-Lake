//! The vector of the first elements of a slice.

use ::polyasm_plugin_vector::{F32x4, I8x16, I16x8, I32x4, U32x4};

use crate::intrinsics;

/// The vector of the first elements of a slice, each lane past them holding
/// one value.
pub trait Fill {
    /// One element.
    type Element;

    /// The vector.
    type Lanes;

    /// Answers the elements of `self` in the first lanes and `rest` in each
    /// lane past them.
    fn fill(&self, rest: Self::Element) -> Self::Lanes;
}

macro_rules! impl_fill {
    [ $( { $t:ty => $v:ty, $fill:ident } ),* $(,)? ] => {
        $(
            #[cfg(not(bootstrap))]
            impl Fill for [$t] {
                type Element = $t;
                type Lanes = $v;

                #[inline(always)]
                fn fill(&self, rest: $t) -> $v {
                    intrinsics::$fill(self, rest)
                }
            }
        )*
    };
}

impl_fill![
    { f32 => F32x4, __fill_f32x4 },
    { i8 => I8x16, __fill_i8x16 },
    { i16 => I16x8, __fill_i16x8 },
    { i32 => I32x4, __fill_i32x4 },
    { u32 => U32x4, __fill_u32x4 },
];
