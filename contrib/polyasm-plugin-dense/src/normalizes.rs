//! The softmax `KIND` at the width `WIDTH`.

use crate::{
    Operand,
    consts::{Softmax, Status, Width},
    intrinsics,
};

/// The softmax `KIND` at the width `WIDTH`.
pub trait Normalizes<const KIND: Softmax, const WIDTH: Width>: Sized {
    /// Writes into `self` the softmax of `x` over its axis `axis`.
    fn softmax(self, x: Self, axis: usize) -> Status;
}

/// Writes the impl of [`Normalizes`] for [`Operand`], each normalization and
/// width naming one function of this set at compile time.
macro_rules! impl_normalizes {
    ($($softmax:ident $Softmax:ident),+ $(,)?) => {
        #[cfg(not(bootstrap))]
        impl<const KIND: Softmax, const WIDTH: Width> Normalizes<KIND, WIDTH>
            for Operand
        {
            #[inline(always)]
            fn softmax(self, x: Operand, axis: usize) -> Status {
                match (KIND, WIDTH) {
                    $(
                        (Softmax::$Softmax, Width::Single) => {
                            intrinsics::${concat(__, $softmax, _single)}(self, x, axis)
                        }
                        (Softmax::$Softmax, Width::Double) => {
                            intrinsics::${concat(__, $softmax, _double)}(self, x, axis)
                        }
                    )+
                }
            }
        }
    };
}

impl_normalizes!(softmax Plain, log_softmax Log);
