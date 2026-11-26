//! The choice of each element of one of two strided tensors by a third.

use crate::{Operand, consts::Status, intrinsics};

/// The choice of each element of one of two strided tensors by a third.
pub trait Selects: Sized {
    /// Writes into `self` each element of `a` where `condition` holds and
    /// of `b` elsewhere, each broadcast to `self`.
    fn select(self, condition: Self, a: Self, b: Self) -> Status;
}

#[cfg(not(bootstrap))]
impl Selects for Operand {
    #[inline(always)]
    fn select(self, condition: Operand, a: Operand, b: Operand) -> Status {
        intrinsics::__select(self, condition, a, b)
    }
}
