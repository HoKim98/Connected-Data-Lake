//! The ramp over the elements of a strided tensor.

use crate::{Operand, consts::Status, intrinsics};

/// The ramp over the elements of a strided tensor.
pub trait Fills: Sized {
    /// Writes `start + i · step` into element `i` of `self` in row-major
    /// order.
    fn fill(self, start: f64, step: f64) -> Status;
}

#[cfg(not(bootstrap))]
impl Fills for Operand {
    #[inline(always)]
    fn fill(self, start: f64, step: f64) -> Status {
        intrinsics::__fill(self, start, step)
    }
}
