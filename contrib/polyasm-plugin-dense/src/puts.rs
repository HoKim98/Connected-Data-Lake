//! The write of each element of a strided tensor into a table.

use crate::{Operand, consts::Status, intrinsics};

/// The write of each element of a strided tensor into a table.
pub trait Puts: Sized {
    /// Writes each element of `source` into the element of `self` its index
    /// in `index` names along the axis `axis`.
    fn put(self, axis: usize, index: Self, source: Self) -> Status;
}

#[cfg(not(bootstrap))]
impl Puts for Operand {
    #[inline(always)]
    fn put(self, axis: usize, index: Operand, source: Operand) -> Status {
        intrinsics::__put(self, axis, index, source)
    }
}
