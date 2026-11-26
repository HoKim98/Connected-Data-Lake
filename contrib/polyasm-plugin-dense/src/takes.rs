//! The element of a table each index of a strided tensor names.

use crate::{Operand, consts::Status, intrinsics};

/// The element of a table each index of a strided tensor names.
pub trait Takes: Sized {
    /// Writes into `self` the element of `table` each element of `index`
    /// names along the axis `axis`.
    fn take(self, table: Self, axis: usize, index: Self) -> Status;
}

#[cfg(not(bootstrap))]
impl Takes for Operand {
    #[inline(always)]
    fn take(self, table: Operand, axis: usize, index: Operand) -> Status {
        intrinsics::__take(self, table, axis, index)
    }
}
