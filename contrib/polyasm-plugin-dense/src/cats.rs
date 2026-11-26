//! The strided tensors joined along one axis.

use crate::{Operand, consts::Status, intrinsics};

/// The strided tensors joined along one axis.
pub trait Cats: Sized {
    /// Writes into `self` each of `parts` at its slice along the axis
    /// `axis`, in order: `torch.cat(parts, axis)`.
    fn cat(self, parts: &[Self], axis: usize) -> Status;
}

#[cfg(not(bootstrap))]
impl Cats for Operand {
    #[inline(always)]
    fn cat(self, parts: &[Operand], axis: usize) -> Status {
        intrinsics::__cat(self, parts, axis)
    }
}
