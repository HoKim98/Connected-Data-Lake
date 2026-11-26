//! The broadcast of one strided tensor onto another.

use crate::{Operand, intrinsics};

/// The broadcast of one strided tensor onto another.
pub trait Broadcasts: Sized {
    /// Answers whether `self` broadcasts onto `y`: each extent of `self`
    /// equal to the extent of `y` at its place from the innermost axis on, or
    /// one.
    fn fits(self, y: Self) -> bool;
}

#[cfg(not(bootstrap))]
impl Broadcasts for Operand {
    #[inline(always)]
    fn fits(self, y: Operand) -> bool {
        intrinsics::__fits(self, y)
    }
}
