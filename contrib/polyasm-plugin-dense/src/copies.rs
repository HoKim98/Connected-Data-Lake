//! The copy into another encoding at the rounding `ROUNDING`.

use crate::{
    Operand,
    consts::{Rounding, Status},
    intrinsics,
};

/// The copy into another encoding at the rounding `ROUNDING`.
pub trait Copies<const ROUNDING: Rounding>: Sized {
    /// Writes every element of `x` into `self` in the encoding of `self`.
    fn copy(self, x: Self) -> Status;
}

#[cfg(not(bootstrap))]
impl<const ROUNDING: Rounding> Copies<ROUNDING> for Operand {
    #[inline(always)]
    fn copy(self, x: Operand) -> Status {
        match ROUNDING {
            Rounding::Kept => intrinsics::__copy_kept(self, x),
            Rounding::TowardZero => intrinsics::__copy_toward_zero(self, x),
        }
    }
}
