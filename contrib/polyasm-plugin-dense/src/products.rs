//! The matrix product summed as `SUMMATION` names.

use crate::{
    Operand,
    consts::{Status, Summation},
    intrinsics,
};

/// The matrix product summed as `SUMMATION` names.
pub trait Products<const SUMMATION: Summation>: Sized {
    /// Writes `alpha · (a @ b) + bias` into `self`.
    fn gemm(self, a: Self, b: Self, bias: Option<Self>, alpha: f64) -> Status;
}

#[cfg(not(bootstrap))]
impl<const SUMMATION: Summation> Products<SUMMATION> for Operand {
    #[inline(always)]
    fn gemm(
        self,
        a: Operand,
        b: Operand,
        bias: Option<Operand>,
        alpha: f64,
    ) -> Status {
        match SUMMATION {
            Summation::Single => {
                intrinsics::__gemm_single(self, a, b, bias, alpha)
            }
            Summation::Double => {
                intrinsics::__gemm_double(self, a, b, bias, alpha)
            }
            Summation::Paired => {
                intrinsics::__gemm_paired(self, a, b, bias, alpha)
            }
        }
    }
}
