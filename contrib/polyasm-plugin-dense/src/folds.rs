//! The fold `OP` at the width `WIDTH`.

use crate::{
    Operand,
    consts::{Fold, Status, Width},
    intrinsics,
};

/// The fold `OP` at the width `WIDTH`.
pub trait Folds<const OP: Fold, const WIDTH: Width>: Sized {
    /// Writes into `self` the fold of `x` over the axes the bitmask `axes`
    /// names.
    fn fold(self, x: Self, axes: u64) -> Status;
}

/// Writes the impl of [`Folds`] for [`Operand`], each op and width naming
/// one function of this set at compile time.
macro_rules! impl_folds {
    ($($fold:ident $Fold:ident),+ $(,)?) => {
        #[cfg(not(bootstrap))]
        impl<const OP: Fold, const WIDTH: Width> Folds<OP, WIDTH> for Operand {
            #[inline(always)]
            fn fold(self, x: Operand, axes: u64) -> Status {
                match (OP, WIDTH) {
                    $(
                        (Fold::$Fold, Width::Single) => {
                            intrinsics::${concat(__, $fold, _single)}(self, x, axes)
                        }
                        (Fold::$Fold, Width::Double) => {
                            intrinsics::${concat(__, $fold, _double)}(self, x, axes)
                        }
                    )+
                }
            }
        }
    };
}

impl_folds!(fold_sum Sum, fold_mean Mean, fold_max Max, fold_min Min, fold_prod Prod, fold_sum_squares SumSquares, fold_any Any, fold_all All, fold_arg_max ArgMax, fold_arg_min ArgMin, fold_log_sum_exp LogSumExp);
