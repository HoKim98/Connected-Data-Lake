//! The binary element-wise function `OP` at the width `WIDTH`.

use crate::{
    Operand,
    consts::{Binary, Status, Width},
    intrinsics,
};

/// The binary element-wise function `OP` at the width `WIDTH`.
pub trait Zips<const OP: Binary, const WIDTH: Width>: Sized {
    /// Writes `a op alpha · b` into `self`, `b` absent taking `constant`.
    fn zip(self, a: Self, b: Option<Self>, constant: f64, alpha: f64)
    -> Status;
}

/// Writes the impl of [`Zips`] for [`Operand`], each op and width naming
/// one function of this set at compile time.
macro_rules! impl_zips {
    ($($zip:ident $Zip:ident),+ $(,)?) => {
        #[cfg(not(bootstrap))]
        impl<const OP: Binary, const WIDTH: Width> Zips<OP, WIDTH> for Operand {
            #[inline(always)]
            fn zip(
                self,
                a: Operand,
                b: Option<Operand>,
                constant: f64,
                alpha: f64,
            ) -> Status {
                match (OP, WIDTH) {
                    $(
                        (Binary::$Zip, Width::Single) => {
                            intrinsics::${concat(__, $zip, _single)}(self, a, b, constant, alpha)
                        }
                        (Binary::$Zip, Width::Double) => {
                            intrinsics::${concat(__, $zip, _double)}(self, a, b, constant, alpha)
                        }
                    )+
                }
            }
        }
    };
}

impl_zips!(zip_add Add, zip_sub Sub, zip_mul Mul, zip_div Div, zip_max Max, zip_min Min, zip_pow Pow, zip_remainder Remainder, zip_floor_divide FloorDivide, zip_atan2 Atan2, zip_eq Eq, zip_ne Ne, zip_lt Lt, zip_le Le, zip_gt Gt, zip_ge Ge, zip_and And, zip_or Or, zip_xor Xor, zip_shift_left ShiftLeft, zip_shift_right ShiftRight);
