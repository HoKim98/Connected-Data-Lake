//! Whether an encoding holds integers.

use crate::{consts::Code, intrinsics};

/// Whether an encoding holds integers.
pub trait Integral: Sized {
    /// Answers whether `self` holds integers or truth values.
    fn integral(self) -> bool;
}

#[cfg(not(bootstrap))]
impl Integral for Code {
    #[inline(always)]
    fn integral(self) -> bool {
        intrinsics::__integral(self)
    }
}
