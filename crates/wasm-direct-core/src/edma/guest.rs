use core::fmt;

/// An eDMA guest.
#[derive(Copy)]
#[derive_const(Clone, Default)]
pub struct Guest {
    _private: (),
}

impl fmt::Debug for Guest {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Guest").finish()
    }
}
