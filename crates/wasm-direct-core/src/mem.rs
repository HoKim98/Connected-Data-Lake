use core::{ffi::c_void, fmt};

/// A physical memory address.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct PhyAddr(*mut c_void);

impl fmt::Debug for PhyAddr {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[cfg(all(feature = "mmap", unix))]
impl PhyAddr {
    #[inline]
    pub(crate) const fn new(addr: *mut c_void) -> Self {
        Self(addr)
    }
}

impl PhyAddr {
    /// Adds an unsigned offset in bytes to a pointer.
    ///
    /// # Safety
    ///
    /// The count should be valid.
    #[inline]
    pub const unsafe fn byte_add(self, count: usize) -> Self {
        Self(unsafe { self.0.byte_add(count) })
    }

    /// Adds a signed offset in bytes to a pointer.
    ///
    /// # Safety
    ///
    /// The count should be valid.
    #[inline]
    pub const unsafe fn byte_offset(self, offset: isize) -> Self {
        Self(unsafe { self.0.byte_offset(offset) })
    }

    /// Returns a null physical memory address.
    #[inline]
    pub const fn null() -> Self {
        Self(::core::ptr::null_mut())
    }

    /// Returns `true` if the physical memory address is `null`.
    #[cfg(debug_assertions)]
    #[inline]
    pub const fn is_null(&self) -> bool {
        self.0.is_null()
    }

    /// Changes the physical memory address.
    ///
    /// # Safety
    ///
    /// The count should be valid.
    #[inline]
    pub const unsafe fn set(&mut self, addr: *mut c_void) {
        self.0 = addr
    }
}

impl From<PhyAddr> for usize {
    #[inline]
    fn from(value: PhyAddr) -> Self {
        value.0.expose_provenance()
    }
}
