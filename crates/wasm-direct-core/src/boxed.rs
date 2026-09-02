#[cfg(feature = "alloc")]
extern crate alloc;

use core::{fmt, marker::Unsize, ops, pin::PinCoerceUnsized};

#[cfg(feature = "alloc")]
use alloc::boxed::Box;

/// A container that is either heap allocated or `'static`. Use this when you
/// are not sure whether the object will be created dynamically or defined
/// statically at compile time.
pub struct SBox<T>
where
    T: ?Sized,
{
    ptr: *mut T,
    #[cfg(feature = "alloc")]
    is_owned: bool,
}

impl<T: ?Sized + Unsize<U>, U: ?Sized> ops::CoerceUnsized<SBox<U>> for SBox<T> {}

unsafe impl<T: ?Sized> PinCoerceUnsized for SBox<T> {}

unsafe impl<T> Send for SBox<T> where T: Send + ?Sized {}
unsafe impl<T> Sync for SBox<T> where T: Sync + ?Sized {}

impl<T> SBox<T>
where
    T: ?Sized,
{
    /// Creates a new borrowed [`OptionBox`] with given static pointer. It must
    /// be static because the [`Drop`] is not invoked.
    #[inline]
    pub const fn from_static(ptr: &'static mut T) -> Self {
        Self {
            ptr,
            #[cfg(feature = "alloc")]
            is_owned: false,
        }
    }
}

#[cfg(feature = "alloc")]
impl<T> SBox<T> {
    /// Creates a new owned [`OptionBox`].
    #[inline]
    pub fn new(value: T) -> Self {
        Self {
            ptr: Box::leak(Box::new(value)),
            is_owned: true,
        }
    }
}

const impl<T> ops::Deref for SBox<T>
where
    T: ?Sized,
{
    type Target = T;

    #[inline]
    fn deref(&self) -> &Self::Target {
        // SAFETY: An owned reference
        unsafe { self.ptr.as_ref_unchecked() }
    }
}

const impl<T> ops::DerefMut for SBox<T>
where
    T: ?Sized,
{
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: An owned reference
        unsafe { self.ptr.as_mut_unchecked() }
    }
}

#[cfg(feature = "alloc")]
impl<T> Clone for SBox<T>
where
    T: Clone,
{
    #[inline]
    fn clone(&self) -> Self {
        Self::new((**self).clone())
    }

    #[inline]
    fn clone_from(&mut self, source: &Self) {
        // Copy without creating a new allocation
        (**self).clone_from(&(**source));

        // Mark as owned
        self.is_owned = true
    }
}

impl<T> fmt::Debug for SBox<T>
where
    T: fmt::Debug + ?Sized,
{
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.ptr.fmt(f)
    }
}

#[cfg(feature = "alloc")]
impl<T> Drop for SBox<T>
where
    T: ?Sized,
{
    #[inline]
    fn drop(&mut self) {
        // Do nothing if the data is not bound to the heap space.
        if !self.is_owned {
            return;
        }

        // SAFETY: The scheduler is bound to the runtime.
        unsafe { ::core::mem::drop(Box::from_raw(self.ptr)) }
    }
}
