use core::ops;

/// An abstract interface for implementing trivial mutex.
pub trait WeakMutex {
    /// Request exclusive access to the resource.
    ///
    /// # Safety
    ///
    /// After locking, the [`Self::unlock_unchecked`] must be called. Otherwise,
    /// a deadlock will occur.
    unsafe fn lock_unchecked(&self);

    /// # Safety
    ///
    /// Before unlocking, the [`Self::lock_unchecked`] must be called.
    unsafe fn unlock_unchecked(&self);
}

/// A derived mutex interface.
pub trait Mutex: WeakMutex {
    /// Request exclusive access to the resource.
    #[inline]
    fn lock(&self) -> MutexGuard<'_, Self> {
        // SAFETY: When guard is dropped, `unlock_unchecked` is called.
        unsafe { self.lock_unchecked() };

        // SAFETY: This resource is locked.
        MutexGuard(self)
    }
}

impl<T> Mutex for T where T: WeakMutex + ?Sized {}

pub struct MutexGuard<'a, T>(&'a T)
where
    T: WeakMutex + ?Sized;

impl<T> ops::Deref for MutexGuard<'_, T>
where
    T: WeakMutex + ?Sized,
{
    type Target = T;

    #[inline]
    fn deref(&self) -> &Self::Target {
        // SAFETY: This resource is locked.
        self.0
    }
}

impl<T> Drop for MutexGuard<'_, T>
where
    T: WeakMutex + ?Sized,
{
    #[inline]
    fn drop(&mut self) {
        // SAFETY: `lock_unchecked` was already called.
        unsafe { self.unlock_unchecked() }
    }
}
