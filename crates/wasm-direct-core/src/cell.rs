use core::{cell::SyncUnsafeCell, mem, panic::UnwindSafe, pin::Pin};

/// A cell that initializes and manages the global state.
///
/// This structure does not implement [`Drop`].
/// Ensure that it can be dropped safely via a Guard object.
#[repr(transparent)]
pub(crate) struct GlobalCell<T> {
    cell: SyncUnsafeCell<mem::MaybeUninit<T>>,
}

impl<T> GlobalCell<T> {
    /// Creates an uninitialized [`GlobalCell`].
    #[inline]
    pub(crate) const fn uninit() -> Self {
        Self {
            cell: SyncUnsafeCell::new(mem::MaybeUninit::uninit()),
        }
    }

    /// Initializes the global cell with given `value`.
    ///
    /// # Safety
    ///
    /// This function should never be called more than once,
    /// and there is no code to verify this, making it unsafe.
    ///
    /// If this function is called twice, the global variables it defined
    /// before will be replaced without being dropped, which is likely to cause
    /// `Unexpected Behavior (UB)`.
    ///
    /// We strongly recommend protecting access via a `Guard` object.
    #[inline]
    pub(crate) unsafe fn assume_init(&self, value: T) {
        let state = self.cell.get();
        unsafe {
            (*state).write(value);
        }
    }

    /// Initializes the global cell.
    ///
    /// # Safety
    ///
    /// This function should never be called more than once,
    /// and there is no code to verify this, making it unsafe.
    ///
    /// If this function is called twice, the global variables it defined
    /// before will be replaced without being dropped, which is likely to cause
    /// `Unexpected Behavior (UB)`.
    ///
    /// We strongly recommend protecting access via a `Guard` object.
    #[inline]
    pub(crate) unsafe fn assume_init_default(&self)
    where
        T: Default,
    {
        unsafe { self.assume_init(Default::default()) }
    }

    #[inline]
    pub(crate) unsafe fn assume_init_drop(&self) {
        let state = self.cell.get();
        unsafe {
            (*state).assume_init_drop();
        }
    }

    /// Initializes the global cell.
    ///
    /// # Safety
    ///
    /// This function should be called after initialization,
    /// and there is no code to verify this, making it unsafe.
    ///
    /// We strongly recommend protecting access via a `Guard` object.
    #[inline]
    pub(crate) unsafe fn with<F, R>(&self, f: F) -> R
    where
        F: FnOnce(Pin<&mut T>) -> R + UnwindSafe,
        Self: 'static,
    {
        let state = self.cell.get();
        unsafe {
            let state = Pin::new_unchecked((*state).assume_init_mut());
            f(state)
        }
    }
}
