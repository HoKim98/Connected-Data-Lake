extern crate alloc;

pub mod backend;
pub mod frontend;

use alloc::{collections::BTreeMap, string::String};
use core::{panic::UnwindSafe, pin::Pin};

use crate::cell::GlobalCell;

static GLOBAL_CUSTOM_SYMBOLS: GlobalCell<CustomSymbols> = GlobalCell::uninit();

/// A global table that maps the address ranges of dynamic functions,
/// such as `JIT`, to names.
#[derive(Debug, Default)]
pub(crate) struct CustomSymbols(BTreeMap<usize, (usize, String)>);

impl CustomSymbols {
    /// Finds a symbol with given `ip` address.
    pub(crate) fn get(&self, ip: usize) -> Option<&str> {
        self.0
            .iter()
            .find(|&(&addr, &(size, _))| {
                ip >= addr && ip < addr.saturating_add(size)
            })
            .map(|(_, (_, name))| name.as_str())
    }

    #[inline]
    pub(crate) unsafe fn with<F, R>(f: F) -> R
    where
        F: FnOnce(Pin<&mut Self>) -> R + UnwindSafe,
    {
        unsafe { GLOBAL_CUSTOM_SYMBOLS.with(f) }
    }
}

/// A guard that initializes and protects global variables.
pub(super) struct GlobalGuard {
    _private: (),
}

impl GlobalGuard {
    /// Initializes global variables.
    ///
    /// # Safety
    ///
    /// This function should never be called more than once,
    /// and there is no code to verify this, making it unsafe.
    ///
    /// If this function is called twice, the global variables it defined
    /// before will be replaced without being dropped, which is likely to cause
    /// `Unexpected Behavior (UB)`.
    #[inline]
    pub(super) unsafe fn with_unchecked<F, R>(f: F) -> R
    where
        F: FnOnce() -> R + UnwindSafe,
    {
        // Initialize global variables.
        unsafe {
            GLOBAL_CUSTOM_SYMBOLS.assume_init_default();
        }
        f()
    }
}

impl Drop for GlobalGuard {
    #[inline]
    fn drop(&mut self) {
        // SAFETY: The global variables below are definitely initialized.
        unsafe { GLOBAL_CUSTOM_SYMBOLS.assume_init_drop() }
    }
}

pub trait Compiler {}
