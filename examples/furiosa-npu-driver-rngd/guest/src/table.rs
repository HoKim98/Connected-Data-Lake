//! Per-function tables sized by the functions that bind.
//!
//! A table keeps one entry per function index in pages of [`PAGE`] entries.
//! A page is allocated the first time an index inside it binds and stays
//! until module unload, so an entry keeps its address while any caller holds
//! it. The directory spans one PCI segment's function space (256 buses, 32
//! devices, 8 functions), so a host binds every function it carries.

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering};

/// Entries one page holds.
pub const PAGE: usize = 64;

/// Function indices one table addresses: one PCI segment's function space.
pub const SPAN: usize = 256 * 32 * 8;

const PAGES: usize = SPAN / PAGE;

/// `-ENODEV`, an index outside the function space.
const NO_DEVICE: i32 = -19;

/// `-ENOMEM`, a page the allocator refused.
const NO_MEMORY: i32 = -12;

// The kernel half supplies zeroed pages and takes them back
// (`kvzalloc`/`kvfree` in `kmod/pdma_user.c`).
unsafe extern "C" {
    fn furiosa_table_page(bytes: usize) -> *mut c_void;
    fn furiosa_table_free(page: *mut c_void);
}

/// One entry per function index, allocated by page as functions bind.
pub struct Table<T: 'static> {
    init: fn() -> T,
    pages: [AtomicPtr<T>; PAGES],
}

// SAFETY: a page is published once by compare-exchange and freed only by
// `release`, whose caller guarantees no reader remains; entries are `Sync`.
unsafe impl<T: Sync> Sync for Table<T> {}

impl<T> Table<T> {
    pub const fn new(init: fn() -> T) -> Self {
        Self {
            init,
            pages: [const { AtomicPtr::new(ptr::null_mut()) }; PAGES],
        }
    }

    fn split(index: u32) -> Option<(usize, usize)> {
        let index =
            usize::try_from(index).ok().filter(|index| *index < SPAN)?;
        Some((index / PAGE, index % PAGE))
    }

    /// The entry of `index` when its page stands.
    pub fn get(&'static self, index: u32) -> Option<&'static T> {
        let (page, entry) = Self::split(index)?;
        let base = self.pages[page].load(Ordering::Acquire);
        // SAFETY: a published page holds `PAGE` initialized entries until
        // `release`.
        (!base.is_null()).then(|| unsafe { &*base.add(entry) })
    }

    /// The entry of `index`, allocating its page in sleepable context.
    pub fn ensure(&'static self, index: u32) -> Result<&'static T, i32> {
        let (page, entry) = Self::split(index).ok_or(NO_DEVICE)?;
        let mut base = self.pages[page].load(Ordering::Acquire);
        if base.is_null() {
            let bytes = core::mem::size_of::<T>()
                .checked_mul(PAGE)
                .ok_or(NO_MEMORY)?;
            // SAFETY: the helper answers zeroed memory of `bytes` or null.
            let fresh = unsafe { furiosa_table_page(bytes.max(1)) }.cast::<T>();
            if fresh.is_null() {
                return Err(NO_MEMORY);
            }
            for slot in 0..PAGE {
                // SAFETY: `fresh` spans `PAGE` entries no one else sees yet.
                unsafe { fresh.add(slot).write((self.init)()) };
            }
            base = match self.pages[page].compare_exchange(
                ptr::null_mut(),
                fresh,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => fresh,
                Err(published) => {
                    // SAFETY: the page lost the race before any reader saw it.
                    unsafe { Self::free(fresh) };
                    published
                }
            };
        }
        // SAFETY: as in `get`.
        Ok(unsafe { &*base.add(entry) })
    }

    /// Calls `work` on every entry whose page stands, in index order.
    pub fn each(&'static self, mut work: impl FnMut(u32, &'static T)) {
        for (page, base) in self.pages.iter().enumerate() {
            let base = base.load(Ordering::Acquire);
            if base.is_null() {
                continue;
            }
            for entry in 0..PAGE {
                let Ok(index) = u32::try_from(page * PAGE + entry) else {
                    return;
                };
                // SAFETY: as in `get`.
                work(index, unsafe { &*base.add(entry) });
            }
        }
    }

    unsafe fn free(base: *mut T) {
        for slot in 0..PAGE {
            // SAFETY: the caller owns the page and every entry in it.
            unsafe { ptr::drop_in_place(base.add(slot)) };
        }
        // SAFETY: the page came from `furiosa_table_page`.
        unsafe { furiosa_table_free(base.cast()) };
    }

    /// Frees every page.
    ///
    /// # Safety
    ///
    /// No caller holds an entry: the module is unloading after every
    /// function and every attribute reader has left.
    pub unsafe fn release(&self) {
        for page in &self.pages {
            let base = page.swap(ptr::null_mut(), Ordering::AcqRel);
            if !base.is_null() {
                // SAFETY: the caller states no entry is held.
                unsafe { Self::free(base) };
            }
        }
    }
}
