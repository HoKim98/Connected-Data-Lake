//! A mapping whose lifetime is a work's.
//!
//! The eDMA rule is that a child work never outlives its parent. A mapping
//! that a pipeline reads has to last exactly as long as that pipeline and no
//! longer, so it is handed to a child work that never finishes: the work owns
//! the [`Mmap`], the element owns this handle, and dropping the handle aborts
//! the work, which drops the `Mmap`, which `munmap`s. Nothing polls the child
//! and nothing completes it, so a runtime that reclaims finished works leaves
//! it standing for as long as the handle is held.
//!
//! Nothing outside this package names these, so they are the runner's own and
//! not something the core has to carry.

use core::{ffi::c_void, mem};

use wasm_direct_core::{
    buf::BufMut,
    error::bail,
    mmap::Mmap,
    page::PAGE_SIZE,
    path::PathBuf,
    result::Result,
    runtime::{WorkId, spawn_local},
};

/// A window of a mapping, parked in an idle child work.
///
/// The window is a sub-range of the mapping the work holds, because a mapping
/// made at an alignment the caller asked for is a reservation with the wanted
/// range somewhere inside it. Unmapping is the whole reservation's, which is
/// the work's; the window is only what the reader is told about.
#[derive(Debug)]
pub struct EdmaMmap {
    base: *mut u8,
    len: usize,
    work: WorkId,
}

impl EdmaMmap {
    /// Parks a whole mapping, whose window is all of it.
    #[inline]
    #[must_use]
    pub fn from_mmap(mut map: Mmap) -> Self {
        let len = map.capacity();
        let base = map.as_mut_ptr().cast::<u8>();
        Self {
            base,
            len,
            work: park(map),
        }
    }

    /// Parks a mapping, whose window is `len` bytes at `offset` into it.
    pub fn from_mmap_region(
        mut map: Mmap,
        offset: usize,
        len: usize,
    ) -> Result<Self> {
        if len == 0 {
            bail!(InvalidInput, "a window of no bytes has nothing to read")
        }
        let capacity = map.capacity();
        match offset.checked_add(len) {
            Some(end) if end <= capacity => {}
            _ => bail!(
                InvalidInput,
                "a window of {len} bytes at {offset} leaves a mapping of \
                 {capacity} bytes"
            ),
        }
        let base = map.as_mut_ptr().cast::<u8>();
        // SAFETY: `offset` and `offset + len` were both just shown to be
        // inside the mapping, so the whole window is one allocated object's.
        let base = unsafe { base.add(offset) };
        Ok(Self {
            base,
            len,
            work: park(map),
        })
    }

    /// Maps `size` bytes of `path` from `offset`, at a local address the
    /// caller's `alignment` divides.
    ///
    /// Two processes derive the region's layout from the address they mapped
    /// it at, so they agree about that layout only if their addresses agree
    /// modulo the alignment the layout is derived with. The kernel picks an
    /// address, so agreement is bought by reserving a range wide enough to
    /// hold the mapping at any offset within it and overlaying the file onto
    /// the aligned address inside that reservation. The reservation stays the
    /// work's, so one `munmap` releases both.
    pub fn from_cxl_aligned(
        path: &str,
        offset: u64,
        size: usize,
        alignment: usize,
    ) -> Result<Self> {
        if size == 0 {
            bail!(InvalidInput, "a mapping of no bytes has nothing to share")
        }
        if alignment == 0 || !alignment.is_power_of_two() {
            bail!(InvalidInput, "alignment {alignment} is not a power of two")
        }
        let Ok(file_offset) = i64::try_from(offset) else {
            bail!(
                InvalidInput,
                "offset {offset} is past what a file addresses"
            )
        };

        let Some(span) = size.checked_next_power_of_two() else {
            bail!(InvalidInput, "a mapping of {size} bytes is too wide")
        };
        let span = Ord::max(span, PAGE_SIZE);
        let Some(reserve) = span.checked_add(alignment) else {
            bail!(InvalidInput, "a reservation for {size} bytes is too wide")
        };

        let mut arena =
            Mmap::anonymous().capacity(reserve).private().build()?;
        let raw = arena.as_mut_ptr().cast::<u8>();
        let addr = raw.addr();
        let Some(target) = addr.checked_add(alignment - 1) else {
            bail!(InvalidInput, "an aligned address past the reservation")
        };
        let target = target & !(alignment - 1);

        let overlay = Mmap::with_capacity(size)
            .addr(raw.with_addr(target).cast::<c_void>())
            .file(PathBuf::try_from(path)?)
            .offset(file_offset)
            .shared()
            .build()?;
        mem::forget(overlay);

        Self::from_mmap_region(arena, target - addr, size)
    }

    /// The window's first byte.
    #[inline]
    #[must_use]
    pub const fn as_mut_ptr(&self) -> *mut u8 {
        self.base
    }

    /// How many bytes the window is.
    #[inline]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the window is no bytes, which no constructor answers.
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The child work the mapping is parked in.
    #[inline]
    #[must_use]
    pub const fn work_id(&self) -> WorkId {
        self.work
    }
}

impl Drop for EdmaMmap {
    #[inline]
    fn drop(&mut self) {
        self.work.abort();
    }
}

/// Hands a mapping to a child work that never finishes.
fn park(map: Mmap) -> WorkId {
    spawn_local(async move {
        ::core::future::pending::<()>().await;
        drop(map);
    })
}
