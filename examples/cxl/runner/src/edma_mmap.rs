//! A mapping whose lifetime is a work's.
//!
//! The eDMA rule keeps every child work inside its parent's lifetime. A
//! mapping that a pipeline reads lasts exactly as long as that pipeline, so it
//! goes to a child work that stays pending: the work owns the [`Mmap`], the
//! element owns this handle, and dropping the handle aborts the work, which
//! drops the `Mmap`, which `munmap`s. The child stays pending until that
//! abort, so a runtime that reclaims finished works keeps it standing for as
//! long as the handle is held.
//!
//! This package alone names these types, so they stay the runner's own
//! vocabulary.

use core::{ffi::c_void, mem};

use wasm_direct_core::{
    buf::BufMut,
    error::bail,
    mmap::{Mmap, MmapBuilder},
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
/// the work's; the window is what the reader is told about.
#[derive(Debug)]
pub struct EdmaMmap {
    base: *mut u8,
    work: WorkId,
}

impl EdmaMmap {
    /// Parks a mapping, whose window is `len` bytes at `offset` into it.
    fn from_mmap_region(
        mut map: Mmap,
        offset: usize,
        len: usize,
    ) -> Result<Self> {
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
            work: park(map),
        })
    }

    /// Maps `size` bytes through `overlay` at a local address the caller's
    /// `alignment` divides.
    ///
    /// Two processes derive the region's layout from the address they mapped
    /// it at, so they agree about that layout when their addresses agree
    /// modulo the alignment the layout is derived with. The kernel picks an
    /// address, so agreement is bought by reserving a range wide enough to
    /// hold the mapping at any offset within it and overlaying the backing
    /// onto the aligned address inside that reservation. The overlay replaces
    /// memory this reservation alone owns, and the reservation stays the
    /// work's, so one `munmap` releases both.
    pub fn from_overlay(
        overlay: MmapBuilder,
        size: usize,
        alignment: usize,
    ) -> Result<Self> {
        if size == 0 {
            bail!(InvalidInput, "a mapping of zero bytes has nothing to share")
        }
        if !alignment.is_power_of_two() {
            bail!(InvalidInput, "alignment {alignment} must be a power of two")
        }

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

        let overlay = overlay
            .addr(raw.with_addr(target).cast::<c_void>())
            .build()?;
        mem::forget(overlay);

        Self::from_mmap_region(arena, target - addr, size)
    }

    /// Maps `size` bytes of `path` from `offset`, at a local address the
    /// caller's `alignment` divides, through [`Self::from_overlay`].
    pub fn from_cxl_aligned(
        path: &str,
        offset: u64,
        size: usize,
        alignment: usize,
    ) -> Result<Self> {
        let end = u64::try_from(size)
            .ok()
            .and_then(|size| offset.checked_add(size));
        let (Ok(file_offset), Some(Ok(_))) =
            (i64::try_from(offset), end.map(i64::try_from))
        else {
            bail!(
                InvalidInput,
                "{size} bytes at offset {offset} reach past what a file \
                 addresses"
            )
        };
        let overlay = Mmap::with_capacity(size)
            .file(PathBuf::try_from(path)?)
            .offset(file_offset)
            .shared();
        Self::from_overlay(overlay, size, alignment)
    }

    /// The window's first byte.
    #[inline]
    #[must_use]
    pub const fn as_mut_ptr(&self) -> *mut u8 {
        self.base
    }
}

impl Drop for EdmaMmap {
    #[inline]
    fn drop(&mut self) {
        self.work.abort();
    }
}

/// Hands a mapping to a child work that stays pending until its abort.
fn park(map: Mmap) -> WorkId {
    spawn_local(async move {
        ::core::future::pending::<()>().await;
        drop(map);
    })
}
