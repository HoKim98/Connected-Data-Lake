//! mmap eDMA — a memory mapping whose lifetime is an eDMA work.
//!
//! A mapping is parked in an *idle child work* that owns the [`Mmap`] and never
//! completes ([`Hold`]). The returned [`EdmaMmap`] handle owns that child's
//! [`WorkId`]; dropping the handle [`abort`](WorkId::abort)s the child, which
//! the runtime removes — `Drop for Work` → `Mmap::drop` → `munmap`. Because a
//! child work can never outlive its parent, the region is torn down no later
//! than the owning work even if the handle is leaked: the `WorkId` is the
//! explicit, on-demand release; the parent-child invariant is the backstop.
//!
//! Two constructors, one each for the two kinds of mapping:
//! - [`EdmaMmap::from_mmap`] adopts any standard [`Mmap`] (anonymous or
//!   file-backed) the caller built with the [`Mmap`] builder.
//! - [`EdmaMmap::from_cxl`] maps a CXL `/dev/daxN.N` device at a safe,
//!   process-local, device-aligned address.

extern crate std;

use core::{
    ffi::c_void,
    future::Future,
    mem,
    pin::Pin,
    task::{Context, Poll},
};

use std::{
    fs::OpenOptions,
    os::{fd::AsRawFd, unix::fs::FileTypeExt},
};

use crate::{
    buf::{Buf, BufMut},
    error::bail,
    mmap::Mmap,
    result::Result,
    runtime::{WorkId, spawn_local},
};

/// CXL devdax mappings must be aligned to the device alignment (2 MiB default).
const CXL_ALIGN: usize = 2 * 1024 * 1024;

/// Conventional fixed address retained for callers that explicitly request a
/// pinned mapping with [`EdmaMmap::from_cxl_at`]. The default
/// [`EdmaMmap::from_cxl`] path does not use it.
pub const CXL_FIXED_ADDR: usize = 0x0000_5000_0000_0000;

/// An idle child work that owns a mapping and never completes; it goes away
/// only when removed (its [`WorkId`] aborted, or its parent work unwinding), at
/// which point the held [`Mmap`] is dropped and `munmap`ped.
struct Hold(#[allow(dead_code)] Mmap);

impl Future for Hold {
    type Output = ();

    #[inline]
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        Poll::Pending
    }
}

/// A memory mapping managed as an eDMA work — see the [module docs](self).
pub struct EdmaMmap {
    base: *mut u8,
    len: usize,
    work: WorkId,
}

impl EdmaMmap {
    /// Maps `[offset, offset + len)` of a CXL `/dev/daxN.N` device (or a plain
    /// backing file, for a local check) as an eDMA work. An anonymous arena is
    /// reserved wherever it is safe in this process, then the backing is
    /// overlaid at a 2 MiB-aligned address inside that arena.
    ///
    /// Different processes may receive different virtual addresses. Use
    /// [`from_cxl_at`](Self::from_cxl_at) only when an unrelated caller still
    /// requires an explicitly pinned address.
    #[inline]
    pub fn from_cxl(path: &str, offset: u64, len: usize) -> Result<Self> {
        Self::from_cxl_aligned(path, offset, len, CXL_ALIGN)
    }

    /// Equivalent to [`from_cxl`](Self::from_cxl), but additionally aligns the
    /// process-local logical base to `alignment`. The effective alignment is
    /// `max(alignment, 2 MiB)`, so devdax requirements remain satisfied while
    /// clients with larger address-derived geometry can preserve it across
    /// independently chosen VAs.
    pub fn from_cxl_aligned(
        path: &str,
        offset: u64,
        len: usize,
        alignment: usize,
    ) -> Result<Self> {
        if len == 0 {
            bail!(InvalidInput, "cxl mmap len must be positive")
        }
        if alignment == 0 || !alignment.is_power_of_two() {
            bail!(InvalidInput, "cxl mmap alignment must be a power of two")
        }
        let alignment = Ord::max(alignment, CXL_ALIGN);
        if offset > i64::MAX as u64 {
            bail!(InvalidInput, "cxl mmap offset is out of range")
        }

        let file = OpenOptions::new().read(true).write(true).open(path)?;
        // Never truncate a real dax device; size only a regular backing file.
        if !file.metadata()?.file_type().is_char_device() {
            let need = match offset.checked_add(len as u64) {
                Some(v) => v,
                None => bail!(InvalidInput, "cxl mmap offset + len overflows"),
            };
            if file.metadata()?.len() < need {
                file.set_len(need)?;
            }
        }

        let reserve_len = match len.checked_add(alignment) {
            Some(v) => v,
            None => bail!(InvalidInput, "cxl mmap reservation overflows"),
        };
        let mut arena =
            Mmap::anonymous().capacity(reserve_len).private().build()?;
        let raw = arena.as_mut_ptr().cast::<u8>() as usize;
        let target = match raw.checked_add(alignment - 1) {
            Some(v) => v & !(alignment - 1),
            None => bail!(InvalidInput, "cxl mmap address overflows"),
        };

        // `arena` reserves the complete window first, so MAP_FIXED replaces
        // only memory owned by this constructor and cannot clobber an
        // unrelated mapping.
        let overlay = Mmap::with_capacity(len)
            .addr(target as *mut c_void)
            .fd(file.as_raw_fd())
            .offset(offset as i64)
            .shared()
            .build()?;
        mem::forget(overlay);
        let logical_offset = target - raw;
        Self::from_mmap_region(arena, logical_offset, len)
    }

    /// Maps `[offset, offset + len)` of a CXL `/dev/daxN.N` device (or a plain
    /// backing file, for a local check) as an eDMA work, pinned at the
    /// caller-chosen virtual address `addr`.
    ///
    /// A devdax mapping is only accepted at an address aligned to the device
    /// alignment, and `addr` itself must be 2 MiB-aligned. An anonymous window
    /// is reserved at `addr` first and the device is `MAP_FIXED`-overlaid onto
    /// it. The work owns the reservation, which spans the overlay, so releasing
    /// it `munmap`s both.
    pub fn from_cxl_at(
        path: &str,
        offset: u64,
        len: usize,
        addr: usize,
    ) -> Result<Self> {
        if len == 0 {
            bail!(InvalidInput, "cxl mmap len must be positive")
        }
        if offset > i64::MAX as u64 {
            bail!(InvalidInput, "cxl mmap offset is out of range")
        }
        if addr & (CXL_ALIGN - 1) != 0 {
            bail!(InvalidInput, "cxl mmap addr must be 2 MiB-aligned")
        }

        let file = OpenOptions::new().read(true).write(true).open(path)?;
        // Never truncate a real dax device; size only a regular backing file.
        if !file.metadata()?.file_type().is_char_device() {
            let need = match offset.checked_add(len as u64) {
                Some(v) => v,
                None => bail!(InvalidInput, "cxl mmap offset + len overflows"),
            };
            if file.metadata()?.len() < need {
                file.set_len(need)?;
            }
        }

        // Reserve the window at the fixed, already-aligned address with
        // `MAP_FIXED_NOREPLACE`: if anything is already mapped there the call
        // FAILS (EEXIST) instead of silently clobbering it, so a VA collision
        // surfaces as a clean error.
        let mut arena = Mmap::anonymous()
            .addr_noreplace(addr as *mut c_void)
            .capacity(len + CXL_ALIGN)
            .private()
            .build()?;
        let raw = arena.as_mut_ptr().cast::<u8>() as usize;
        let target = (raw + CXL_ALIGN - 1) & !(CXL_ALIGN - 1);
        // Belt-and-suspenders: the reservation must land exactly at `addr`
        // (`addr` is already `CXL_ALIGN`-aligned); bail clean otherwise.
        if target != addr {
            bail!(
                AlreadyExists,
                "cxl fixed VA {addr:#x} unavailable (reservation landed at {target:#x})"
            )
        }

        // Overlay the device onto the aligned window. `MAP_FIXED` replaces that
        // sub-range's backing; the reservation (held by `arena`) still spans
        // it.
        let overlay = Mmap::with_capacity(len)
            .addr(target as *mut c_void)
            .fd(file.as_raw_fd())
            .offset(offset as i64)
            .shared()
            .build()?;
        mem::forget(overlay);
        let logical_offset = target - raw;
        Self::from_mmap_region(arena, logical_offset, len)
    }

    /// Adopts an already-built [`Mmap`] (anonymous or file-backed), parking it
    /// in an idle child of the current work.
    pub fn from_mmap(mut mmap: Mmap) -> Self {
        let base = mmap.as_mut_ptr().cast::<u8>();
        let len = mmap.len();
        let work = spawn_local(Hold(mmap));
        Self { base, len, work }
    }

    /// Adopts the logical subregion `offset..offset + len` of an already-built
    /// [`Mmap`] while retaining ownership of the complete mapping.
    ///
    /// This is useful when a device mapping is overlaid at an aligned address
    /// inside a larger reservation: callers see only the overlay, while drop
    /// still releases the full reservation (including any alignment prefix).
    pub fn from_mmap_region(
        mut mmap: Mmap,
        offset: usize,
        len: usize,
    ) -> Result<Self> {
        if len == 0 {
            bail!(InvalidInput, "eDMA mmap region len must be positive")
        }
        let end = match offset.checked_add(len) {
            Some(v) if v <= mmap.len() => v,
            _ => bail!(
                InvalidInput,
                "eDMA mmap region exceeds its owner mapping"
            ),
        };
        debug_assert!(end <= mmap.len());

        // SAFETY: `offset < end <= mmap.len()`, established above.
        let base = unsafe { mmap.as_mut_ptr().cast::<u8>().byte_add(offset) };
        let work = spawn_local(Hold(mmap));
        Ok(Self { base, len, work })
    }

    /// The base pointer of the mapping.
    #[inline]
    pub const fn as_mut_ptr(&self) -> *mut u8 {
        self.base
    }

    /// Whether the mapping is empty.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The length of the mapping, in bytes.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// The [`WorkId`] of the idle child work that owns the mapping. Aborting it
    /// (as this handle's drop does) releases the mapping.
    #[inline]
    pub const fn work_id(&self) -> WorkId {
        self.work
    }
}

impl Drop for EdmaMmap {
    #[inline]
    fn drop(&mut self) {
        // invoke `munmap`
        self.work.abort()
    }
}

#[cfg(all(
    test,
    feature = "runtime",
    feature = "std",
    feature = "sys",
    target_os = "linux",
    not(miri)
))]
mod tests {
    use core::ffi::c_void;

    use crate::{
        default::TryDefault, future::yield_now, runtime::LocalRuntime,
    };

    use super::*;

    #[test]
    fn mmap_region_exposes_aligned_overlay_and_releases_full_owner() {
        const FORCED_UNALIGNED: usize = 0x0000_5100_0000_1000;
        const LOGICAL_LEN: usize = 64 * 1024;
        const BYTE: u8 = 0xa5;

        assert_ne!(FORCED_UNALIGNED & (CXL_ALIGN - 1), 0);
        let reserve_len = LOGICAL_LEN + CXL_ALIGN;
        let runtime = LocalRuntime::try_default().unwrap();
        runtime.block_on(async {
            let mut arena = Mmap::anonymous()
                .addr_noreplace(FORCED_UNALIGNED as *mut c_void)
                .capacity(reserve_len)
                .private()
                .build()
                .unwrap();
            let raw = arena.as_mut_ptr().cast::<u8>() as usize;
            assert_eq!(raw, FORCED_UNALIGNED);
            let target = (raw + CXL_ALIGN - 1) & !(CXL_ALIGN - 1);
            let logical_offset = target - raw;
            assert!(logical_offset > 0);

            let map =
                EdmaMmap::from_mmap_region(arena, logical_offset, LOGICAL_LEN)
                    .unwrap();
            assert_eq!(map.as_mut_ptr() as usize, target);
            assert_eq!(map.len(), LOGICAL_LEN);
            // SAFETY: the logical byte lies inside the owned anonymous arena.
            unsafe {
                map.as_mut_ptr().write_volatile(BYTE);
                assert_eq!(map.as_mut_ptr().read_volatile(), BYTE);
            }
            drop(map);
            yield_now().await;
        });
        drop(runtime);

        // The EdmaMmap owned the complete forced-address arena, not merely the
        // logical suffix. Re-reserving the same address proves drop released
        // the alignment prefix as well.
        let remap = Mmap::anonymous()
            .addr_noreplace(FORCED_UNALIGNED as *mut c_void)
            .capacity(reserve_len)
            .private()
            .build();
        assert!(remap.is_ok());
    }
}
