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
//! - [`EdmaMmap::linux`] adopts any standard [`Mmap`] (anonymous or
//!   file-backed) the caller built with the [`Mmap`] builder.
//! - [`EdmaMmap::cxl`] maps a CXL `/dev/daxN.N` device, which only accepts an
//!   mmap at a device-aligned address.

extern crate std;

use core::{
    ffi::c_void,
    future::Future,
    mem,
    pin::Pin,
    task::{Context, Poll},
};

use std::{fs::OpenOptions, os::fd::IntoRawFd, os::unix::fs::FileTypeExt};

use crate::{
    buf::{Buf, BufMut},
    error::bail,
    mmap::Mmap,
    result::Result,
    runtime::{WorkId, spawn_local},
};

/// CXL devdax mappings must be aligned to the device alignment (2 MiB default).
const CXL_ALIGN: usize = 2 * 1024 * 1024;

/// Default fixed virtual address for the shared CXL window.
///
/// A slab pool placed in the shared region stores *absolute* pointers (its data
/// `base`, metadata, refcounts) inside the region itself. For two processes to
/// hand off buffers by index zero-copy, the region must live at the **same**
/// virtual address in both, so those absolute pointers resolve identically. We
/// map at a fixed, 2 MiB-aligned, canonical, normally-unused VA rather than
/// letting the kernel pick, so producer and consumer agree without negotiation.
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
    /// backing file, for a local check) as an eDMA work, at the agreed fixed
    /// virtual address [`CXL_FIXED_ADDR`].
    ///
    /// Mapping at a fixed VA lets two processes share an index-handoff slab
    /// pool laid out in the region: the pool's absolute pointers are then
    /// valid in both (see [`CXL_FIXED_ADDR`]). Use [`cxl_at`](Self::cxl_at)
    /// to override the address.
    #[inline]
    pub fn from_cxl(path: &str, offset: u64, len: usize) -> Result<Self> {
        Self::from_cxl_at(path, offset, len, CXL_FIXED_ADDR)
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
        if addr & (CXL_ALIGN - 1) != 0 {
            bail!(InvalidInput, "cxl mmap addr must be 2 MiB-aligned")
        }

        let file = OpenOptions::new().read(true).write(true).open(path)?;
        // Never truncate a real dax device; size only a regular backing file.
        if !file.metadata()?.file_type().is_char_device() {
            let need = offset + len as u64;
            if file.metadata()?.len() < need {
                file.set_len(need)?;
            }
        }
        let fd = file.into_raw_fd();

        // Reserve the window at the fixed, already-aligned address with
        // `MAP_FIXED_NOREPLACE`: if anything is already mapped there the call
        // FAILS (EEXIST) instead of silently clobbering it, so a VA collision
        // surfaces as a clean error rather than a wrong-pointer hazard (the
        // shared slab stores absolute pointers that must agree in both peers).
        let mut arena = Mmap::anonymous()
            .addr_noreplace(addr as *mut c_void)
            .capacity(len + CXL_ALIGN)
            .private()
            .build()?;
        let raw = arena.as_mut_ptr().cast::<u8>() as usize;
        let target = (raw + CXL_ALIGN - 1) & !(CXL_ALIGN - 1);
        // Belt-and-suspenders: the reservation must land exactly at `addr`
        // (`addr` is already `CXL_ALIGN`-aligned), so both peers agree on the
        // slab's absolute pointers; bail clean otherwise.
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
            .fd(fd)
            .offset(offset as i64)
            .shared()
            .build()?;
        mem::forget(overlay);

        let work = spawn_local(Hold(arena));
        Ok(Self {
            base: target as *mut u8,
            len,
            work,
        })
    }

    /// Adopts an already-built [`Mmap`] (anonymous or file-backed), parking it
    /// in an idle child of the current work.
    pub fn from_mmap(mut mmap: Mmap) -> Self {
        let base = mmap.as_mut_ptr().cast::<u8>();
        let len = mmap.len();
        let work = spawn_local(Hold(mmap));
        Self { base, len, work }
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
