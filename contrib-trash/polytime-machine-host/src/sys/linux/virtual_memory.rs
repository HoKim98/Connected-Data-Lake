use core::{fmt, mem::MaybeUninit, ptr::NonNull};

use wasm_direct_core::{
    error::{Error, ErrorKind},
    result::Result,
};

use crate::{
    consts::sys::linux::{
        MADV_HUGEPAGE, MAP_ANONYMOUS, MAP_NORESERVE, MAP_PRIVATE, PROT_NONE,
        PROT_READ, PROT_WRITE, virtual_memory::GUARDED_SPAN,
    },
    sys::linux::syscall,
};

/// Reserves one unreadable, unwritable virtual extent at exactly `addr`.
///
/// Nothing is committed: the kernel charges no page against it and every
/// address in it faults until [`commit_at`] admits a window of it. This is
/// what a guest's whole address space is reserved as, so that the compiled
/// lane resolves a guest address into a host address by addition alone and
/// let the hardware fault on the addresses no window holds.
#[::wasm_direct_core::tracing::instrument(
    name = "reserve",
    level = Level::INFO,
    fields(len),
    err(Display)
)]
pub(crate) fn reserve(len: usize) -> Result<VirtualMemory> {
    if len == 0 {
        return Err(Error::from_kind(ErrorKind::InvalidInput));
    }
    // SAFETY: the arguments describe a private anonymous reservation the
    // kernel is free to place wherever it has room for it.
    let raw = unsafe {
        syscall::call(
            syscall::MMAP,
            [
                0,
                len,
                PROT_NONE,
                MAP_ANONYMOUS | MAP_PRIVATE | MAP_NORESERVE,
                usize::MAX,
                0,
            ],
        )
    };
    let ptr = syscall_pointer(raw)?;
    Ok(VirtualMemory { len, ptr })
}

/// Admits one window of a reservation for reading and writing.
///
/// # Safety
///
/// `addr` and `len` must name a page-aligned window of a live reservation
/// this process owns.
pub unsafe fn commit_at(addr: *mut u8, len: usize) -> Result<()> {
    // SAFETY: the caller proves the window lies in an owned reservation.
    let result = unsafe {
        syscall::call(
            syscall::MPROTECT,
            [addr.addr(), len, PROT_READ | PROT_WRITE, 0, 0, 0],
        )
    };
    syscall_result(result)
}

/// Returns one admitted window of a reservation to the unreachable state.
///
/// # Safety
///
/// As [`commit_at`], and every reference into the window ends with this call.
pub(crate) unsafe fn release_at(addr: *mut u8, len: usize) -> Result<()> {
    // SAFETY: the caller proves the window lies in an owned reservation.
    let result = unsafe {
        syscall::call(syscall::MPROTECT, [addr.addr(), len, PROT_NONE, 0, 0, 0])
    };
    syscall_result(result)
}

/// Admits one window of a reservation for reading only.
///
/// # Safety
///
/// As [`commit_at`].
pub unsafe fn protect_read_at(addr: *mut u8, len: usize) -> Result<()> {
    // SAFETY: the caller proves the window lies in an owned reservation.
    let result = unsafe {
        syscall::call(syscall::MPROTECT, [addr.addr(), len, PROT_READ, 0, 0, 0])
    };
    syscall_result(result)
}

/// One anonymous mapping that is writable and stays non-executable.
pub(crate) struct VirtualMemory {
    len: usize,
    ptr: NonNull<MaybeUninit<u8>>,
}

impl VirtualMemory {
    #[inline]
    /// Answers where the kernel placed this reservation.
    ///
    /// A reservation asks for a length and the kernel answers with a place, so
    /// the place is something a caller reads back rather than something it
    /// named. Whoever forms guest addresses against this mapping needs the
    /// answer, and this is where it is read.
    pub(crate) fn base(&self) -> *mut u8 {
        self.ptr.as_ptr().cast()
    }

    /// Answers how many bytes this reservation covers.
    #[inline]
    pub(crate) const fn len(&self) -> usize {
        self.len
    }
}

impl fmt::Debug for VirtualMemory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VirtualMemory")
            .field("ptr", &self.ptr)
            .field("len", &self.len)
            .finish()
    }
}

impl Drop for VirtualMemory {
    fn drop(&mut self) {
        // SAFETY: this type uniquely owns this mapping until drop.
        unsafe { unmap(self.ptr, self.len) }
    }
}

// SAFETY: ownership of a mapping moves freely between threads, and the
// writable type keeps mutation exclusive.
unsafe impl Send for VirtualMemory {}
// SAFETY: shared access exposes only immutable bytes.
unsafe impl Sync for VirtualMemory {}

/// Reads one raw syscall answer as the mapping it established.
fn syscall_pointer(result: isize) -> Result<NonNull<MaybeUninit<u8>>> {
    let address = syscall::decode(result)?;
    NonNull::new(::core::ptr::with_exposed_provenance_mut::<MaybeUninit<u8>>(
        address,
    ))
    .ok_or_else(|| Error::from_kind(ErrorKind::OutOfMemory))
}

/// Reads one raw syscall answer whose value carries nothing past success.
fn syscall_result(result: isize) -> Result<()> {
    syscall::decode(result).map(drop)
}

/// Releases one whole mapping.
///
/// A release that the kernel turns down is recorded as an error event. This
/// runs from `Drop`, where there is nobody to answer, and a mapping that stays
/// behind is a leak of the guest's own address space, so the event is what
/// tells a run that leaks reservations from one that leaks none.
unsafe fn unmap(ptr: NonNull<MaybeUninit<u8>>, len: usize) {
    // SAFETY: the caller proves unique ownership of the complete mapping.
    let answer = unsafe {
        syscall::call(syscall::MUNMAP, [ptr.as_ptr().addr(), len, 0, 0, 0, 0])
    };
    if answer != 0 {
        ::wasm_direct_core::tracing::error!(
            answer,
            len,
            "a guest mapping stayed unreleased",
        );
    }
}

/// One reservation of the guest's memory.
///
/// The address a guest reads is [`GuestMapping::base`]. The process that
/// loads an emitted library publishes it under the symbol that library
/// imports, for exactly as long as it holds this value, so an address
/// outlives no mapping.
///
/// The address is therefore read through this value and from nowhere
/// else. A caller that holds one holds a mapping; a caller that holds none has
/// no address to ask for.
#[derive(Debug)]
pub struct GuestMapping {
    /// The reservation this holds.
    reserved: VirtualMemory,
    /// The guest window the caller asked for, from the base.
    window: usize,
}

impl GuestMapping {
    /// Reserves a guest window of `len` bytes wherever the kernel has room.
    ///
    /// The reservation reaches `max(len, GUARDED_SPAN)` bytes past the base;
    /// [`GuestMapping::len`] answers the `len` window.
    ///
    /// No address is asked for. Where a mapping goes is the kernel's answer,
    /// and a caller that named the place would be insisting on a number
    /// nothing guarantees is free.
    pub fn map(len: usize) -> Result<Self> {
        // The reservation reaches `GUARDED_SPAN` bytes past the base, so every
        // address a 32-bit guest forms beyond its window lands in PROT_NONE
        // pages and faults.
        let span =
            usize::try_from(GUARDED_SPAN).map_or(len, |span| len.max(span));
        let reserved = self::reserve(span)?;
        // Dense guest heaps span thousands of base pages. Let Linux
        // back suitable ranges with transparent huge pages to reduce address
        // translation misses. This advisory call neither commits pages nor
        // changes permissions, and unsupported kernels keep ordinary pages.
        // SAFETY: this page-aligned, live anonymous reservation is owned here.
        let _advised = unsafe {
            syscall::call(
                syscall::MADVISE,
                [
                    reserved.base().addr(),
                    reserved.len(),
                    MADV_HUGEPAGE,
                    0,
                    0,
                    0,
                ],
            )
        };
        Ok(Self {
            reserved,
            window: len,
        })
    }

    /// Answers where the kernel placed this mapping.
    #[inline]
    pub fn base(&self) -> *mut u8 {
        self.reserved.base()
    }

    /// Answers how many bytes of guest window this mapping holds: the `len`
    /// given to [`GuestMapping::map`]. The guarded reservation past it stays
    /// unreadable and unwritable.
    #[inline]
    pub fn len(&self) -> usize {
        self.window
    }

    /// Answers whether this mapping covers nothing.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
