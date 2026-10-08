use core::{fmt, mem::MaybeUninit, ptr::NonNull};

use wasm_direct_core::{
    buf::{Buf, BufMut},
    error::{Error, ErrorKind},
    primitive::{Primitive, SignedPrimitive},
    result::Result,
};

use crate::sys::linux::{
    MAP_ANONYMOUS, MAP_FIXED_NOREPLACE, MAP_NORESERVE, MAP_PRIVATE, PROT_EXEC,
    PROT_NONE, PROT_READ, PROT_WRITE,
};

/// Reserves one unreadable, unwritable virtual extent at exactly `addr`.
///
/// Nothing is committed: the kernel charges no page against it and every
/// address in it faults until [`commit_at`] admits a window of it. This is
/// what a guest's whole address space is reserved as, so that the compiled
/// lane may resolve a guest address into a host address by addition alone and
/// let the hardware refuse the addresses no window holds.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "reserve",
    level = tracing::Level::INFO,
    skip(),
    err(Display),
))]
pub fn reserve(len: usize) -> Result<VirtualMemory> {
    if len == 0 {
        return Err(Error::from_kind(ErrorKind::InvalidInput));
    }
    // SAFETY: the arguments describe a private anonymous reservation the
    // kernel is free to place wherever it has room for it.
    let raw = unsafe {
        syscall6(
            syscall_number(Syscall::Mmap),
            0,
            len,
            PROT_NONE,
            MAP_ANONYMOUS | MAP_PRIVATE | MAP_NORESERVE,
            usize::MAX,
            0,
        )
    };
    let ptr = syscall_pointer(raw)?;
    Ok(VirtualMemory {
        len,
        locked: false,
        ptr,
    })
}

/// Reserves one unreadable, unwritable virtual extent at exactly `addr`.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "reserve_at",
    level = tracing::Level::INFO,
    skip(addr),
    err(Display),
))]
pub fn reserve_at(addr: *mut u8, len: usize) -> Result<VirtualMemory> {
    if addr.is_null() || len == 0 {
        return Err(Error::from_kind(ErrorKind::InvalidInput));
    }
    // SAFETY: the arguments describe a private anonymous reservation at a
    // caller-named address that the kernel refuses to place elsewhere.
    let raw = unsafe {
        syscall6(
            syscall_number(Syscall::Mmap),
            addr.addr(),
            len,
            PROT_NONE,
            MAP_ANONYMOUS | MAP_PRIVATE | MAP_FIXED_NOREPLACE | MAP_NORESERVE,
            usize::MAX,
            0,
        )
    };
    let ptr = syscall_pointer(raw)?;
    if ptr.as_ptr().cast::<u8>() != addr {
        // SAFETY: `ptr` and `len` name the reservation returned above.
        unsafe { unmap(ptr, len) };
        return Err(Error::from_kind(ErrorKind::AlreadyExists));
    }
    Ok(VirtualMemory {
        len,
        locked: false,
        ptr,
    })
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
        syscall6(
            syscall_number(Syscall::Mprotect),
            addr.addr(),
            len,
            PROT_READ | PROT_WRITE,
            0,
            0,
            0,
        )
    };
    syscall_result(result)
}

/// Returns one admitted window of a reservation to the unreachable state.
///
/// # Safety
///
/// As [`commit_at`], and no reference into the window may outlive this call.
pub unsafe fn release_at(addr: *mut u8, len: usize) -> Result<()> {
    // SAFETY: the caller proves the window lies in an owned reservation.
    let result = unsafe {
        syscall6(
            syscall_number(Syscall::Mprotect),
            addr.addr(),
            len,
            PROT_NONE,
            0,
            0,
            0,
        )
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
        syscall6(
            syscall_number(Syscall::Mprotect),
            addr.addr(),
            len,
            PROT_READ,
            0,
            0,
            0,
        )
    };
    syscall_result(result)
}

/// Locks one admitted window of a reservation into physical memory.
///
/// # Safety
///
/// As [`commit_at`].
pub unsafe fn lock_at(addr: *mut u8, len: usize) -> Result<()> {
    // SAFETY: the caller proves the window lies in an owned reservation.
    let result = unsafe {
        syscall6(syscall_number(Syscall::Mlock), addr.addr(), len, 0, 0, 0, 0)
    };
    syscall_result(result)
}

/// One anonymous mapping that is writable but never executable.
pub struct VirtualMemory {
    len: usize,
    locked: bool,
    ptr: NonNull<MaybeUninit<u8>>,
}

impl VirtualMemory {
    /// Maps one anonymous read-write region at an arbitrary address.
    #[inline]
    pub fn anonymous(len: usize) -> Result<Self> {
        Self::map(::core::ptr::null_mut(), len, false)
    }

    /// Maps and locks one anonymous read-write region at exactly `addr`.
    pub fn pinned_at(addr: *mut u8, len: usize) -> Result<Self> {
        if addr.is_null() {
            return Err(Error::from_kind(ErrorKind::InvalidInput));
        }
        Self::map(addr, len, true)
    }

    fn map(addr: *mut u8, len: usize, locked: bool) -> Result<Self> {
        if len == 0 {
            return Err(Error::from_kind(ErrorKind::InvalidInput));
        }
        let fixed = if addr.is_null() {
            0
        } else {
            MAP_FIXED_NOREPLACE
        };
        // SAFETY: the arguments describe a private anonymous mapping. The
        // returned address is not exposed until the kernel reports success.
        let raw = unsafe {
            syscall6(
                syscall_number(Syscall::Mmap),
                addr.addr(),
                len,
                PROT_READ | PROT_WRITE,
                MAP_ANONYMOUS | MAP_PRIVATE | fixed,
                usize::MAX,
                0,
            )
        };
        let ptr = syscall_pointer(raw)?;
        if !addr.is_null() && ptr.as_ptr().cast::<u8>() != addr {
            // SAFETY: `ptr` and `len` name the mapping returned immediately
            // above and no safe reference is created from it.
            unsafe { unmap(ptr, len) };
            return Err(Error::from_kind(ErrorKind::AlreadyExists));
        }
        if locked {
            // SAFETY: the complete freshly-created mapping is valid here.
            let result = unsafe {
                syscall6(
                    syscall_number(Syscall::Mlock),
                    ptr.as_ptr().addr(),
                    len,
                    0,
                    0,
                    0,
                    0,
                )
            };
            if let Err(error) = syscall_result(result) {
                // SAFETY: no reference into the mapping has escaped.
                unsafe { unmap(ptr, len) };
                return Err(error);
            }
        }
        Ok(Self { len, locked, ptr })
    }

    /// Converts this writable mapping into an immutable executable mapping.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "into_executable",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    pub fn into_executable(self) -> Result<ExecutableMemory> {
        // SAFETY: the mapping is exclusively owned and the transition removes
        // WRITE while adding EXEC, preserving write-xor-execute.
        let result = unsafe {
            syscall6(
                syscall_number(Syscall::Mprotect),
                self.ptr.as_ptr().addr(),
                self.len,
                PROT_EXEC | PROT_READ,
                0,
                0,
                0,
            )
        };
        syscall_result(result)?;
        synchronize_instruction_cache(self.ptr, self.len)?;
        let output = ExecutableMemory {
            len: self.len,
            ptr: self.ptr,
        };
        ::core::mem::forget(self);
        Ok(output)
    }

    #[inline]
    /// Answers where the kernel placed this reservation.
    ///
    /// A reservation asks for a length and the kernel answers with a place, so
    /// the place is something a caller reads back rather than something it
    /// named. Whoever forms guest addresses against this mapping needs the
    /// answer, and this is where it is read.
    pub fn base(&self) -> *mut u8 {
        self.ptr.as_ptr().cast()
    }

    /// Answers how many bytes this reservation covers.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Answers whether this reservation covers nothing.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub const fn is_locked(&self) -> bool {
        self.locked
    }
}

impl fmt::Debug for VirtualMemory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VirtualMemory")
            .field("ptr", &self.ptr)
            .field("len", &self.len)
            .field("locked", &self.locked)
            .finish()
    }
}

impl Buf for VirtualMemory {
    type Item = MaybeUninit<u8>;

    #[inline]
    fn as_ptr(&self) -> *const Self::Item {
        self.ptr.as_ptr()
    }

    #[inline]
    fn len(&self) -> usize {
        self.len
    }
}

impl BufMut for VirtualMemory {
    #[inline]
    fn as_mut_ptr(&mut self) -> *mut Self::Item {
        self.ptr.as_ptr()
    }
}

impl Drop for VirtualMemory {
    fn drop(&mut self) {
        // SAFETY: this type uniquely owns this mapping until drop.
        unsafe { unmap(self.ptr, self.len) }
    }
}

/// One immutable executable mapping produced by a W^X transition.
pub struct ExecutableMemory {
    len: usize,
    ptr: NonNull<MaybeUninit<u8>>,
}

impl fmt::Debug for ExecutableMemory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecutableMemory")
            .field("ptr", &self.ptr)
            .field("len", &self.len)
            .finish()
    }
}

impl Buf for ExecutableMemory {
    type Item = MaybeUninit<u8>;

    #[inline]
    fn as_ptr(&self) -> *const Self::Item {
        self.ptr.as_ptr()
    }

    #[inline]
    fn len(&self) -> usize {
        self.len
    }
}

impl Drop for ExecutableMemory {
    fn drop(&mut self) {
        // SAFETY: this type uniquely owns this mapping until drop.
        unsafe { unmap(self.ptr, self.len) }
    }
}

// SAFETY: ownership of a mapping may move between threads. The writable type
// never exposes shared mutation and the executable type is immutable.
unsafe impl Send for VirtualMemory {}
// SAFETY: shared access exposes only immutable bytes.
unsafe impl Sync for VirtualMemory {}
// SAFETY: executable bytes are immutable after the W^X transition.
unsafe impl Send for ExecutableMemory {}
// SAFETY: executable bytes are immutable after the W^X transition.
unsafe impl Sync for ExecutableMemory {}

#[derive(Copy, Clone)]
enum Syscall {
    #[cfg(all(target_os = "linux", target_arch = "riscv64"))]
    FlushInstructionCache,
    Mlock,
    Madvise,
    Mmap,
    Mprotect,
    Munmap,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const fn syscall_number(syscall: Syscall) -> usize {
    match syscall {
        Syscall::Mmap => 9,
        Syscall::Mprotect => 10,
        Syscall::Munmap => 11,
        Syscall::Mlock => 149,
        Syscall::Madvise => 28,
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "aarch64", target_arch = "riscv64")
))]
const fn syscall_number(syscall: Syscall) -> usize {
    match syscall {
        #[cfg(all(target_os = "linux", target_arch = "riscv64"))]
        Syscall::FlushInstructionCache => 259,
        Syscall::Munmap => 215,
        Syscall::Mmap => 222,
        Syscall::Mprotect => 226,
        Syscall::Mlock => 228,
        Syscall::Madvise => 233,
    }
}

/// Reads one raw syscall answer as an `errno`, or nothing if it succeeded.
///
/// The kernel spells a failure as the negated `errno` in the range the guard
/// names, so the negation is in `1..=4095` and the narrowing to `i32` cannot
/// lose it; a value that somehow did not fit is reported as no error rather
/// than as a wrong one.
#[inline]
fn syscall_error(result: isize) -> Option<i32> {
    (-4095..0)
        .contains(&result)
        .then(|| result.wrapping_neg().try_to_i32())
        .flatten()
}

/// Reads one raw syscall answer as the mapping it established.
fn syscall_pointer(result: isize) -> Result<NonNull<MaybeUninit<u8>>> {
    syscall_result(result)?;
    let address = result.to_unsigned();
    NonNull::new(::core::ptr::with_exposed_provenance_mut::<MaybeUninit<u8>>(
        address,
    ))
    .ok_or_else(|| Error::from_kind(ErrorKind::OutOfMemory))
}

fn syscall_result(result: isize) -> Result<()> {
    match syscall_error(result) {
        None => Ok(()),
        Some(12) => Err(Error::from_kind(ErrorKind::OutOfMemory)),
        Some(17) => Err(Error::from_kind(ErrorKind::AlreadyExists)),
        Some(22) => Err(Error::from_kind(ErrorKind::InvalidInput)),
        Some(38) => Err(Error::from_kind(ErrorKind::Unsupported)),
        Some(_) => Err(Error::from_kind(ErrorKind::Other)),
    }
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn synchronize_instruction_cache(
    ptr: NonNull<MaybeUninit<u8>>,
    len: usize,
) -> Result<()> {
    let cache_type: usize;
    // SAFETY: CTR_EL0 is readable at EL0 and does not access memory.
    unsafe {
        ::core::arch::asm!(
            "mrs {cache_type}, ctr_el0",
            cache_type = out(reg) cache_type,
            options(nomem, nostack, preserves_flags),
        )
    };
    let data_line = 4_usize << ((cache_type >> 16) & 0xf);
    let instruction_line = 4_usize << (cache_type & 0xf);
    let start = ptr.as_ptr().addr();
    let end = start
        .checked_add(len)
        .ok_or_else(|| Error::from_kind(ErrorKind::InvalidInput))?;
    let mut address = start & !(data_line - 1);
    while address < end {
        // SAFETY: cache maintenance accepts every address in the owned
        // mapping and rounds it to the implementation's cache line.
        unsafe {
            ::core::arch::asm!(
                "dc cvau, {address}",
                address = in(reg) address,
                options(nostack, preserves_flags),
            )
        };
        address += data_line;
    }
    // SAFETY: completes every preceding data-cache clean before invalidation.
    unsafe { ::core::arch::asm!("dsb ish", options(nostack, preserves_flags)) };
    address = start & !(instruction_line - 1);
    while address < end {
        // SAFETY: the address lies in the owned executable mapping.
        unsafe {
            ::core::arch::asm!(
                "ic ivau, {address}",
                address = in(reg) address,
                options(nostack, preserves_flags),
            )
        };
        address += instruction_line;
    }
    // SAFETY: completes invalidation before any instruction can be fetched.
    unsafe {
        ::core::arch::asm!("dsb ish", "isb", options(nostack, preserves_flags),)
    };
    Ok(())
}

#[cfg(all(target_os = "linux", target_arch = "riscv64"))]
fn synchronize_instruction_cache(
    ptr: NonNull<MaybeUninit<u8>>,
    len: usize,
) -> Result<()> {
    let start = ptr.as_ptr().addr();
    let end = start
        .checked_add(len)
        .ok_or_else(|| Error::from_kind(ErrorKind::InvalidInput))?;
    // SAFETY: the range is the complete owned executable mapping. Linux
    // performs the required cross-hart synchronization even if the thread is
    // migrated after this call; a local `fence.i` alone cannot guarantee it.
    let result = unsafe {
        syscall6(
            syscall_number(Syscall::FlushInstructionCache),
            start,
            end,
            0,
            0,
            0,
            0,
        )
    };
    syscall_result(result)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[inline]
fn synchronize_instruction_cache(
    _: NonNull<MaybeUninit<u8>>,
    _: usize,
) -> Result<()> {
    Ok(())
}

/// Releases one whole mapping.
///
/// A release that the kernel refused is said rather than dropped. This runs
/// from `Drop`, where there is nobody to answer, and a mapping that stayed
/// behind is a leak of the guest's own address space; the answer used to go
/// nowhere, so a run could leak every reservation it made and look the same
/// as one that leaked none.
unsafe fn unmap(ptr: NonNull<MaybeUninit<u8>>, len: usize) {
    // SAFETY: the caller proves unique ownership of the complete mapping.
    let _refused = unsafe {
        syscall6(
            syscall_number(Syscall::Munmap),
            ptr.as_ptr().addr(),
            len,
            0,
            0,
            0,
            0,
        )
    };
    #[cfg(feature = "tracing")]
    if _refused != 0 {
        ::tracing::error!(
            refused = _refused,
            len,
            "a guest mapping did not release",
        );
    }
}

unsafe fn syscall6(
    number: usize,
    arg0: usize,
    arg1: usize,
    arg2: usize,
    arg3: usize,
    arg4: usize,
    arg5: usize,
) -> isize {
    // SAFETY: callers establish the mapping, cache, or locking syscall
    // contract for every argument.
    unsafe {
        crate::sys::linux::syscall::call(
            number,
            [arg0, arg1, arg2, arg3, arg4, arg5],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anonymous_mapping_is_writable_and_transitions_to_executable() {
        let mut memory = VirtualMemory::anonymous(4_096).unwrap();
        assert!(!memory.is_locked());
        memory.as_mut_slice()[..4].copy_from_slice(&[
            MaybeUninit::new(1),
            MaybeUninit::new(2),
            MaybeUninit::new(3),
            MaybeUninit::new(4),
        ]);
        let executable = memory.into_executable().unwrap();
        assert_eq!(executable.len(), 4_096);
    }
}

/// The least span one guest reservation covers, from its base.
///
/// An emitted lane forms a 32-bit guest address as a 64-bit sum: a
/// zero-extended base plus a signed displacement, or a zero-extended base plus
/// a zero-extended index shifted by up to three plus a signed displacement.
/// Every such sum at or past 2^32 lies in [2^32, 2^36). A reservation of 2^36
/// bytes holds all of them, and the part past the committed window stays
/// unreadable and unwritable, so each such access faults.
const GUARDED_SPAN: u64 = 1 << 36;

/// One reservation of the guest's memory, and the address it publishes.
///
/// A mapping and the address a guest reads are one state machine with two
/// states. Closed: nothing is mapped and the window shows nothing. Open: this
/// value holds the reservation and the window shows where the kernel placed
/// it. Mapping is the only transition that opens it and dropping is the only
/// one that closes it, so an address outlives no mapping and no order of
/// operations reaches a window whose reservation is gone.
///
/// The address is therefore read through this value and not from anywhere
/// else. A caller that holds one holds a mapping; a caller that holds none has
/// no address to ask for.
#[derive(Debug)]
pub struct GuestMapping {
    /// The reservation this published the address of.
    reserved: VirtualMemory,
    /// The guest window the caller asked for, from the base.
    window: usize,
}

impl GuestMapping {
    /// Reserves a guest window of `len` bytes wherever the kernel has room,
    /// and publishes it.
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
        let span = usize::try_from(GUARDED_SPAN).map_or(len, |span| len.max(span));
        let reserved = self::reserve(span)?;
        // Dense guest heaps can span thousands of base pages. Let Linux
        // back suitable ranges with transparent huge pages to reduce address
        // translation misses. This advisory call neither commits pages nor
        // changes permissions, and unsupported kernels keep ordinary pages.
        const MADV_HUGEPAGE: usize = 14;
        // SAFETY: this page-aligned, live anonymous reservation is owned here.
        let _advised = unsafe {
            syscall6(
                syscall_number(Syscall::Madvise),
                reserved.base().addr(),
                reserved.len(),
                MADV_HUGEPAGE,
                0,
                0,
                0,
            )
        };
        crate::global::publish_linear_memory_base(reserved.base().addr());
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

impl Drop for GuestMapping {
    /// Closes the window before the reservation goes.
    ///
    /// The order is forced: a window left open over a released reservation
    /// shows an address that maps nothing, and an emitted guest reading it
    /// forms every access against memory the kernel has taken back.
    fn drop(&mut self) {
        crate::global::withdraw_linear_memory_base();
    }
}

#[cfg(target_arch = "arm")]
const fn syscall_number(syscall: Syscall) -> usize {
    match syscall {
        Syscall::Mmap => 192,
        Syscall::Mprotect => 125,
        Syscall::Munmap => 91,
        Syscall::Mlock => 150,
        Syscall::Madvise => 220,
    }
}

#[cfg(target_arch = "arm")]
fn synchronize_instruction_cache(ptr: NonNull<MaybeUninit<u8>>, len: usize) -> Result<()> {
    let start = ptr.as_ptr().addr();
    let end = start.checked_add(len).ok_or_else(|| Error::from_kind(ErrorKind::InvalidInput))?;
    syscall_result(unsafe { syscall6(0x0f0002, start, end, 0, 0, 0, 0) })
}
