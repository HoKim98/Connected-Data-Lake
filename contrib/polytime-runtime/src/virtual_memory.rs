use core::{fmt, mem::MaybeUninit, ptr::NonNull};

use wasm_direct_core::{
    buf::{Buf, BufMut},
    error::{Error, ErrorKind},
    result::Result,
};

const MAP_ANONYMOUS: usize = 0x20;
const MAP_FIXED_NOREPLACE: usize = 0x10_0000;
const MAP_PRIVATE: usize = 0x02;
#[cfg(any(feature = "jit", feature = "portable-jit"))]
const PROT_EXEC: usize = 0x04;
const PROT_READ: usize = 0x01;
const PROT_WRITE: usize = 0x02;

/// One anonymous mapping that is writable but never executable.
pub(crate) struct VirtualMemory {
    len: usize,
    locked: bool,
    ptr: NonNull<MaybeUninit<u8>>,
}

impl VirtualMemory {
    /// Maps one anonymous read-write region at an arbitrary address.
    #[cfg(any(feature = "jit", feature = "portable-jit"))]
    #[inline]
    pub(crate) fn anonymous(len: usize) -> Result<Self> {
        Self::map(::core::ptr::null_mut(), len, false)
    }

    /// Maps and locks one anonymous read-write region at exactly `addr`.
    pub(crate) fn pinned_at(addr: *mut u8, len: usize) -> Result<Self> {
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
            // above and no safe reference has been created from it.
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
            if syscall_error(result).is_some() {
                // SAFETY: no reference into the mapping has escaped.
                unsafe { unmap(ptr, len) };
                return Err(syscall_result(result).unwrap_err());
            }
        }
        Ok(Self { len, locked, ptr })
    }

    /// Converts this writable mapping into an immutable executable mapping.
    #[cfg(any(feature = "jit", feature = "portable-jit"))]
    pub(crate) fn into_executable(self) -> Result<ExecutableMemory> {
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
    pub(crate) const fn is_locked(&self) -> bool {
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
#[cfg(any(feature = "jit", feature = "portable-jit"))]
pub(crate) struct ExecutableMemory {
    len: usize,
    ptr: NonNull<MaybeUninit<u8>>,
}

#[cfg(any(feature = "jit", feature = "portable-jit"))]
impl fmt::Debug for ExecutableMemory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecutableMemory")
            .field("ptr", &self.ptr)
            .field("len", &self.len)
            .finish()
    }
}

#[cfg(any(feature = "jit", feature = "portable-jit"))]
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

#[cfg(any(feature = "jit", feature = "portable-jit"))]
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
#[cfg(any(feature = "jit", feature = "portable-jit"))]
unsafe impl Send for ExecutableMemory {}
// SAFETY: executable bytes are immutable after the W^X transition.
#[cfg(any(feature = "jit", feature = "portable-jit"))]
unsafe impl Sync for ExecutableMemory {}

#[derive(Copy, Clone)]
enum Syscall {
    #[cfg(all(any(feature = "jit", feature = "portable-jit"), target_os = "linux", target_arch = "riscv64"))]
    FlushInstructionCache,
    Mlock,
    Mmap,
    #[cfg(any(feature = "jit", feature = "portable-jit"))]
    Mprotect,
    Munmap,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const fn syscall_number(syscall: Syscall) -> usize {
    match syscall {
        Syscall::Mmap => 9,
        #[cfg(any(feature = "jit", feature = "portable-jit"))]
        Syscall::Mprotect => 10,
        Syscall::Munmap => 11,
        Syscall::Mlock => 149,
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "aarch64", target_arch = "riscv64")
))]
const fn syscall_number(syscall: Syscall) -> usize {
    match syscall {
        #[cfg(all(
            feature = "jit",
            target_os = "linux",
            target_arch = "riscv64"
        ))]
        Syscall::FlushInstructionCache => 259,
        Syscall::Munmap => 215,
        Syscall::Mmap => 222,
        #[cfg(any(feature = "jit", feature = "portable-jit"))]
        Syscall::Mprotect => 226,
        Syscall::Mlock => 228,
    }
}

#[inline]
fn syscall_error(result: isize) -> Option<i32> {
    (-4095..0).contains(&result).then_some((-result) as i32)
}

fn syscall_pointer(result: isize) -> Result<NonNull<MaybeUninit<u8>>> {
    syscall_result(result)?;
    NonNull::new(result as *mut MaybeUninit<u8>)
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

#[cfg(all(any(feature = "jit", feature = "portable-jit"), target_os = "linux", target_arch = "aarch64"))]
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

#[cfg(all(any(feature = "jit", feature = "portable-jit"), target_os = "linux", target_arch = "riscv64"))]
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

#[cfg(all(any(feature = "jit", feature = "portable-jit"), target_os = "linux", target_arch = "x86_64"))]
#[inline]
fn synchronize_instruction_cache(
    _: NonNull<MaybeUninit<u8>>,
    _: usize,
) -> Result<()> {
    Ok(())
}

unsafe fn unmap(ptr: NonNull<MaybeUninit<u8>>, len: usize) {
    // SAFETY: the caller proves unique ownership of the complete mapping.
    let _ = unsafe {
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
        crate::linux::syscall::call(
            number,
            [arg0, arg1, arg2, arg3, arg4, arg5],
        )
    }
}

#[cfg(all(test, feature = "jit"))]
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
