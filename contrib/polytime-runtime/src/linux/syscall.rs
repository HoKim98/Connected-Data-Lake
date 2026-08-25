use wasm_direct_core::error::{Error, ErrorKind};

use crate::linux::Result;

#[cfg(target_arch = "x86_64")]
pub(super) const CLOCK_GET_TIME: usize = 228;
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
pub(super) const CLOCK_GET_TIME: usize = 113;
#[cfg(target_arch = "x86_64")]
pub(crate) const CLOSE: usize = 3;
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
pub(crate) const CLOSE: usize = 57;
#[cfg(target_arch = "x86_64")]
pub(super) const EXIT_GROUP: usize = 231;
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
pub(super) const EXIT_GROUP: usize = 94;
#[cfg(target_arch = "x86_64")]
pub(super) const OPEN_AT: usize = 257;
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
pub(super) const OPEN_AT: usize = 56;
#[cfg(target_arch = "x86_64")]
pub(super) const READ: usize = 0;
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
pub(super) const READ: usize = 63;
#[cfg(target_arch = "x86_64")]
pub(super) const WRITE: usize = 1;
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
pub(super) const WRITE: usize = 64;

/// Invokes one Linux system call with at most six word-sized arguments.
///
/// # Safety
///
/// The caller must uphold the memory and resource contract of `number` and
/// every supplied argument.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn call(number: usize, arguments: [usize; 6]) -> isize {
    let [arg0, arg1, arg2, arg3, arg4, arg5] = arguments;
    let result: isize;
    // SAFETY: Register assignment follows the Linux x86_64 syscall ABI.
    unsafe {
        ::core::arch::asm!(
            "syscall",
            inlateout("rax") number as isize => result,
            in("rdi") arg0,
            in("rsi") arg1,
            in("rdx") arg2,
            in("r10") arg3,
            in("r8") arg4,
            in("r9") arg5,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    result
}

/// Invokes one Linux system call with at most six word-sized arguments.
///
/// # Safety
///
/// The caller must uphold the memory and resource contract of `number` and
/// every supplied argument.
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn call(number: usize, arguments: [usize; 6]) -> isize {
    let [arg0, arg1, arg2, arg3, arg4, arg5] = arguments;
    let result: isize;
    // SAFETY: Register assignment follows the Linux aarch64 syscall ABI.
    unsafe {
        ::core::arch::asm!(
            "svc 0",
            in("x8") number,
            inlateout("x0") arg0 as isize => result,
            in("x1") arg1,
            in("x2") arg2,
            in("x3") arg3,
            in("x4") arg4,
            in("x5") arg5,
            options(nostack),
        );
    }
    result
}

/// Invokes one Linux system call with at most six word-sized arguments.
///
/// # Safety
///
/// The caller must uphold the memory and resource contract of `number` and
/// every supplied argument.
#[cfg(target_arch = "riscv64")]
pub(crate) unsafe fn call(number: usize, arguments: [usize; 6]) -> isize {
    let [arg0, arg1, arg2, arg3, arg4, arg5] = arguments;
    let result: isize;
    // SAFETY: Register assignment follows the Linux riscv64 syscall ABI.
    unsafe {
        ::core::arch::asm!(
            "ecall",
            in("a7") number,
            inlateout("a0") arg0 as isize => result,
            in("a1") arg1,
            in("a2") arg2,
            in("a3") arg3,
            in("a4") arg4,
            in("a5") arg5,
            options(nostack),
        );
    }
    result
}

#[inline]
pub(super) fn decode(result: isize) -> Result<usize> {
    if (-4_095..0).contains(&result) {
        Err(Error::from_kind(error_kind((-result) as usize)))
    } else {
        Ok(result as usize)
    }
}

const fn error_kind(errno: usize) -> ErrorKind {
    match errno {
        1 | 13 => ErrorKind::PermissionDenied,
        2 => ErrorKind::NotFound,
        4 => ErrorKind::Interrupted,
        7 => ErrorKind::ArgumentListTooLong,
        11 => ErrorKind::WouldBlock,
        12 => ErrorKind::OutOfMemory,
        17 => ErrorKind::AlreadyExists,
        20 => ErrorKind::NotADirectory,
        21 => ErrorKind::IsADirectory,
        22 => ErrorKind::InvalidInput,
        27 => ErrorKind::FileTooLarge,
        28 => ErrorKind::StorageFull,
        30 => ErrorKind::ReadOnlyFilesystem,
        32 => ErrorKind::BrokenPipe,
        36 => ErrorKind::InvalidFilename,
        38 => ErrorKind::Unsupported,
        122 => ErrorKind::QuotaExceeded,
        _ => ErrorKind::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_linux_errors_without_std() {
        assert_eq!(decode(7).unwrap(), 7);
        assert_eq!(decode(-4).unwrap_err().kind(), &ErrorKind::Interrupted);
        assert_eq!(
            decode(-13).unwrap_err().kind(),
            &ErrorKind::PermissionDenied
        );
        assert_eq!(decode(-4_096).unwrap(), (-4_096_isize) as usize);
    }
}
