use wasm_direct_core::{
    error::{Error, ErrorKind},
    primitive::{SignedPrimitive, UnsignedPrimitive},
};

use crate::sys::linux::Result;

pub(crate) use crate::consts::sys::linux::syscall::*;

cfg_select! {
    target_arch = "aarch64" => {
        /// Invokes one Linux system call with at most six word-sized
        /// arguments.
        ///
        /// # Safety
        ///
        /// The caller must uphold the memory and resource terms of
        /// `number` and every supplied argument.
        pub(crate) unsafe fn call(
            number: usize,
            arguments: [usize; 6],
        ) -> isize {
            let [arg0, arg1, arg2, arg3, arg4, arg5] = arguments;
            let result: isize;
            // SAFETY: Register assignment follows the Linux aarch64 syscall
            // ABI.
            unsafe {
                ::core::arch::asm!(
                    "svc 0",
                    in("x8") number,
                    inlateout("x0") arg0.to_signed() => result,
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
    }
    target_arch = "arm" => {
        /// Invokes one Linux system call with at most six word-sized
        /// arguments.
        ///
        /// # Safety
        ///
        /// The caller must uphold the memory and resource terms of
        /// `number` and every supplied argument.
        pub(crate) unsafe fn call(
            number: usize,
            arguments: [usize; 6],
        ) -> isize {
            use ::wasm_direct_core::primitive::Primitive;

            let [arg0, arg1, arg2, arg3, arg4, arg5] = arguments;
            let number =
                ::libc::c_long::try_from(number).unwrap_or(::libc::c_long::MAX);
            // SAFETY: the caller upholds the terms of `number` and every
            // argument.
            let result = unsafe {
                ::libc::syscall(number, arg0, arg1, arg2, arg3, arg4, arg5)
            };
            if result == -1 {
                // SAFETY: `__errno_location` answers this thread's live
                // `errno` slot.
                let errno = unsafe { *::libc::__errno_location() };
                errno.wrapping_neg().to_isize_or_max()
            } else {
                result.to_isize_or_max()
            }
        }
    }
    target_arch = "riscv64" => {
        /// Invokes one Linux system call with at most six word-sized
        /// arguments.
        ///
        /// # Safety
        ///
        /// The caller must uphold the memory and resource terms of
        /// `number` and every supplied argument.
        pub(crate) unsafe fn call(
            number: usize,
            arguments: [usize; 6],
        ) -> isize {
            let [arg0, arg1, arg2, arg3, arg4, arg5] = arguments;
            let result: isize;
            // SAFETY: Register assignment follows the Linux riscv64 syscall
            // ABI.
            unsafe {
                ::core::arch::asm!(
                    "ecall",
                    in("a7") number,
                    inlateout("a0") arg0.to_signed() => result,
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
    }
    target_arch = "x86_64" => {
        /// Invokes one Linux system call with at most six word-sized
        /// arguments.
        ///
        /// # Safety
        ///
        /// The caller must uphold the memory and resource terms of
        /// `number` and every supplied argument.
        pub(crate) unsafe fn call(
            number: usize,
            arguments: [usize; 6],
        ) -> isize {
            let [arg0, arg1, arg2, arg3, arg4, arg5] = arguments;
            let result: isize;
            // SAFETY: Register assignment follows the Linux x86_64 syscall
            // ABI.
            unsafe {
                ::core::arch::asm!(
                    "syscall",
                    inlateout("rax") number.to_signed() => result,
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
    }
}

/// Reads one raw system call answer as the value it returned, or as the error
/// its negated `errno` names.
#[inline]
pub(crate) fn decode(result: isize) -> Result<usize> {
    if (-4_095..0).contains(&result) {
        Err(Error::from_kind(error_kind(result.unsigned_abs())))
    } else {
        Ok(result.to_unsigned())
    }
}

/// Names the error kind one Linux `errno` stands for.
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
