//! What the Linux kernel answers, and nothing that reads a row or a chip.
//!
//! This module calls the kernel: it opens, reads, writes and closes host
//! files, reads the monotonic clock, decodes the process arguments and ends
//! the process. Every number those calls are spelled with (the call numbers,
//! the flag words of an `mmap` or an `openat`, the protection bits a page
//! carries, the id of the monotonic clock, the permission bits a created file
//! is given) is read off the kernel's own headers and stands in
//! [`crate::consts`] under `sys::linux`, beside the numbers of the
//! instruction sets and apart from them.

pub(crate) mod executable;
pub mod syscall;
pub mod virtual_memory;

use alloc::{string::String, vec::Vec};
use core::{ffi::c_char, slice};

use wasm_direct_core::{
    error::{Error, ErrorKind},
    path::PathBuf,
    primitive::{Primitive, SignedPrimitive},
};

use crate::consts::sys::linux::{
    AT_FDCWD, CLOCK_MONOTONIC, NANOSECONDS_PER_SECOND, O_CLOEXEC, O_CREAT,
    O_RDONLY, O_TRUNC, O_WRONLY, UNREAD_MODE, WRITE_MODE,
};

/// A Linux host operation result.
pub type Result<T> = ::core::result::Result<T, Error>;

/// The Linux `struct timespec` written by `clock_gettime`.
#[repr(C)]
struct Timespec {
    seconds: i64,
    nanoseconds: i64,
}

/// Borrowed process arguments decoded from the Linux initial stack.
#[derive(Debug)]
pub struct Arguments<'a> {
    index: usize,
    pointers: &'a [*const c_char],
}

impl Iterator for Arguments<'_> {
    type Item = Result<String>;

    fn next(&mut self) -> Option<Self::Item> {
        let pointer = *self.pointers.get(self.index)?;
        self.index = self.index.saturating_add(1);
        if pointer.is_null() {
            return Some(Err(Error::from_kind(ErrorKind::InvalidData)));
        }
        // SAFETY: `arguments` requires every pointer to address a live,
        // NUL-terminated byte string for the lifetime of this iterator.
        let argument = unsafe { ::core::ffi::CStr::from_ptr(pointer) };
        Some(
            String::from_utf8(argument.to_bytes().to_vec()).map_err(Into::into),
        )
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.pointers.len().saturating_sub(self.index);
        (remaining, Some(remaining))
    }
}

impl ExactSizeIterator for Arguments<'_> {}

/// Decodes the process arguments placed on the initial Linux stack.
///
/// # Safety
///
/// `initial_stack` must be the live stack pointer supplied by the Linux ELF
/// process entry contract. Its first word must be `argc`, followed by exactly
/// that many live pointers to NUL-terminated argument strings. The stack and
/// strings must remain valid for the returned iterator's lifetime.
pub unsafe fn arguments<'a>(
    initial_stack: *const usize,
) -> Result<Arguments<'a>> {
    if initial_stack.is_null() {
        return Err(Error::from_kind(ErrorKind::InvalidInput));
    }
    // SAFETY: Guaranteed by the function contract.
    let count = unsafe { *initial_stack };
    if count > isize::MAX.to_unsigned() / size_of::<*const c_char>() {
        return Err(Error::from_kind(ErrorKind::ArgumentListTooLong));
    }
    // SAFETY: Guaranteed by the function contract and checked for an address
    // space length overflow above.
    let pointers = unsafe {
        slice::from_raw_parts(
            initial_stack.add(1).cast::<*const c_char>(),
            count,
        )
    };
    Ok(Arguments { index: 0, pointers })
}

/// Reads the monotonic Linux clock, in nanoseconds since an unspecified but
/// fixed origin.
///
/// This is the only wall-clock source the runtime publishes. It exists so a
/// measurement pass reports elapsed execution, and never a configured
/// constant, and it never names a calendar date.
pub fn monotonic_ns() -> Result<u64> {
    let mut time = Timespec {
        seconds: 0,
        nanoseconds: 0,
    };
    // SAFETY: `clock_gettime` writes exactly one live `Timespec` through the
    // supplied pointer and reads no other memory.
    let result = unsafe {
        syscall::call(
            syscall::CLOCK_GET_TIME,
            [
                CLOCK_MONOTONIC,
                ::core::ptr::from_mut(&mut time).addr(),
                0,
                0,
                0,
                0,
            ],
        )
    };
    syscall::decode(result)?;
    let seconds = u64::try_from(time.seconds)
        .map_err(|_| Error::from_kind(ErrorKind::InvalidData))?;
    let nanoseconds = u64::try_from(time.nanoseconds)
        .map_err(|_| Error::from_kind(ErrorKind::InvalidData))?;
    seconds
        .checked_mul(NANOSECONDS_PER_SECOND)
        .and_then(|seconds| seconds.checked_add(nanoseconds))
        .ok_or_else(|| Error::from_kind(ErrorKind::InvalidData))
}

/// Reads the complete contents of a Linux host file.
#[::wasm_direct_core::tracing::instrument(
    name = "read_file",
    level = Level::INFO,
    fields(path),
    err(Display)
)]
pub fn read(path: &str) -> Result<Vec<u8>> {
    let descriptor = Descriptor::open(Opening {
        path,
        flags: O_RDONLY | O_CLOEXEC,
        mode: None,
    })?;
    let mut output = Vec::new();
    let mut buffer = [0_u8; 8_192];
    loop {
        let length = loop {
            // SAFETY: `buffer` is writable for its full length and the owned
            // descriptor remains live throughout the call.
            let result = unsafe {
                syscall::call(
                    syscall::READ,
                    [
                        descriptor.raw,
                        buffer.as_mut_ptr().addr(),
                        buffer.len(),
                        0,
                        0,
                        0,
                    ],
                )
            };
            match syscall::decode(result) {
                Err(error) if error.kind() == &ErrorKind::Interrupted => {}
                result => break result?,
            }
        };
        if length == 0 {
            break;
        }
        let bytes = buffer
            .get(..length)
            .ok_or_else(|| Error::from_kind(ErrorKind::InvalidData))?;
        output.extend_from_slice(bytes);
    }
    Ok(output)
}

/// Reads a complete UTF-8 Linux host file.
#[inline]
pub fn read_to_string(path: &str) -> Result<String> {
    String::from_utf8(read(path)?).map_err(Into::into)
}

/// Replaces a Linux host file with `bytes`.
#[::wasm_direct_core::tracing::instrument(
    name = "write_file",
    level = Level::INFO,
    fields(path),
    err(Display)
)]
pub fn write(path: &str, bytes: &[u8]) -> Result<()> {
    let descriptor = Descriptor::open(Opening {
        path,
        flags: O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
        mode: Some(WRITE_MODE),
    })?;
    write_descriptor(descriptor.raw, bytes)
}

/// Writes every byte to standard output.
#[inline]
pub fn write_stdout(bytes: &[u8]) -> Result<()> {
    write_descriptor(1, bytes)
}

/// Writes every byte to standard error.
#[inline]
pub fn write_stderr(bytes: &[u8]) -> Result<()> {
    write_descriptor(2, bytes)
}

/// Terminates every thread in the current Linux process.
///
/// A successful `exit_group` never returns, so every answer this reads is the
/// kernel keeping the process alive. Each such answer is recorded and the
/// call made again, so the function ends the process or keeps asking.
pub fn exit(status: i32) -> ! {
    let argument = status.to_unsigned().to_usize_or_max();
    loop {
        // SAFETY: `exit_group` reads no pointer argument and accepts every
        // low eight-bit process status.
        let answer = unsafe {
            syscall::call(syscall::EXIT_GROUP, [argument, 0, 0, 0, 0, 0])
        };
        ::wasm_direct_core::tracing::error!(
            answer,
            "the kernel keeps this process running",
        );
    }
}

/// One path, and the two words `openat` reads it under.
///
/// `flags` and `mode` are both `usize` and sat side by side in a positional
/// list, so a call that handed them over in the other order opened the path
/// with the permission bits as its flags and the flag word as its mode, and
/// nothing in the language could notice. Named fields are what stop that: a
/// call that swaps two lines of this is the same call.
struct Opening<'path> {
    /// The path to open, resolved against the current directory.
    path: &'path str,

    /// The flag word the open is spelled with.
    flags: usize,

    /// The permission bits a file this open creates is given, and [`None`]
    /// when the flags create no file.
    ///
    /// An [`Option`] and not a zero, because the kernel reads this word only
    /// when `O_CREAT` is set: for every other open the field is genuinely
    /// absent, and a zero written at the call site would say "permit nobody"
    /// where the truth is "nobody asked".
    mode: Option<usize>,
}

struct Descriptor {
    raw: usize,
}

impl Descriptor {
    fn open(opening: Opening<'_>) -> Result<Self> {
        let Opening { path, flags, mode } = opening;
        let mode = match mode {
            Some(bits) => bits,
            None => UNREAD_MODE,
        };
        let path = PathBuf::try_from(path)?;
        // SAFETY: `path` owns a NUL-terminated string for the complete call.
        let result = unsafe {
            syscall::call(
                syscall::OPEN_AT,
                [AT_FDCWD, path.as_ptr().addr(), flags, mode, 0, 0],
            )
        };
        Ok(Self {
            raw: syscall::decode(result)?,
        })
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: `raw` is owned by this descriptor and is closed once here.
        let _closed =
            unsafe { syscall::call(syscall::CLOSE, [self.raw, 0, 0, 0, 0, 0]) };
    }
}

fn write_descriptor(descriptor: usize, mut bytes: &[u8]) -> Result<()> {
    while !bytes.is_empty() {
        let length = loop {
            // SAFETY: `bytes` is readable for its full length and `descriptor`
            // is either caller-owned or live for this operation.
            let result = unsafe {
                syscall::call(
                    syscall::WRITE,
                    [descriptor, bytes.as_ptr().addr(), bytes.len(), 0, 0, 0],
                )
            };
            match syscall::decode(result) {
                Err(error) if error.kind() == &ErrorKind::Interrupted => {}
                result => break result?,
            }
        };
        if length == 0 {
            return Err(Error::from_kind(ErrorKind::WriteZero));
        }
        bytes = bytes
            .get(length..)
            .ok_or_else(|| Error::from_kind(ErrorKind::InvalidData))?;
    }
    Ok(())
}
