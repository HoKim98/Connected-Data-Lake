//! What the Linux kernel answers, and nothing that reads a row or a chip.
//!
//! Every number below is read off the kernel's own headers: the call numbers,
//! the flag words an `mmap` or an `openat` is spelled with, the protection
//! bits a page carries, the id of the clock a monotonic reading is taken
//! from, the permission bits a created file is given. None of them is a fact
//! about the processor and none is a fact about a registry row, which is what
//! keeps them out of [`crate::arch`] and out of [`crate::consts`].
//!
//! # Why the call numbers are here and not in [`crate::arch`]
//!
//! Linux numbers its calls per architecture, so a reader could take the
//! numbering for the processor's own fact. It is not. The *table* is the
//! kernel's — it exists because Linux exists, it changes when Linux changes
//! it, and a different system on the same processor has none of these
//! numbers. The architecture only selects which row of that table is meant,
//! which is why the selection is a `cfg_select!` **inside** this module
//! rather than a module beside it.
//!
//! # Why `cfg_select!` and no pair of `#[cfg]`
//!
//! Two independent gates can both be false and leave a constant undefined,
//! and the failure then lands at whatever tries to use it. A selection names
//! every arm in one place and its wildcard refuses a target this crate
//! carries no table for.

extern crate alloc;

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

cfg_select! {
    target_arch = "x86_64" => {
        /// The `clock_gettime` system call number.
        pub const CLOCK_GET_TIME: usize = 228;

        /// The `close` system call number.
        pub const CLOSE: usize = 3;

        /// The `exit_group` system call number.
        ///
        /// `exit_group` and no `exit`, because the whole process goes rather
        /// than the calling thread alone.
        pub const EXIT_GROUP: usize = 231;

        /// The `openat` system call number.
        ///
        /// `openat` and no `open`, because the generic numbering the other
        /// architectures use carries no `open`; passing [`AT_FDCWD`] as the
        /// directory gives it the same meaning.
        pub const OPEN_AT: usize = 257;

        /// The `read` system call number.
        ///
        /// Zero, because `read` is the first entry of the x86-64 table.
        pub const READ: usize = 0;

        /// The `write` system call number.
        pub const WRITE: usize = 1;
    },
    any(target_arch = "aarch64", target_arch = "riscv64") => {
        /// The `clock_gettime` system call number.
        ///
        /// Both architectures use the generic `asm-generic/unistd.h`
        /// numbering, so they share one value where x86-64 takes its own.
        pub const CLOCK_GET_TIME: usize = 113;

        /// The `close` system call number.
        pub const CLOSE: usize = 57;

        /// The `exit_group` system call number.
        pub const EXIT_GROUP: usize = 94;

        /// The `openat` system call number.
        pub const OPEN_AT: usize = 56;

        /// The `read` system call number.
        pub const READ: usize = 63;

        /// The `write` system call number.
        pub const WRITE: usize = 64;
    },
    target_arch = "arm" => {
        pub const CLOCK_GET_TIME: usize = 403;
        pub const CLOSE: usize = 6;
        pub const EXIT_GROUP: usize = 248;
        pub const OPEN_AT: usize = 322;
        pub const READ: usize = 3;
        pub const WRITE: usize = 4;
    },
    _ => {
        ::core::compile_error!(
            "this crate carries no system call table for this target"
        );
    }
}

/// The directory descriptor that means "resolve relative to the current
/// directory".
///
/// Linux spells it as the negative sentinel -100 in a signed descriptor
/// field, so it is written as a negative `isize` reinterpreted rather than
/// as the large unsigned number it becomes. Passing it to [`OPEN_AT`] is
/// what makes `openat` behave as `open`, which is the only way to open a
/// path on the architectures whose table has no `open`.
pub(crate) const AT_FDCWD: usize = (-100_isize).to_unsigned();

/// The Linux clock id for the monotonic clock.
///
/// Monotonic and not `CLOCK_REALTIME`, because what this lane measures is
/// elapsed time and a realtime clock can be stepped backwards by an
/// administrator or by NTP. One is the kernel's own value for it.
pub(crate) const CLOCK_MONOTONIC: usize = 1;

/// The `mmap` flag for a mapping backed by no file.
///
/// Every extent this crate reserves is anonymous: the guest's address space
/// is zero-filled memory, never a view of a file, so no descriptor is ever
/// passed to `mmap`. The value is the kernel's, and it is x86-64's rather
/// than the generic one, which is why it is spelled here as a literal from
/// the kernel table.
pub(crate) const MAP_ANONYMOUS: usize = 0x20;

/// The `mmap` flag that demands the requested address and fails if it is
/// taken.
///
/// Plain `MAP_FIXED` would silently unmap whatever holds the address, which
/// would let a reservation destroy live memory; this flag fails instead.
/// That failure is what makes reserving the guest's fixed address space safe
/// to attempt at all.
pub(crate) const MAP_FIXED_NOREPLACE: usize = 0x10_0000;

/// The `mmap` flag that declines to reserve swap for the mapping.
///
/// The guest address space is reserved whole and only a fraction of it is
/// ever touched, so committing backing store for all of it up front would
/// fail on any host with a strict overcommit policy. This asks the kernel for
/// address space rather than for memory.
pub(crate) const MAP_NORESERVE: usize = 0x4000;

/// The `mmap` flag for a copy-on-write mapping visible to this process alone.
///
/// Guest memory is never shared with another process, so the mapping is
/// private; the alternative would publish the guest's address space to
/// anything that mapped the same object.
pub(crate) const MAP_PRIVATE: usize = 0x02;

/// The nanoseconds in one second.
///
/// `clock_gettime` answers a `timespec` of separate seconds and nanoseconds,
/// and this lane reports one nanosecond count, so the two fields are folded
/// with this factor. It is named rather than written inline because the same
/// factor has to be used by every conversion in the lane and a mistyped zero
/// would be invisible.
pub(crate) const NANOSECONDS_PER_SECOND: u64 = 1_000_000_000;

/// The `openat` flag that closes the descriptor across an `exec`.
///
/// Set on every descriptor this lane opens, so a descriptor cannot leak into
/// a child process that is never meant to have it. Written in octal because
/// the kernel's own header does, which keeps it comparable to that header by
/// eye.
pub(crate) const O_CLOEXEC: usize = 0o2_000_000;

/// The `openat` flag that creates the file if it does not exist.
///
/// Paired with [`WRITE_MODE`], which supplies the permissions a newly created
/// file is given.
pub(crate) const O_CREAT: usize = 0o100;

/// The `openat` access mode for reading only.
///
/// Zero, because the access mode occupies the low two bits of the flag word
/// and read-only is the absence of both. It is named rather than left as a
/// bare zero so an open's intent is legible at the call site.
pub(crate) const O_RDONLY: usize = 0;

/// The `openat` flag that truncates an existing file to zero length.
///
/// Used with [`O_WRONLY`] so that writing a path replaces its contents rather
/// than overwriting a prefix of them and leaving an older tail behind.
pub(crate) const O_TRUNC: usize = 0o1_000;

/// The `openat` access mode for writing only.
///
/// One, the second of the two low bits of the flag word.
pub(crate) const O_WRONLY: usize = 1;

/// The `mmap` protection bit that permits instruction fetch.
///
/// Four, the third of the protection bits. Only the lane that generates host
/// instructions maps anything with it, and it is compiled unconditionally
/// because `DESIGN.md` leaves the one `cfg` branch to the facade: what a
/// crate carries is its own statement, and when it is linked in is the
/// facade's.
pub(crate) const PROT_EXEC: usize = 0x04;

/// The `mmap` protection word that permits nothing.
///
/// Zero, and it is the protection the guest's address space is first reserved
/// with: the whole extent is claimed unreadable and unwritable, and only the
/// part the guest actually owns is then made accessible. Reserving
/// inaccessible first is what makes an out-of-range guest address fault
/// rather than land on some other mapping.
pub(crate) const PROT_NONE: usize = 0x00;

/// The `mmap` protection bit that permits reading.
pub(crate) const PROT_READ: usize = 0x01;

/// The `mmap` protection bit that permits writing.
///
/// Withheld from the extent the guest marked non-writable, which is how the
/// guest's non-writable data is enforced by the hardware rather than by a
/// test in the compiled lane.
pub(crate) const PROT_WRITE: usize = 0x02;

/// The permission bits a file created by this lane is given.
///
/// Octal 666 is read and write for everyone, which the process umask then
/// narrows; it is the mode a plain `creat` uses, so a file this lane creates
/// is indistinguishable from one any other tool created. No execute bit is
/// offered, because nothing this lane writes is a program.
pub(crate) const WRITE_MODE: usize = 0o666;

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
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "read_file",
    level = tracing::Level::INFO,
    skip(),
    err(Display),
))]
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
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "write_file",
    level = tracing::Level::INFO,
    skip(bytes),
    err(Display),
))]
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
/// A successful `exit_group` never returns, so every answer this reads is a
/// refusal. It used to be dropped and followed by `unreachable_unchecked`,
/// which is undefined behaviour for exactly the case the drop said could not
/// happen: a kernel that refuses to end the process left this function
/// running into whatever followed it. The refusal is read, said, and asked
/// again instead.
pub fn exit(status: i32) -> ! {
    let argument = status.to_unsigned().to_usize_or_max();
    loop {
        // SAFETY: `exit_group` reads no pointer argument and accepts every
        // low eight-bit process status.
        let _refused = unsafe {
            syscall::call(syscall::EXIT_GROUP, [argument, 0, 0, 0, 0, 0])
        };
        #[cfg(feature = "tracing")]
        ::tracing::error!(
            refused = _refused,
            "the kernel refused to end this process",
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

/// The mode word an open that creates no file hands the kernel.
///
/// `openat` reads its fourth argument only when `O_CREAT` is set, so an open
/// that creates nothing passes a word the kernel never looks at. It is named
/// once here so no call site writes a bare zero for a field its own flags
/// have already made meaningless.
const UNREAD_MODE: usize = 0;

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

#[cfg(test)]
mod tests {
    extern crate std;

    use alloc::ffi::CString;
    use std::{fs, process};

    use super::*;

    #[test]
    fn decodes_the_linux_initial_argument_vector() {
        let first = CString::new("polytime").unwrap();
        let second = CString::new("--version").unwrap();
        let stack = [2, first.as_ptr().addr(), second.as_ptr().addr()];
        // SAFETY: `stack`, `first`, and `second` remain live through
        // collection.
        let arguments = unsafe { arguments(stack.as_ptr()) }
            .unwrap()
            .collect::<Result<Vec<_>>>()
            .unwrap();
        assert_eq!(arguments, ["polytime", "--version"]);
    }

    #[test]
    fn rejects_invalid_initial_argument_vectors() {
        // SAFETY: A null pointer is deliberately supplied to exercise the
        // precondition check without dereferencing it.
        assert_eq!(
            unsafe { arguments(::core::ptr::null()) }
                .unwrap_err()
                .kind(),
            &ErrorKind::InvalidInput
        );

        let invalid = CString::new([0xff]).unwrap();
        let stack = [1, invalid.as_ptr().addr()];
        // SAFETY: `stack` and `invalid` remain live while the one argument is
        // decoded.
        let error = unsafe { arguments(stack.as_ptr()) }
            .unwrap()
            .next()
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), &ErrorKind::InvalidData);
    }

    #[test]
    fn reads_replaces_and_truncates_a_host_file() {
        let path = ::alloc::format!("/tmp/polytime-linux-io-{}", process::id());
        write(&path, b"long contents").unwrap();
        assert_eq!(read(&path).unwrap(), b"long contents");
        write(&path, b"short").unwrap();
        assert_eq!(read_to_string(&path).unwrap(), "short");
        fs::remove_file(path).unwrap();
    }
}
