use std::{
    ffi::c_char,
    io,
    os::fd::{FromRawFd, RawFd},
};

use crate::{block_on, fd, fs};

/// # Safety
///
/// - The `fd` should be valid.
/// - The `pathname` should be valid.
///
pub unsafe fn openat(
    dirfd: RawFd,
    pathname: *const c_char,
    flags: i32,
) -> io::Result<fd::OwnedAnyFd> {
    let flags = flags | ::libc::O_CLOEXEC;
    let how = fs::OpenHow::new(flags);
    let size = size_of::<fs::OpenHow>();

    let fd = if flags & ::libc::O_CREAT == ::libc::O_CREAT {
        block_on!(openat2 {
            unsafe { ::libc::syscall(::libc::SYS_openat2, dirfd, pathname, &how, size) }
        })? as _
    } else {
        block_on!(openat {
            unsafe { ::libc::openat(dirfd, pathname, flags) }
        })?
    };

    // Store the return data
    // SAFETY: The socket is open.
    let fd = unsafe { FromRawFd::from_raw_fd(fd) };
    Ok(fd)
}
