use std::{ffi::c_char, io, os::fd::RawFd};

use crate::block_on;

/// # Safety
///
/// - The `fd` should be valid.
/// - The `pathname` should be valid.
/// - The `statxbuf` should be valid.
///
pub unsafe fn statx(
    dirfd: RawFd,
    pathname: *const c_char,
    flags: i32,
    mask: u32,
    statxbuf: *mut ::libc::statx,
) -> io::Result<()> {
    block_on!(statx == 0 {
        // SAFETY: Valid inputs and valid error handling
        unsafe { ::libc::statx(dirfd, pathname, flags, mask, statxbuf) }
    })
}
