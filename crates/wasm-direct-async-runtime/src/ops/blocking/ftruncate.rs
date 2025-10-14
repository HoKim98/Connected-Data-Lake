use std::{io, os::fd::RawFd};

use crate::block_on;

/// # Safety
///
/// - The `fd` should be valid.
///
pub unsafe fn ftruncate(fd: RawFd, len: u64) -> io::Result<()> {
    block_on!(ftruncate == 0 {
        unsafe { ::libc::ftruncate(fd, len as _) }
    })
}
