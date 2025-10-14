use std::{io, os::fd::RawFd};

use crate::block_on;

/// # Safety
///
/// - The `fd` should be valid.
///
pub unsafe fn close(fd: RawFd) -> io::Result<()> {
    block_on!(close == 0 {
        unsafe { ::libc::close(fd) }
    })
}
