use std::{io, net, os::fd::RawFd};

use crate::block_on;

/// # Safety
///
/// - The `fd` should be valid.
///
pub unsafe fn socket_shutdown(fd: RawFd, how: net::Shutdown) -> io::Result<()> {
    let how = match how {
        net::Shutdown::Write => ::libc::SHUT_WR,
        net::Shutdown::Read => ::libc::SHUT_RD,
        net::Shutdown::Both => ::libc::SHUT_RDWR,
    };

    block_on!(socket_shutdown == 0 {
        // SAFETY: Valid inputs and valid error handling
        unsafe { ::libc::shutdown(fd, how) }
    })
}
