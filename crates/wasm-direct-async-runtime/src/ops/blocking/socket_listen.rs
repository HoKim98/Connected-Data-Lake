use std::{io, os::fd::RawFd};

use crate::block_on;

/// # Safety
///
/// - The `fd` should be valid.
///
pub unsafe fn socket_listen(socket: RawFd, backlog: i32) -> io::Result<()> {
    block_on!(socket_listen == 0 {
        unsafe { ::libc::listen(socket, backlog) }
    })
}
