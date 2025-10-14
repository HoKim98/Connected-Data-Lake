use std::{io, os::fd::RawFd};

pub fn set_nonblock(fd: RawFd, nonblock: bool) -> io::Result<()> {
    let flags = unsafe { ::libc::fcntl(fd, ::libc::F_GETFL) };
    if flags < 0 {
        let error = io::Error::last_os_error();
        return Err(error);
    }

    let patch = ::libc::O_NONBLOCK;
    let flags = if nonblock {
        flags | patch
    } else {
        flags & !patch
    };

    let ret = unsafe { ::libc::fcntl(fd, ::libc::F_SETFL, flags) };
    if ret == 0 {
        Ok(())
    } else {
        let error = io::Error::last_os_error();
        Err(error)
    }
}
