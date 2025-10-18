use std::{
    ffi::{CString, c_char},
    io,
    os::fd::RawFd,
};

use io_uring::{cqueue, opcode, squeue, types};

use crate::{dma::poll::DMAPoll, fd, fs, ops, poll_io_uring};

pub(super) const USE_ASYNC: bool = super::statx::USE_ASYNC;

pub(super) const FLAGS: i32 = ::libc::O_NONBLOCK;

#[derive(Debug)]
pub(super) struct Context<'a> {
    #[allow(dead_code)]
    open_how: Box<fs::OpenHow>,
    #[allow(dead_code)]
    path: CString,
    ret: &'a mut Option<io::Result<fd::OwnedAnyFd>>,
}

impl<'a> Context<'a> {
    pub(super) fn new(queue: &mut super::Queue, op: ops::opcode::OpenFile<'a>) -> Option<Self> {
        let ops::opcode::OpenFile { path, options, ret } = op;

        let dirfd = ::libc::AT_FDCWD | ::libc::AT_SYMLINK_NOFOLLOW;
        let path = CString::new(path.as_os_str().as_encoded_bytes()).unwrap();

        // NOTE: `SOCK_CLOEXEC` is not supported for direct fd.
        let flags = options.into_flags() | FLAGS;

        if !USE_ASYNC {
            let pathname = path.as_ptr();
            let fd = block(dirfd, pathname, flags, &mut *ret)?;

            // Store the return data
            let result = Ok(fd);
            *ret = Some(result);
            return None;
        }

        let ctx = Self {
            open_how: Box::new(fs::OpenHow::new(flags)),
            path,
            ret,
        };
        let entry = {
            let dirfd = types::Fd(dirfd);
            let pathname = ctx.path.as_ptr();
            build_openat(dirfd, pathname, &ctx.open_how)
        };
        queue.push(entry);
        Some(ctx)
    }

    pub(super) fn poll(&mut self, _: &mut super::Queue, entry: cqueue::Entry) -> DMAPoll {
        let fd = poll_io_uring!(self, &entry);

        // Get the fd
        let fd = fd::OwnedAnyFd::IoUring(types::Fixed(fd as _));

        // Store the return data
        let result = Ok(fd);
        *self.ret = Some(result);

        DMAPoll::Ready
    }
}

pub(super) fn build_openat(
    dirfd: types::Fd,
    pathname: *const c_char,
    how: &fs::OpenHow,
) -> squeue::Entry {
    let file_index = types::DestinationSlot::auto_target();
    let flags = how.flags();

    if flags & ::libc::O_CREAT == ::libc::O_CREAT {
        let how = (how as *const fs::OpenHow).cast();
        opcode::OpenAt2::new(dirfd, pathname, how)
            .file_index(Some(file_index))
            .build()
    } else {
        opcode::OpenAt::new(dirfd, pathname)
            .file_index(Some(file_index))
            .flags(flags)
            .build()
    }
}

pub(super) fn block<T>(
    dirfd: RawFd,
    pathname: *const c_char,
    flags: i32,
    ret: &mut Option<io::Result<T>>,
) -> Option<fd::OwnedAnyFd> {
    // SAFETY: Valid syscall
    let result = unsafe { ops::blocking::openat(dirfd, pathname, flags) };

    // Handle the output
    match result {
        Ok(fd) => Some(fd),
        Err(error) => {
            // Store the error.
            *ret = Some(Err(error));
            None
        }
    }
}
