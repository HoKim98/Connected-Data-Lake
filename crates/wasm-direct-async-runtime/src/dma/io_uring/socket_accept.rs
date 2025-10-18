use std::{io, os::fd::FromRawFd, ptr};

use io_uring::{cqueue, opcode, types};

use crate::{dma::poll::DMAPoll, fd, ops, poll_io_uring};

pub(super) const ALLOCATE_FILE_INDEX: bool = false;

#[derive(Debug)]
pub(super) struct Context<'a> {
    ret: &'a mut Option<io::Result<fd::OwnedAnyFd>>,
}

impl<'a> Context<'a> {
    pub(super) fn new(queue: &mut super::Queue, op: ops::opcode::SocketAccept<'a>) -> Option<Self> {
        let ops::opcode::SocketAccept { fd, ret } = op;

        // NOTE: `SOCK_CLOEXEC` is not supported for direct fd.
        let mut flags = ::libc::SOCK_NONBLOCK;
        if !ALLOCATE_FILE_INDEX {
            flags |= ::libc::SOCK_CLOEXEC;
        }

        let ctx = Self { ret };
        let entry = {
            let addr = ptr::null_mut();
            let addrlen = ptr::null_mut();
            let file_index = if ALLOCATE_FILE_INDEX {
                Some(types::DestinationSlot::auto_target())
            } else {
                None
            };
            pin_io_uring_fd!(|fd| opcode::Accept::new(fd, addr, addrlen))
                .file_index(file_index)
                .flags(flags)
                .build()
        };
        queue.push(entry);
        Some(ctx)
    }

    pub(super) fn poll(&mut self, _: &mut super::Queue, entry: cqueue::Entry) -> DMAPoll {
        let fd = poll_io_uring!(self, &entry);

        // Get the fd
        let fd = if ALLOCATE_FILE_INDEX {
            fd::OwnedAnyFd::IoUring(types::Fixed(fd as _))
        } else {
            // SAFETY: The socket is open.
            unsafe { FromRawFd::from_raw_fd(fd) }
        };

        // Store the return data
        let result = Ok(fd);
        *self.ret = Some(result);

        DMAPoll::Ready
    }
}
