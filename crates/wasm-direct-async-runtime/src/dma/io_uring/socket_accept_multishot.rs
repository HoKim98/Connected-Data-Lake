use std::os::fd::FromRawFd;

use io_uring::{cqueue, opcode, types};

use crate::{dma::poll::DMAPoll, fd, ops};

pub(super) const ALLOCATE_FILE_INDEX: bool = super::socket_accept::ALLOCATE_FILE_INDEX;

#[derive(Debug)]
pub(super) struct Context<'a> {
    ret: &'a mut ops::TypedStream<fd::OwnedAnyFd>,
}

impl<'a> Context<'a> {
    pub(super) fn new(
        queue: &mut super::Queue,
        op: ops::opcode::SocketAcceptMultishot<'a>,
    ) -> Option<Self> {
        let ops::opcode::SocketAcceptMultishot { fd, ret } = op;

        // NOTE: `SOCK_CLOEXEC` is not supported for direct fd.
        let mut flags = ::libc::SOCK_NONBLOCK;
        if !ALLOCATE_FILE_INDEX {
            flags |= ::libc::SOCK_CLOEXEC;
        }

        let ctx = Self { ret };
        let entry = pin_io_uring_fd!(|fd| opcode::AcceptMulti::new(fd))
            .allocate_file_index(ALLOCATE_FILE_INDEX)
            .flags(flags)
            .build();
        queue.push(entry);
        Some(ctx)
    }

    pub(super) fn poll(&mut self, _: &mut super::Queue, entry: cqueue::Entry) -> DMAPoll {
        let fd = {
            let ret = entry.result();
            if ret < 0 {
                // Store the error.
                let result = Err(::std::io::Error::from_raw_os_error(-ret));
                self.ret.push_back(Some(result));
                self.ret.push_back(None); // EOF

                // Complete operation.
                return DMAPoll::Ready;
            }
            ret
        };

        // Get the fd
        let fd = if ALLOCATE_FILE_INDEX {
            fd::OwnedAnyFd::IoUring(types::Fixed(fd as _))
        } else {
            // SAFETY: The socket is open.
            unsafe { FromRawFd::from_raw_fd(fd) }
        };

        // Store the return data
        let result = Ok(fd);
        self.ret.push_back(Some(result));

        DMAPoll::Yield
    }
}
