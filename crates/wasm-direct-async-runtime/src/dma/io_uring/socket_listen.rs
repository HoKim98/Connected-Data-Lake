use std::{io, os::fd::RawFd};

use io_uring::{cqueue, opcode};

use crate::{dma::poll::DMAPoll, ops, poll_io_uring};

pub(super) const USE_ASYNC: bool = super::socket_bind_tcp::ALLOCATE_FILE_INDEX;

#[derive(Debug)]
pub(super) struct Context<'a> {
    ret: &'a mut Option<io::Result<()>>,
}

impl<'a> Context<'a> {
    pub(super) fn new(queue: &mut super::Queue, op: ops::opcode::SocketListen<'a>) -> Option<Self> {
        let ops::opcode::SocketListen { fd, backlog, ret } = op;

        if !USE_ASYNC && let Some(fd) = fd.try_as_raw_fd() {
            let () = block(fd, backlog, &mut *ret)?;

            // Store the return data
            let result = Ok(());
            *ret = Some(result);
            return None;
        }

        let ctx = Self { ret };
        let entry = pin_io_uring_fd!(|fd| opcode::Listen::new(fd, backlog)).build();
        queue.push(entry);
        Some(ctx)
    }

    pub(super) fn poll(&mut self, _: &mut super::Queue, entry: cqueue::Entry) -> DMAPoll {
        poll_io_uring!(self, &entry, 0);

        // Store the return data
        let result = Ok(());
        *self.ret = Some(result);

        DMAPoll::Ready
    }
}

pub(super) fn block<T>(fd: RawFd, backlog: i32, ret: &mut Option<io::Result<T>>) -> Option<()> {
    // SAFETY: Valid syscall
    let result = unsafe { ops::blocking::socket_listen(fd, backlog) };

    // Handle the output
    match result {
        Ok(()) => Some(()),
        Err(error) => {
            // Store the error.
            *ret = Some(Err(error));
            None
        }
    }
}
