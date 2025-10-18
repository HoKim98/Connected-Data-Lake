use std::{io, net, os::fd::RawFd};

use io_uring::{cqueue, opcode};

use crate::{dma::poll::DMAPoll, ops, poll_io_uring};

pub(super) const USE_ASYNC: bool = super::close::USE_ASYNC;

#[derive(Debug)]
pub(super) struct Context<'a> {
    ret: &'a mut Option<io::Result<()>>,
}

impl<'a> Context<'a> {
    pub(super) fn new(
        queue: &mut super::Queue,
        op: ops::opcode::SocketShutdown<'a>,
    ) -> Option<Self> {
        let ops::opcode::SocketShutdown { fd, how, ret } = op;

        if !USE_ASYNC && let Some(fd) = fd.try_as_raw_fd() {
            // Close the fd
            let () = block(fd, how, &mut *ret)?;

            // Store the return data
            let result = Ok(());
            *ret = Some(result);
            return None;
        }

        let how = match how {
            net::Shutdown::Write => ::libc::SHUT_WR,
            net::Shutdown::Read => ::libc::SHUT_RD,
            net::Shutdown::Both => ::libc::SHUT_RDWR,
        };

        let ctx = Self { ret };
        let entry = pin_io_uring_fd!(|fd| opcode::Shutdown::new(fd, how)).build();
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

fn block<T>(fd: RawFd, how: net::Shutdown, ret: &mut Option<io::Result<T>>) -> Option<()> {
    // SAFETY: Valid syscall
    let result = unsafe { ops::blocking::socket_shutdown(fd, how) };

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
