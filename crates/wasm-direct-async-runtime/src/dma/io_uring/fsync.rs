use std::io;

use io_uring::{cqueue, opcode};

use crate::{dma::poll::DMAPoll, ops, poll_io_uring};

#[derive(Debug)]
pub(super) struct Context<'a> {
    ret: &'a mut Option<io::Result<()>>,
}

impl<'a> Context<'a> {
    pub(super) fn new(queue: &mut super::Queue, op: ops::opcode::Fsync<'a>) -> Option<Self> {
        let ops::opcode::Fsync { fd, ret } = op;

        let ctx = Self { ret };
        let entry = pin_io_uring_fd!(|fd| opcode::Fsync::new(fd)).build();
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
