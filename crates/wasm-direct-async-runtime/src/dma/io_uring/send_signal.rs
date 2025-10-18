use std::io;

use io_uring::{cqueue, opcode};

use crate::{dma::poll::DMAPoll, ops, pin_io_uring_fd, poll_io_uring};

#[derive(Debug)]
pub(super) struct Context<'a, T, const IOPRIO: u16> {
    #[allow(dead_code)]
    output: Box<T>,
    ret: &'a mut Option<io::Result<()>>,
}

impl<'a, T, const IOPRIO: u16> Context<'a, T, IOPRIO>
where
    T: Send + Unpin + 'static,
{
    pub(super) fn new(
        queue: &mut super::Queue,
        op: ops::opcode::SendSignal<'a, T, IOPRIO>,
    ) -> Option<Self> {
        let ops::opcode::SendSignal { tx, output, ret } = op;
        let count = size_of::<T>();

        let ctx = Self {
            output: Box::new(output),
            ret,
        };

        let fd = tx;
        let buf = Box::as_ptr(&ctx.output).cast();
        let len = count as u32;

        let entry = pin_io_uring_fd!(|fd| opcode::Write::new(fd, buf, len))
            .ioprio(IOPRIO)
            .build();
        queue.push(entry);
        Some(ctx)
    }

    pub(super) fn poll(&mut self, entry: cqueue::Entry) -> DMAPoll {
        poll_io_uring!(self, &entry, size_of::<T>() as _);

        // Store the return data
        let result = Ok(());
        *self.ret = Some(result);

        DMAPoll::Ready
    }
}
