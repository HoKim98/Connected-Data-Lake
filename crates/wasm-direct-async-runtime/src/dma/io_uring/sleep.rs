use io_uring::{cqueue, opcode, types};

use crate::{dma::poll::DMAPoll, ops};

#[derive(Debug)]
pub(super) struct Context<'a> {
    #[allow(dead_code)]
    timespec: Box<types::Timespec>,
    ret: &'a mut Option<()>,
}

impl<'a> Context<'a> {
    pub(super) fn new(queue: &mut super::Queue, op: ops::opcode::Sleep<'a>) -> Option<Self> {
        let ops::opcode::Sleep { timeout, ret } = op;
        let timespec = Box::new(types::Timespec::from(timeout));

        let ctx = Self { timespec, ret };
        let entry = opcode::Timeout::new(Box::as_ptr(&ctx.timespec)).build();
        queue.push(entry);
        Some(ctx)
    }

    pub(super) fn poll(&mut self, _: &mut super::Queue, entry: cqueue::Entry) -> DMAPoll {
        let ret = entry.result();
        debug_assert_eq!(ret, -::libc::ETIME); // IORING_TIMEOUT_ETIME_SUCCESS

        // Store the return data
        let result = ();
        *self.ret = Some(result);

        DMAPoll::Ready
    }
}
