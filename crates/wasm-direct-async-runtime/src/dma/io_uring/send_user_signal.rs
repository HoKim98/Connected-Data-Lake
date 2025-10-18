use io_uring::cqueue;

use crate::{boxed::DynBox, dma::poll::DMAPoll, ops};

const IOPRIO: u16 = 0;

#[derive(Debug)]
pub(super) struct Context<'a>(super::send_signal::Context<'a, DynBox, IOPRIO>);

impl<'a> Context<'a> {
    #[inline]
    pub(super) fn new(
        queue: &mut super::Queue,
        op: ops::opcode::SendUserSignal<'a>,
    ) -> Option<Self> {
        let ops::opcode::SendUserSignal { tx, output, ret } = op;
        let op = ops::opcode::SendSignal { tx, output, ret };
        let ctx = super::send_signal::Context::new(queue, op)?;
        Some(Self(ctx))
    }

    #[inline]
    pub(super) fn poll(&mut self, _: &mut super::Queue, entry: cqueue::Entry) -> DMAPoll {
        self.0.poll(entry)
    }
}
