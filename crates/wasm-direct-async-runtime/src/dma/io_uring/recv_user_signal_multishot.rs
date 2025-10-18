use io_uring::cqueue;

use crate::{
    boxed::DynBox,
    dma::{io_uring::BufRingItem, poll::DMAPoll},
    ops,
};

const IOPRIO: u16 = 0;

impl BufRingItem for DynBox {}

#[derive(Debug)]
pub(super) struct Context<'a>(super::recv_signal_multishot::Context<'a, DynBox, IOPRIO>);

impl<'a> Context<'a> {
    pub(super) fn new(
        queue: &mut super::Queue,
        op: ops::opcode::RecvUserSignalMultishot<'a>,
    ) -> Option<Self> {
        let ops::opcode::RecvUserSignalMultishot { capacity, rx, ret } = op;
        let op = ops::opcode::RecvSignalMultishot {
            capacity: Some(capacity),
            rx,
            ret,
        };
        let ctx = super::recv_signal_multishot::Context::new(queue, op)?;
        Some(Self(ctx))
    }

    #[inline]
    pub(super) fn poll(&mut self, queue: &mut super::Queue, entry: cqueue::Entry) -> DMAPoll {
        self.0.poll(queue, entry)
    }
}
