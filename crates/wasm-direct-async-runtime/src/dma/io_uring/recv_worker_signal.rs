use io_uring::cqueue;

use crate::{
    dma::io_uring::{BufRingItem, DMAPoll},
    ops,
    signal::WorkerSignal,
};

const IOPRIO: u16 = 0;

impl BufRingItem for WorkerSignal {}

#[derive(Debug)]
pub(super) struct Context<'a>(super::recv_signal::Context<'a, WorkerSignal, IOPRIO>);

impl<'a> Context<'a> {
    pub(super) fn new(
        queue: &mut super::Queue,
        op: ops::opcode::RecvWorkerSignal<'a>,
    ) -> Option<Self> {
        let ops::opcode::RecvWorkerSignal { rx, ret } = op;
        let op = ops::opcode::RecvSignal { rx, ret };
        let ctx = super::recv_signal::Context::new(queue, op)?;
        Some(Self(ctx))
    }

    #[inline]
    pub(super) fn poll(&mut self, _: &mut super::Queue, entry: cqueue::Entry) -> DMAPoll {
        self.0.poll(entry)
    }
}
