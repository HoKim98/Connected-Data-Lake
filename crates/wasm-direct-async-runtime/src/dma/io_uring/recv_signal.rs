use std::{io, ptr};

use io_uring::{cqueue, opcode, squeue};

use crate::{
    dma::{
        io_uring::{BufRingItem, buf_ring::BufStream},
        poll::DMAPoll,
    },
    ops, pin_io_uring_fd,
};

#[derive(Debug)]
pub(super) struct Context<'a, T, const IOPRIO: u16>(BufStream<'a, T, Option<io::Result<T>>>)
where
    T: 'static;

impl<'a, T, const IOPRIO: u16> Context<'a, T, IOPRIO>
where
    T: BufRingItem,
{
    pub(super) fn new(
        queue: &mut super::Queue,
        op: ops::opcode::RecvSignal<'a, T, IOPRIO>,
    ) -> Option<Self> {
        let ops::opcode::RecvSignal { rx, ret } = op;

        // Create an empty buffer.
        let stream = queue.buf_ring_read_typed_stream(ret)?;
        let buf_group = stream.group();

        let fd = rx;
        let buf = ptr::null_mut();
        let len = size_of::<T>() as _;

        let ctx = Self(stream);
        let entry = pin_io_uring_fd!(|fd| opcode::Read::new(fd, buf, len))
            .buf_group(buf_group.id())
            .ioprio(IOPRIO)
            .offset(0)
            .build()
            .flags(squeue::Flags::BUFFER_SELECT);
        queue.push(entry);
        Some(ctx)
    }

    #[inline]
    pub(super) fn poll(&mut self, entry: cqueue::Entry) -> DMAPoll {
        // SAFETY: The entry should have a buffer.
        unsafe { self.0.poll_typed(entry) }
    }
}
