use std::ptr;

use io_uring::{cqueue, opcode, squeue};

use crate::{
    dma::{
        io_uring::{BufRingItem, buf_ring::BufStream},
        poll::DMAPoll,
    },
    fd, ops, pin_io_uring_fd,
};

#[derive(Debug)]
pub(super) struct Context<'a, T, const IOPRIO: u16>
where
    T: 'static,
{
    fd: fd::AnyFd,
    stream: BufStream<'a, T>,
}

impl<'a, T, const IOPRIO: u16> Context<'a, T, IOPRIO>
where
    T: BufRingItem,
{
    pub(super) fn new(
        queue: &mut super::Queue,
        op: ops::opcode::RecvSignalMultishot<'a, T, IOPRIO>,
    ) -> Option<Self> {
        let ops::opcode::RecvSignalMultishot { capacity, rx, ret } = op;

        // Create an empty buffer.
        let stream = match capacity {
            Some(capacity) => queue.buf_ring_read_stream(capacity, ret)?,
            None => queue.buf_ring_read_typed_stream(ret)?,
        };

        let fd = rx;

        let ctx = Self { fd, stream };
        ctx.enqueue(queue);
        Some(ctx)
    }

    #[inline]
    pub(super) fn poll(&mut self, queue: &mut super::Queue, entry: cqueue::Entry) -> DMAPoll {
        // SAFETY: The entry should have a buffer.
        match unsafe { self.stream.poll_typed(entry) } {
            DMAPoll::Skip => {
                // Requeue the task
                self.enqueue(queue);
                DMAPoll::Pending
            }
            DMAPoll::Yield => {
                // Requeue the task
                self.enqueue(queue);
                DMAPoll::Yield
            }
            poll => poll,
        }
    }

    fn enqueue(&self, queue: &mut super::Queue) {
        let buf_group = self.stream.group();

        let fd = self.fd;
        let buf = ptr::null_mut();
        let len = size_of::<T>() as _;

        let entry = pin_io_uring_fd!(|fd| opcode::Read::new(fd, buf, len))
            .buf_group(buf_group.id())
            .ioprio(IOPRIO)
            .offset(0)
            .build()
            .flags(squeue::Flags::BUFFER_SELECT);
        queue.push(entry);
    }
}
