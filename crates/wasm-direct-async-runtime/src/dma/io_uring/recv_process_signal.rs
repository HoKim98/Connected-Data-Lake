use std::{io, mem};

use io_uring::{cqueue, opcode};

use crate::{
    dma::io_uring::{BufRingItem, DMAPoll},
    ops, poll_io_uring,
    signal::Siginfo,
};

const IOPRIO: u16 = 0;

impl BufRingItem for Siginfo {}

#[derive(Debug)]
pub(super) struct Context<'a> {
    buf: Box<mem::MaybeUninit<Siginfo>>,
    ret: &'a mut Option<io::Result<Siginfo>>,
}

impl<'a> Context<'a> {
    pub(super) fn new(
        queue: &mut super::Queue,
        op: ops::opcode::RecvProcessSignal<'a>,
    ) -> Option<Self> {
        let ops::opcode::RecvProcessSignal { rx, ret } = op;

        let fd = rx;

        let mut ctx = Self {
            buf: Box::new_uninit(),
            ret,
        };
        let entry = {
            let buf = ctx.buf.as_mut_ptr().cast();
            let len = size_of::<Siginfo>() as _;
            pin_io_uring_fd!(|fd| opcode::Read::new(fd, buf, len))
                .ioprio(IOPRIO)
                .build()
        };
        queue.push(entry);
        Some(ctx)
    }

    #[inline]
    pub(super) fn poll(&mut self, _: &mut super::Queue, entry: cqueue::Entry) -> DMAPoll {
        poll_io_uring!(self, &entry, size_of::<Siginfo>() as _);

        // Get the siginfo
        // SAFETY: The statxbuf is initialized, but not all
        let siginfo = unsafe { *self.buf.assume_init_ref() };

        // Store the return data
        let result = Ok(siginfo);
        *self.ret = Some(result);

        DMAPoll::Ready
    }
}
