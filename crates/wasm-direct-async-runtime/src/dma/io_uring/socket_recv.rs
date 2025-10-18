use std::io;

use io_uring::{cqueue, opcode};

use crate::{buf::BufDyn, dma::poll::DMAPoll, fd, ops};

pub(crate) struct Op<'a, T> {
    pub(crate) src: fd::AnyFd,
    pub(crate) dst: &'a mut T,
    pub(crate) len: u64,
    pub(crate) nonblock: bool,
    pub(crate) ret: &'a mut Option<io::Result<u64>>,
}

#[derive(Debug)]
pub(super) struct Context<'a, T = Vec<u8>> {
    src: fd::AnyFd,
    dst: &'a mut T,
    len: u64,
    recv: u64,
    nonblock: bool,
    ret: &'a mut Option<io::Result<u64>>,
}

impl<'a> Context<'a> {
    #[inline]
    pub(super) fn new(queue: &mut super::Queue, op: ops::opcode::SocketRecv<'a>) -> Option<Self> {
        let ops::opcode::SocketRecv {
            src,
            dst,
            len,
            nonblock,
            ret,
        } = op;

        let op = Op {
            src,
            dst,
            len,
            nonblock,
            ret,
        };

        Self::from_raw(queue, op)
    }
}

impl<'a, T> Context<'a, T>
where
    T: BufDyn,
{
    pub(super) fn from_raw(queue: &mut super::Queue, op: Op<'a, T>) -> Option<Self> {
        let Op {
            src,
            dst,
            len,
            nonblock,
            ret,
        } = op;

        // Reserve the space
        {
            let additional = len as _;
            dst.reserve(additional);
        }

        let mut ctx = Self {
            src,
            dst,
            len,
            recv: 0,
            nonblock,
            ret,
        };

        let init = true;
        match ctx.recv(queue, init) {
            DMAPoll::Pending => Some(ctx),
            DMAPoll::Ready => None,
            _ => unreachable!(),
        }
    }

    pub(super) fn poll(&mut self, queue: &mut super::Queue, entry: cqueue::Entry) -> DMAPoll {
        let ret = entry.result();
        match ret {
            // EPIPE
            -32 => {
                debug_assert_eq!(::libc::EPIPE, 32);
                return self.close();
            }
            // EAGAIN
            -11 => debug_assert_eq!(::libc::EAGAIN, 11),
            // Store the error.
            ..=-1 => {
                let error = io::Error::from_raw_os_error(-ret);
                *self.ret = Some(Err(error));
                return DMAPoll::Ready;
            }
            // Close the pipe if no more chunks are received.
            0 => return self.close(),
            // Update the I/O offsets
            1.. => self.recv += ret as u64,
        };

        // Receive data
        let init = self.recv == 0;
        self.recv(queue, init)
    }

    fn recv(&mut self, queue: &mut super::Queue, init: bool) -> DMAPoll {
        // Close the operation if received all.
        if self.recv == self.len || !init && self.nonblock {
            self.close()
        }
        // Receive a chunk
        else {
            // Update chunk size
            let remaining = self.len - self.recv;
            let len = remaining.min(u32::MAX as _) as _;

            {
                let fd = self.src;
                let buf = unsafe {
                    let offset = self.dst.len() + self.recv as usize;
                    self.dst.as_mut_ptr().add(offset)
                };
                let flags = 0;

                if let Some(ifq) = queue.ifq() {
                    let entry = pin_io_uring_fd!(|fd| opcode::RecvZc::new(fd, len))
                        .ifq(ifq)
                        .build();
                    queue.push(entry);
                    DMAPoll::Pending
                } else {
                    let entry = pin_io_uring_fd!(|fd| opcode::Recv::new(fd, buf, len))
                        .flags(flags)
                        .build();
                    queue.push(entry);
                    DMAPoll::Pending
                }
            }
        }
    }

    fn close(&mut self) -> DMAPoll {
        let recv = self.recv;
        let new_len = self.dst.len() + self.recv as usize;

        // Update the output buffer size
        // SAFETY: The output buffer is filled
        unsafe { self.dst.set_len(new_len) };

        // Store the return data
        let result = Ok(recv);
        *self.ret = Some(result);

        DMAPoll::Ready
    }
}
