use std::io;

use io_uring::{cqueue, opcode};

use crate::{
    buf::BufDyn,
    dma::{poll::DMAPoll, pool::Pool},
    fd, ops, poll_io_uring,
};

pub(crate) struct Op<'a, T> {
    pub(crate) src: fd::AnyFd,
    pub(crate) src_offset: i64,
    pub(crate) dst: &'a mut T,
    pub(crate) len: u64,
    pub(crate) ret: &'a mut Option<io::Result<u64>>,
}

#[derive(Debug)]
pub(super) struct Context<'a, T = Vec<u8>> {
    src: fd::AnyFd,
    src_offset: i64,
    dst: &'a mut T,
    chunk_size: u32,
    len: u64,
    recv: u64,
    ret: &'a mut Option<io::Result<u64>>,
}

impl<'a> Context<'a> {
    #[inline]
    pub(super) fn new(queue: &mut super::Queue, op: ops::opcode::Read<'a>) -> Option<Self> {
        let ops::opcode::Read {
            src,
            src_offset,
            dst,
            len,
            ret,
        } = op;

        let op = Op {
            src,
            src_offset,
            dst,
            len,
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
            src_offset,
            dst,
            len,
            ret,
        } = op;

        // Validate offset
        debug_assert!(src_offset >= -1);

        // Estimate the chunk size
        let max_chunk_size = u32::MAX;
        let chunk_size = if src_offset == -1 {
            // SAFETY: Pool is alive until this op is finished.
            let pool = unsafe { Pool::get_unchecked() };
            pool.max_pipe_size()
        } else if len > max_chunk_size as u64 {
            max_chunk_size
        } else {
            len as _
        };

        // Reserve the space
        if src_offset >= 0 {
            let additional = chunk_size as _;
            dst.reserve(additional);
        }

        let mut ctx = Self {
            src,
            src_offset,
            dst,
            chunk_size,
            len,
            recv: 0,
            ret,
        };

        match ctx.read(queue) {
            DMAPoll::Pending => Some(ctx),
            DMAPoll::Ready => None,
            _ => unreachable!(),
        }
    }

    pub(super) fn poll(&mut self, queue: &mut super::Queue, entry: cqueue::Entry) -> DMAPoll {
        let filled = poll_io_uring!(self, &entry);

        // Close the pipe if no more chunks are received.
        if filled == 0 {
            return self.close();
        }

        // Update the I/O offsets
        self.recv += filled as u64;
        if self.src_offset >= 0 {
            self.src_offset += filled as i64;
        }

        // Read data
        self.read(queue)
    }

    fn read(&mut self, queue: &mut super::Queue) -> DMAPoll {
        // Close the operation if received all.
        if self.recv == self.len {
            self.close()
        }
        // Read a chunk
        else {
            // Update chunk size
            let chunk_size = self.chunk_size as u64;
            let remaining = self.len - self.recv;
            if chunk_size > remaining {
                self.chunk_size = remaining as _;
            }

            // Reserve the space
            if self.src_offset == -1 {
                let additional = self.recv as usize + self.chunk_size as usize;
                self.dst.reserve(additional);
            }

            {
                let fd = self.src;
                let offset = self.src_offset;
                let buf = unsafe {
                    let offset = self.dst.len() + self.recv as usize;
                    self.dst.as_mut_ptr().add(offset)
                };
                let len = self.chunk_size;

                queue.push({
                    let mut opcode = pin_io_uring_fd!(|fd| opcode::Read::new(fd, buf, len));
                    if offset >= 0 {
                        opcode = opcode.offset(offset as _)
                    }
                    opcode.build()
                });
                DMAPoll::Pending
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
