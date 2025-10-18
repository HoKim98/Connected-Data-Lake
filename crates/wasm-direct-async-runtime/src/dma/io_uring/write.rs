use std::io;

use io_uring::{cqueue, opcode};

use crate::{
    dma::{poll::DMAPoll, pool::Pool},
    fd, ops, poll_io_uring,
};

#[derive(Debug)]
pub(super) struct Context<'a> {
    src: &'a [u8],
    dst: fd::AnyFd,
    dst_offset: i64,
    chunk_size: u32,
    len: u64,
    sent: u64,
    ret: &'a mut Option<io::Result<u64>>,
}

impl<'a> Context<'a> {
    pub(super) fn new(queue: &mut super::Queue, op: ops::opcode::Write<'a>) -> Option<Self> {
        let ops::opcode::Write {
            src,
            dst,
            dst_offset,
            len,
            ret,
        } = op;

        // Validate offset
        debug_assert!(dst_offset >= -1);

        // Estimate the chunk size
        let max_chunk_size = u32::MAX;
        let chunk_size = if dst_offset == -1 {
            // SAFETY: Pool is alive until this op is finished.
            let pool = unsafe { Pool::get_unchecked() };
            pool.max_pipe_size()
        } else if len > max_chunk_size as u64 {
            max_chunk_size
        } else {
            len as _
        };

        let mut ctx = Self {
            src,
            dst,
            dst_offset,
            chunk_size,
            len,
            sent: 0,
            ret,
        };

        match ctx.write(queue) {
            DMAPoll::Pending => Some(ctx),
            DMAPoll::Ready => None,
            _ => unreachable!(),
        }
    }

    pub(super) fn poll(&mut self, queue: &mut super::Queue, entry: cqueue::Entry) -> DMAPoll {
        let filled = poll_io_uring!(self, &entry);

        // Close the pipe if no more chunks are sent.
        if filled == 0 {
            return self.close();
        }

        // Update the I/O offsets
        self.sent += filled as u64;
        if self.dst_offset >= 0 {
            self.dst_offset += filled as i64;
        }

        // Write data
        self.write(queue)
    }

    fn write(&mut self, queue: &mut super::Queue) -> DMAPoll {
        // Close the operation if sent all.
        if self.sent == self.len {
            self.close()
        }
        // Write a chunk
        else {
            // Update chunk size
            let chunk_size = self.chunk_size as u64;
            let remaining = self.len - self.sent;
            if chunk_size > remaining {
                self.chunk_size = remaining as _;
            }

            {
                let fd = self.dst;
                let offset = self.dst_offset;
                let buf = unsafe {
                    let offset = self.sent as _;
                    self.src.as_ptr().add(offset)
                };
                let len = self.chunk_size;

                queue.push({
                    let mut opcode = pin_io_uring_fd!(|fd| opcode::Write::new(fd, buf, len));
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
        let sent = self.sent;

        // Store the return data
        let result = Ok(sent);
        *self.ret = Some(result);

        DMAPoll::Ready
    }
}
