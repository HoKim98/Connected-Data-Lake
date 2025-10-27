use std::io;

use io_uring::{cqueue, opcode};

use crate::{dma::poll::DMAPoll, fd, ops, poll_io_uring};

#[derive(Debug)]
pub(super) struct Context<'a> {
    src: &'a [u8],
    dst: fd::AnyFd,
    len: u64,
    sent: u64,
    ret: &'a mut Option<io::Result<u64>>,
    zero_copy: bool,
}

impl<'a> Context<'a> {
    pub(super) fn new(queue: &mut super::Queue, op: ops::opcode::SocketSend<'a>) -> Option<Self> {
        let ops::opcode::SocketSend {
            src,
            dst,
            len,
            zero_copy,
            ret,
        } = op;

        let mut ctx = Self {
            src,
            dst,
            len,
            sent: 0,
            ret,
            zero_copy,
        };

        match ctx.send(queue) {
            DMAPoll::Pending => Some(ctx),
            DMAPoll::Ready => None,
            _ => unreachable!(),
        }
    }

    pub(super) fn poll(&mut self, queue: &mut super::Queue, entry: cqueue::Entry) -> DMAPoll {
        // Capture the next completion event / notification
        let more = if self.zero_copy {
            let flags = entry.flags();
            let more = cqueue::more(flags);

            // The completion entry should be either: MORE, NOTIF
            #[cfg(debug_assertions)]
            if !more {
                debug_assert!(cqueue::notif(flags))
            }
            more
        } else {
            true
        };

        if more {
            let filled = poll_io_uring!(self, &entry);

            // Close the pipe if no more chunks are sent.
            if filled == 0 {
                return self.close();
            }

            // Update the I/O offsets
            self.sent += filled as u64;

            // Send data
            self.send(queue)
        } else {
            // NOTE: SUCCESS means that it was a zero-copy
            poll_io_uring!(self, &entry, 0);

            if self.ret.is_some() {
                DMAPoll::Ready
            } else {
                DMAPoll::Yield
            }
        }
    }

    fn send(&mut self, queue: &mut super::Queue) -> DMAPoll {
        // Close the operation if sent all.
        if self.sent == self.len {
            self.close()
        }
        // Send a chunk
        else {
            // Update chunk size
            let remaining = self.len - self.sent;
            let len = remaining.min(i32::MAX as _) as _;

            {
                let fd = self.dst;
                let buf = unsafe {
                    let offset = self.sent as _;
                    self.src.as_ptr().add(offset)
                };
                let flags = ::libc::MSG_NOSIGNAL;

                if self.zero_copy {
                    let entry = pin_io_uring_fd!(|fd| opcode::SendZc::new(fd, buf, len))
                        .flags(flags)
                        .build();
                    queue.push(entry);
                    DMAPoll::Pending
                } else {
                    let entry = pin_io_uring_fd!(|fd| opcode::Send::new(fd, buf, len))
                        .flags(flags)
                        .build();
                    queue.push(entry);
                    DMAPoll::Pending
                }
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
