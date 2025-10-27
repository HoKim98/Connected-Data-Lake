use std::io;

use io_uring::{cqueue, opcode, squeue};

use crate::{
    dma::{
        io_uring::{Direction, UserData},
        poll::DMAPoll,
        pool::Pool,
    },
    fd, ops, pipe,
};

const SCALE_BLOCKING: u8 = 1; // 2^1 == 2

pub(super) fn get_chunk_size() -> u32 {
    let pool = unsafe { Pool::get_unchecked() };
    pool.max_pipe_size()
}

pub(super) fn is_nonblock(chunk_size: u32, len: u64, dst: fd::AnyFd) -> bool {
    // nonblock: if the total size is too large
    if (chunk_size as u64) >= len >> SCALE_BLOCKING {
        return true;
    }

    // nonblock: if the fd is not a raw fd
    let fd = match dst.try_as_raw_fd() {
        Some(fd) => fd,
        None => return true,
    };

    // Make the fd be blocked
    ops::blocking::set_nonblock(fd, false).is_err()
}

#[derive(Debug)]
enum Phase {
    Copy,
    Close,
    Completed,
}

#[derive(Debug)]
struct Splice {
    direction: Direction,
    src: fd::AnyFd,
    src_offset: i64,
    dst: fd::AnyFd,
    dst_offset: i64,
    chunk_size: u64,
    offset: u64,
    len: u64,
    nonblock: bool,
    phase: Phase,
}

impl Splice {
    fn copy(&mut self, queue: &mut super::Queue) {
        // Fetch a next chunk size
        let chunk_size = self.chunk_size;
        let remaining = self.len - self.offset;
        let is_last = chunk_size >= remaining;
        let len = if is_last { remaining } else { chunk_size } as _;

        let mut flags = ::libc::SPLICE_F_MOVE;
        if !is_last {
            flags |= ::libc::SPLICE_F_MORE;
        }
        if self.nonblock {
            flags |= ::libc::SPLICE_F_NONBLOCK;
        }

        let entry_flags = if !is_last || !self.nonblock {
            squeue::Flags::ASYNC
        } else {
            squeue::Flags::empty()
        };

        let entry = {
            let fd_in = self.src;
            let fd_out = self.dst;
            let off_in = self.src_offset;
            let off_out = self.dst_offset;
            pin_io_uring_fd!(|fd_in, fd_out| opcode::Splice::new(
                fd_in, off_in, fd_out, off_out, len
            ))
            .flags(flags)
            .build()
            .flags(entry_flags)
        };
        queue.push_with_direction(entry, self.direction)
    }

    fn poll(
        &mut self,
        queue: &mut super::Queue,
        result: i32,
        ret: &mut Option<io::Error>,
    ) -> DMAPoll {
        // Update the phase
        match result {
            // EPIPE
            -32 => {
                debug_assert_eq!(::libc::EPIPE, 32);
                self.phase = Phase::Completed;
            }
            // EAGAIN
            -11 => debug_assert_eq!(::libc::EAGAIN, 11),
            ..=-1 => {
                // Skip the current phase
                self.phase = match self.phase {
                    Phase::Copy => Phase::Close,
                    Phase::Close | Phase::Completed => Phase::Completed,
                };

                // Store the error.
                let error = io::Error::from_raw_os_error(-result);
                *ret = Some(error);
            }
            0 => {
                self.phase = match self.phase {
                    // Close the pipe if no more chunks are sent.
                    Phase::Copy => Phase::Close,
                    Phase::Close | Phase::Completed => Phase::Completed,
                }
            }
            1.. => {
                self.offset += result as u64;
                match self.direction {
                    Direction::Write => {
                        if self.src_offset >= 0 {
                            self.src_offset += result as i64;
                        }
                    }
                    Direction::Read => {
                        if self.dst_offset >= 0 {
                            self.dst_offset += result as i64;
                        }
                    }
                }
                if self.offset >= self.len {
                    self.phase = Phase::Close;
                }
            }
        }

        // Handle the next phase
        match self.phase {
            // Copy the data
            Phase::Copy => {
                self.copy(queue);
                DMAPoll::Pending
            }
            // Close the pipe
            Phase::Close => {
                let entry = {
                    let fd = match self.direction {
                        Direction::Write => self.dst,
                        Direction::Read => self.src,
                    };
                    pin_io_uring_fd!(|fd| opcode::Close::new(fd)).build()
                };
                queue.push_with_direction(entry, self.direction);
                DMAPoll::Pending
            }
            // Done
            Phase::Completed => DMAPoll::Ready,
        }
    }
}

#[derive(Debug)]
pub(super) struct Context<'a> {
    tx: Splice,
    rx: Splice,
    error: Option<io::Error>,
    ret: &'a mut Option<io::Result<u64>>,
}

impl<'a> Context<'a> {
    pub(super) fn new(queue: &mut super::Queue, op: ops::opcode::Copy<'a>) -> Option<Self> {
        let ops::opcode::Copy {
            src,
            src_offset,
            dst,
            dst_offset,
            len,
            ret,
        } = op;

        // Validate offsets
        debug_assert!(src_offset >= -1);
        debug_assert!(dst_offset >= -1);

        // Do nothing if the length is empty
        if len == 0 {
            *ret = Some(Ok(0));
            return None;
        }

        // If the data is too big, use blocking
        let chunk_size = get_chunk_size();
        let nonblock = is_nonblock(chunk_size, len, dst);

        // Open the pipe
        // SAFETY: Pool is alive until this op is finished.
        let (pipe::Tx(tx), pipe::Rx(rx)) = pipe::pipe2_with_nonblock(chunk_size, nonblock);
        let chunk_size = chunk_size as _;

        let mut ctx = Self {
            tx: Splice {
                direction: Direction::Write,
                src,
                src_offset,
                dst: fd::AnyFd::Raw(tx),
                dst_offset: -1,
                chunk_size,
                offset: 0,
                len,
                nonblock: true,
                phase: Phase::Copy,
            },
            rx: Splice {
                direction: Direction::Read,
                src: fd::AnyFd::Raw(rx),
                src_offset: -1,
                dst,
                dst_offset,
                chunk_size,
                offset: 0,
                len,
                nonblock,
                phase: Phase::Copy,
            },
            error: None,
            ret,
        };
        ctx.tx.copy(queue);
        ctx.rx.copy(queue);
        Some(ctx)
    }

    pub(super) fn poll(&mut self, queue: &mut super::Queue, entry: cqueue::Entry) -> DMAPoll {
        // Parse the direction
        let user_data = UserData::from(entry.user_data());
        let direction = user_data.direction();

        // Update the phase
        let result = entry.result();
        let poll = match direction {
            Direction::Write => self.tx.poll(queue, result, &mut self.error),
            Direction::Read => self.rx.poll(queue, result, &mut self.error),
        };
        match poll {
            DMAPoll::Ready => {
                if matches!(self.tx.phase, Phase::Completed)
                    && matches!(self.rx.phase, Phase::Completed)
                {
                    // Release the blocking mode
                    let mut release_blocking = |ctx: &Splice| {
                        if !ctx.nonblock {
                            let fd = match ctx.direction {
                                Direction::Write => ctx.src,
                                Direction::Read => ctx.dst,
                            };
                            if let Some(fd) = fd.try_as_raw_fd()
                                && let Err(error) = ops::blocking::set_nonblock(fd, true)
                                && self.error.is_none()
                            {
                                self.error = Some(error)
                            }
                        }
                    };
                    release_blocking(&self.tx);
                    release_blocking(&self.rx);

                    // Store the return data
                    let result = match self.error.take() {
                        Some(error) => Err(error),
                        None => Ok(self.rx.offset),
                    };
                    *self.ret = Some(result);
                    DMAPoll::Ready
                } else {
                    DMAPoll::Skip
                }
            }
            poll => poll,
        }
    }
}
