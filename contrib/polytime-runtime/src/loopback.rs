extern crate alloc;

use alloc::vec::Vec;
use core::ops::Range;

use polyasm::Syscall;

use crate::{
    error::{Error, ErrorKind, Result},
    syscall::{Host, SyscallBuffer, SyscallRequest},
};

/// An in-memory eDMA endpoint connected to an ePipe source and sink.
///
/// This host is useful for local examples, deterministic tests, and embedded
/// controllers that want to exercise the canonical transfer ABI without a
/// dynamic import table. eDMA writes populate the endpoint, eDMA reads copy it
/// back into guest memory, and ePipe sends collect the resulting byte stream.
#[derive(Clone, Debug)]
pub struct LoopbackHost {
    dma: Vec<u8>,
    endpoint: u64,
    input: Vec<u8>,
    input_offset: usize,
    output: Vec<u8>,
    pipe: u64,
}

impl LoopbackHost {
    /// Creates one zeroed eDMA endpoint and one ePipe channel.
    pub fn new(endpoint: u64, pipe: u64, capacity: usize) -> Option<Self> {
        let mut dma = Vec::new();
        dma.try_reserve_exact(capacity).ok()?;
        dma.resize(capacity, 0);
        Some(Self {
            dma,
            endpoint,
            input: Vec::new(),
            input_offset: 0,
            output: Vec::new(),
            pipe,
        })
    }

    /// Returns bytes sent through the ePipe channel.
    #[inline]
    pub fn output(&self) -> &[u8] {
        &self.output
    }

    /// Bounds a transfer against the endpoint's own buffer.
    ///
    /// An offset too large for `usize` is `InvalidArgument` while one merely
    /// past the end is `MemoryOutOfBounds`: the first is a request no
    /// endpoint of any size could satisfy, the second depends on this
    /// endpoint's capacity, and a guest debugging its own arithmetic needs
    /// to tell them apart.
    fn remote_range(
        &self,
        offset: u64,
        len: usize,
        function: u32,
        pc: u32,
    ) -> Result<Range<usize>> {
        let start = usize::try_from(offset)
            .map_err(|_| invalid(ErrorKind::InvalidArgument, function, pc))?;
        let end = start
            .checked_add(len)
            .filter(|&end| end <= self.dma.len())
            .ok_or_else(|| {
                invalid(ErrorKind::MemoryOutOfBounds, function, pc)
            })?;
        Ok(start..end)
    }

    /// Replaces bytes available to ePipe receive operations.
    pub fn set_input(&mut self, input: &[u8]) -> bool {
        let mut replacement = Vec::new();
        if replacement.try_reserve_exact(input.len()).is_err() {
            return false;
        }
        replacement.extend_from_slice(input);
        self.input = replacement;
        self.input_offset = 0;
        true
    }
}

impl Host for LoopbackHost {
    /// Matches request and buffer together, so the pairing is what selects the
    /// arm.
    ///
    /// Writing it as a match on the opcode with the buffer unwrapped afterwards
    /// would need a runtime failure for every mismatched pair; here a read
    /// syscall carrying a write borrow simply matches no arm and falls to
    /// `UnsupportedSyscall`. The endpoint and pipe identifiers are guards for
    /// the same reason -- a request naming a channel this host does not own
    /// is unsupported, not an error about its contents.
    ///
    /// Receive returns the number of bytes actually moved rather than the
    /// requested length, because a short read is how a drained input
    /// reports itself to the guest; the other three cannot be short and
    /// return the full length.
    fn syscall(
        &mut self,
        request: SyscallRequest,
        memory: SyscallBuffer<'_>,
        function: u32,
        pc: u32,
    ) -> Result<u64> {
        let length = request.len();
        match (request, memory) {
            (
                SyscallRequest::Edma {
                    endpoint,
                    operation: Syscall::EdmaWrite,
                    remote_offset,
                    ..
                },
                SyscallBuffer::GuestRead(memory),
            ) if endpoint == self.endpoint => {
                let remote =
                    self.remote_range(remote_offset, length, function, pc)?;
                self.dma[remote].copy_from_slice(memory);
                Ok(length as u64)
            }
            (
                SyscallRequest::Edma {
                    endpoint,
                    operation: Syscall::EdmaRead,
                    remote_offset,
                    ..
                },
                SyscallBuffer::GuestWrite(memory),
            ) if endpoint == self.endpoint => {
                let remote =
                    self.remote_range(remote_offset, length, function, pc)?;
                memory.copy_from_slice(&self.dma[remote]);
                Ok(length as u64)
            }
            (
                SyscallRequest::Epipe {
                    operation: Syscall::EpipeSend,
                    pipe,
                    ..
                },
                SyscallBuffer::GuestRead(memory),
            ) if pipe == self.pipe => {
                self.output.try_reserve(memory.len()).map_err(|_| {
                    invalid(ErrorKind::MemoryUnavailable, function, pc)
                })?;
                self.output.extend_from_slice(memory);
                Ok(length as u64)
            }
            (
                SyscallRequest::Epipe {
                    operation: Syscall::EpipeReceive,
                    pipe,
                    ..
                },
                SyscallBuffer::GuestWrite(memory),
            ) if pipe == self.pipe => {
                let available =
                    self.input.len().saturating_sub(self.input_offset);
                let transferred = available.min(memory.len());
                let end = self.input_offset + transferred;
                memory[..transferred]
                    .copy_from_slice(&self.input[self.input_offset..end]);
                self.input_offset = end;
                Ok(transferred as u64)
            }
            _ => Err(invalid(ErrorKind::UnsupportedSyscall, function, pc)),
        }
    }
}

/// Names the failure once so every arm reports the same function and program
/// counter alongside its kind. `const` so it costs nothing on the paths that
/// never fail.
#[inline]
const fn invalid(kind: ErrorKind, function: u32, pc: u32) -> Error {
    Error::new(kind, function, pc)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    /// Walks the full three-step path a guest actually uses -- write to the
    /// endpoint, read it back into other guest memory, send that on the pipe --
    /// so that an offset error in any one step shows up as wrong output
    /// bytes rather than passing in isolation.
    #[test]
    fn roundtrips_edma_into_an_epipe_sink() {
        let mut host = LoopbackHost::new(7, 9, 32).unwrap();
        let message = b"Hello, PolyASM!\n";
        let written = host
            .syscall(
                SyscallRequest::Edma {
                    endpoint: 7,
                    memory: 0..message.len(),
                    operation: Syscall::EdmaWrite,
                    remote_offset: 0,
                },
                SyscallBuffer::GuestRead(message),
                0,
                0,
            )
            .unwrap();
        assert_eq!(written, message.len() as u64);

        let mut received = vec![0; message.len()];
        host.syscall(
            SyscallRequest::Edma {
                endpoint: 7,
                memory: 32..32 + message.len(),
                operation: Syscall::EdmaRead,
                remote_offset: 0,
            },
            SyscallBuffer::GuestWrite(&mut received),
            0,
            1,
        )
        .unwrap();
        host.syscall(
            SyscallRequest::Epipe {
                memory: 32..32 + message.len(),
                operation: Syscall::EpipeSend,
                pipe: 9,
            },
            SyscallBuffer::GuestRead(&received),
            0,
            2,
        )
        .unwrap();
        assert_eq!(host.output(), message);
    }

    /// Pins the short read: the second receive must return two, not three and
    /// not zero, because a guest loops until it observes fewer bytes than
    /// it asked for.
    #[test]
    fn receives_bounded_epipe_input() {
        let mut host = LoopbackHost::new(1, 2, 8).unwrap();
        assert!(host.set_input(b"hello"));
        let mut first = [0; 3];
        let mut second = [0; 3];
        assert_eq!(receive(&mut host, &mut first), 3);
        assert_eq!(receive(&mut host, &mut second), 2);
        assert_eq!(&first, b"hel");
        assert_eq!(&second[..2], b"lo");
    }

    /// Spells the receive request once so the test above reads as two calls and
    /// a comparison, keeping the assertion about lengths rather than about
    /// request construction.
    fn receive(host: &mut LoopbackHost, memory: &mut [u8]) -> u64 {
        host.syscall(
            SyscallRequest::Epipe {
                memory: 0..memory.len(),
                operation: Syscall::EpipeReceive,
                pipe: 2,
            },
            SyscallBuffer::GuestWrite(memory),
            0,
            0,
        )
        .unwrap()
    }
}
