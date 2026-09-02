use crate::{
    Result,
    syscall::{Host, SyscallBuffer, SyscallRequest},
};

/// Direction of one direct eDMA/ePipe transfer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TransferDirection {
    /// A device or pipe writes directly into guest memory.
    GuestWrite,
    /// A device or pipe reads directly from guest memory.
    GuestRead,
}

/// Stable metadata for a validated, directly borrowed guest buffer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TransferDescriptor {
    /// The host address of the borrowed pages, not a guest offset.
    ///
    /// A provider hands this to a device, and a device does not speak guest
    /// addresses. Under [`PinnedMemory`](crate::PinnedMemory) the two happen
    /// to differ by a constant, which is exactly why the value has to be
    /// spelled separately from `memory_offset` -- a provider that
    /// reconstructed it by adding a base would be right on the pinned lane
    /// and wrong everywhere else.
    pub address: usize,
    /// Which way the bytes move, recovered from the buffer's own mutability
    /// rather than from the syscall number, so a provider cannot be handed
    /// a read-only borrow with a descriptor that claims the device may
    /// write into it.
    pub direction: TransferDirection,
    /// The transfer length in bytes, already validated against guest memory
    /// before the descriptor was built. A provider does not re-derive it
    /// from the request because the request's own bounds check is what
    /// proved the borrow legal.
    pub length: usize,
    /// Where the borrow starts inside guest memory.
    ///
    /// Kept beside the host address because a provider that has to report or
    /// log the transfer needs the guest's own coordinates, and recovering
    /// them from the host address would require it to know where the
    /// memory was mapped.
    pub memory_offset: usize,
}

/// A provider that submits DMA or pipe work against the borrowed guest pages.
pub trait DirectTransfer {
    /// Consumes one synchronous transfer without taking payload ownership.
    fn transfer(
        &mut self,
        request: SyscallRequest,
        descriptor: TransferDescriptor,
        buffer: SyscallBuffer<'_>,
        function: u32,
        pc: u32,
    ) -> Result<u64>;
}

/// An eDMA/ePipe host that forwards the original guest pages without copying.
#[derive(Clone, Debug)]
pub struct DirectHost<T>(T);

impl<T> DirectHost<T> {
    /// Wraps a direct-transfer provider.
    #[inline]
    pub const fn new(provider: T) -> Self {
        Self(provider)
    }

    /// Removes the host wrapper without touching provider-owned resources.
    #[inline]
    pub fn into_inner(self) -> T {
        self.0
    }

    /// Returns the direct-transfer provider.
    #[inline]
    pub const fn provider(&self) -> &T {
        &self.0
    }
}

impl<T> Host for DirectHost<T>
where
    T: DirectTransfer,
{
    /// Turns the syscall into a descriptor over the pages the guest already
    /// owns, and hands both to the provider.
    ///
    /// The direction comes from which `SyscallBuffer` variant arrived, not from
    /// the opcode: the borrow's mutability is the fact that is checked, and
    /// reading the opcode instead would let the two disagree. Nothing is
    /// copied and nothing is reserved, which is the whole reason this host
    /// exists -- the payload the device sees is the guest's own memory.
    fn syscall(
        &mut self,
        request: SyscallRequest,
        mut buffer: SyscallBuffer<'_>,
        function: u32,
        pc: u32,
    ) -> Result<u64> {
        let memory = request.memory();
        let (address, direction) = match &mut buffer {
            SyscallBuffer::GuestRead(memory) => {
                (memory.as_ptr() as usize, TransferDirection::GuestRead)
            }
            SyscallBuffer::GuestWrite(memory) => {
                (memory.as_mut_ptr() as usize, TransferDirection::GuestWrite)
            }
        };
        let descriptor = TransferDescriptor {
            address,
            direction,
            length: memory.end - memory.start,
            memory_offset: memory.start,
        };
        self.0.transfer(request, descriptor, buffer, function, pc)
    }
}

#[cfg(test)]
mod tests {
    use polyasm::Syscall;

    use super::*;
    use crate::Value;

    /// Records the descriptor it was given so a test can assert on the address,
    /// which is the only part of the contract that cannot be observed from the
    /// guest side.
    #[derive(Default)]
    struct Probe {
        descriptor: Option<TransferDescriptor>,
    }

    impl DirectTransfer for Probe {
        /// Asserts the descriptor's address is the borrowed slice's own address
        /// before recording it. Checking inside the provider rather
        /// than after the call is what makes the test fail at the point
        /// the contract broke.
        fn transfer(
            &mut self,
            _request: SyscallRequest,
            descriptor: TransferDescriptor,
            buffer: SyscallBuffer<'_>,
            _function: u32,
            _pc: u32,
        ) -> Result<u64> {
            match buffer {
                SyscallBuffer::GuestRead(memory) => {
                    assert_eq!(descriptor.address, memory.as_ptr() as usize);
                }
                SyscallBuffer::GuestWrite(memory) => {
                    assert_eq!(descriptor.address, memory.as_ptr() as usize);
                    memory.fill(0x2a);
                }
            }
            self.descriptor = Some(descriptor);
            Ok(descriptor.length as u64)
        }
    }

    /// Builds a well-formed request per syscall, because eDMA and ePipe order
    /// their parameters differently and hard-coding one shape would
    /// silently test only half the ABI.
    fn request(operation: Syscall) -> SyscallRequest {
        let parameters = match operation {
            Syscall::EdmaRead | Syscall::EdmaWrite => {
                [Value::u64(1), Value::u64(0), Value::u64(4), Value::u64(8)]
            }
            Syscall::EpipeReceive | Syscall::EpipeSend => {
                [Value::u64(1), Value::u64(4), Value::u64(8), Value::u64(0)]
            }
        };
        SyscallRequest::from_values(
            operation,
            &parameters[..operation.parameters().len()],
            64,
            0,
            0,
        )
        .unwrap()
    }

    /// Pins the no-copy property in both directions: a send must present the
    /// guest's own bytes, and a receive must have written into the guest's own
    /// pages rather than into a staging buffer that was then discarded.
    #[test]
    fn forwards_the_original_directional_slice() {
        let mut memory = [0_u8; 64];
        let mut host = DirectHost::new(Probe::default());
        let send = request(Syscall::EpipeSend);
        let range = send.memory();
        let expected = memory[range.clone()].as_ptr() as usize;
        host.syscall(send, SyscallBuffer::GuestRead(&memory[range]), 0, 0)
            .unwrap();
        assert_eq!(host.provider().descriptor.unwrap().address, expected);

        let receive = request(Syscall::EpipeReceive);
        let range = receive.memory();
        host.syscall(
            receive,
            SyscallBuffer::GuestWrite(&mut memory[range.clone()]),
            0,
            0,
        )
        .unwrap();
        assert_eq!(&memory[range], &[0x2a; 8]);
    }

    ::polyasm_format::polyasm_supported_host! { all(feature = "host-pinned-memory")
        /// On the pinned lane the descriptor's address is predictable, and a device
        /// programmed from it must land inside guest memory. Asserting the exact value
        /// catches a mapping that moved, which no functional test would notice.
        #[test]
        fn descriptor_uses_the_fixed_pinned_guest_address() {
            use crate::{GuestMemory, LINEAR_MEMORY_BASE, PinnedMemory};

            let _memory_lock = crate::memory::lock_default_memory();
            let memory = PinnedMemory::new(1).unwrap();
            let send = request(Syscall::EpipeSend);
            let range = send.memory();
            let mut host = DirectHost::new(Probe::default());
            host.syscall(
                send,
                SyscallBuffer::GuestRead(&memory.as_slice()[range]),
                0,
                0,
            )
            .unwrap();
            assert_eq!(
                host.provider().descriptor.unwrap().address,
                LINEAR_MEMORY_BASE + 4
            );
        }
    }
}
