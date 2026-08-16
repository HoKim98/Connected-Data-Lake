use crate::{
    Result,
    syscall::{Host, SyscallBuffer, SyscallRequest},
};

/// Direction of one direct eDMA/ePipe transfer.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum TransferDirection {
    /// A device or pipe writes directly into guest memory.
    GuestWrite,
    /// A device or pipe reads directly from guest memory.
    GuestRead,
}

/// Stable metadata for a validated, directly borrowed guest buffer.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct TransferDescriptor {
    pub address: usize,
    pub direction: TransferDirection,
    pub length: usize,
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

    /// Returns the direct-transfer provider.
    #[inline]
    pub const fn provider(&self) -> &T {
        &self.0
    }

    /// Returns the mutable direct-transfer provider.
    #[inline]
    pub fn provider_mut(&mut self) -> &mut T {
        &mut self.0
    }

    /// Removes the host wrapper without touching provider-owned resources.
    #[inline]
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> Host for DirectHost<T>
where
    T: DirectTransfer,
{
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

    #[derive(Default)]
    struct Probe {
        descriptor: Option<TransferDescriptor>,
    }

    impl DirectTransfer for Probe {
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

    #[cfg(all(
        feature = "pinned-memory",
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "x86_64"
        )
    ))]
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
