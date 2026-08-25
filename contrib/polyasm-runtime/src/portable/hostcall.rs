use core::ops::Range;

use polyasm::Syscall;
use polyasm_format::syscall::{self, Id};

use crate::{
    error::{Error, ErrorKind, Result},
    syscall::{Host, SyscallBuffer, SyscallRequest},
};

use crate::portable::memory::PortableGuestMemory;

/// A closed, numeric PolyASM-machine host-operation provider.
pub trait PortableHost {
    /// Executes one validated operation using only its stable numeric ID.
    fn call(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> Result<u64>;

    /// Returns whether this provider implements `id`.
    fn supports(&self, id: Id) -> bool;
}

impl<T> PortableHost for &mut T
where
    T: PortableHost + ?Sized,
{
    #[inline]
    fn supports(&self, id: Id) -> bool {
        T::supports(*self, id)
    }

    #[inline]
    fn call(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> Result<u64> {
        T::call(*self, id, args, memory, function, pc)
    }
}

/// Adapts the core eDMA/ePipe [`Host`] ABI to numeric PolyASM host calls.
///
/// The adapter also forwards [`Host`] itself, so wrapping any eDMA/ePipe
/// provider yields one value that satisfies [`crate::WorkHost`] and can back a
/// graph-unit work lifecycle and its linked PolyASM fallback at the same time.
#[derive(Clone, Debug, Default)]
pub struct HostAdapter<H> {
    host: H,
}

impl<H> HostAdapter<H> {
    /// Creates a numeric host-call adapter.
    #[inline]
    pub const fn new(host: H) -> Self {
        Self { host }
    }

    /// Returns the wrapped eDMA/ePipe host.
    #[inline]
    pub const fn host(&self) -> &H {
        &self.host
    }

    /// Returns the wrapped eDMA/ePipe host mutably.
    #[inline]
    pub fn host_mut(&mut self) -> &mut H {
        &mut self.host
    }

    /// Consumes the adapter and returns the wrapped host.
    #[inline]
    pub fn into_inner(self) -> H {
        self.host
    }
}

impl<H> Host for HostAdapter<H>
where
    H: Host,
{
    #[inline]
    fn finalize_work(&mut self, cancelled: bool) -> Result<()> {
        self.host.finalize_work(cancelled)
    }

    #[inline]
    fn syscall(
        &mut self,
        request: SyscallRequest,
        memory: SyscallBuffer<'_>,
        function: u32,
        pc: u32,
    ) -> Result<u64> {
        self.host.syscall(request, memory, function, pc)
    }

    #[inline]
    fn supports_portable(&self, id: Id) -> bool {
        self.host.supports_portable(id)
    }

    #[inline]
    fn portable_call(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> Result<u64> {
        self.host.portable_call(id, args, memory, function, pc)
    }
}

impl<H> PortableHost for HostAdapter<H>
where
    H: Host,
{
    #[inline]
    fn supports(&self, id: Id) -> bool {
        self.host.supports_portable(id)
    }

    fn call(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> Result<u64> {
        self.host.portable_call(id, args, memory, function, pc)
    }
}

#[inline]
pub(crate) const fn supports_host(id: Id) -> bool {
    matches!(
        id,
        Id::EdmaRead | Id::EdmaWrite | Id::EpipeReceive | Id::EpipeSend
    )
}

pub(crate) fn call_host<H>(
    host: &mut H,
    id: Id,
    args: &[u64],
    memory: &mut dyn PortableGuestMemory,
    function: u32,
    pc: u32,
) -> Result<u64>
where
    H: Host + ?Sized,
{
    let transfer = Transfer::new(id, args, memory.len(), function, pc)?;
    let range = transfer.request.memory();
    let len = range.end - range.start;
    let transferred = if transfer.guest_writes {
        let bytes = memory.write(range.start as u64, len, function, pc)?;
        host.syscall(
            transfer.request,
            SyscallBuffer::GuestWrite(bytes),
            function,
            pc,
        )?
    } else {
        let bytes = memory.read(range.start as u64, len, function, pc)?;
        host.syscall(
            transfer.request,
            SyscallBuffer::GuestRead(bytes),
            function,
            pc,
        )?
    };
    if transferred > len as u64 {
        return Err(failure(ErrorKind::InvalidArgument, function, pc));
    }
    Ok(transferred)
}

/// A numeric host provider that rejects every operation.
#[derive(Copy, Clone, Debug, Default)]
pub struct UnsupportedPortableHost;

impl PortableHost for UnsupportedPortableHost {
    #[inline]
    fn supports(&self, _id: Id) -> bool {
        false
    }

    fn call(
        &mut self,
        _id: Id,
        _args: &[u64],
        _memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> Result<u64> {
        Err(failure(ErrorKind::UnsupportedSyscall, function, pc))
    }
}

impl Host for UnsupportedPortableHost {
    fn syscall(
        &mut self,
        _request: SyscallRequest,
        _memory: SyscallBuffer<'_>,
        function: u32,
        pc: u32,
    ) -> Result<u64> {
        Err(failure(ErrorKind::UnsupportedSyscall, function, pc))
    }
}

struct Transfer {
    guest_writes: bool,
    request: SyscallRequest,
}

impl Transfer {
    fn new(
        id: Id,
        args: &[u64],
        memory_len: usize,
        function: u32,
        pc: u32,
    ) -> Result<Self> {
        let descriptor = syscall::by_id(id as u8).ok_or_else(|| {
            failure(ErrorKind::UnsupportedSyscall, function, pc)
        })?;
        if args.len() != descriptor.params().len() {
            return Err(failure(ErrorKind::InvalidArgument, function, pc));
        }
        let (operation, endpoint, remote_offset, offset, len, guest_writes) =
            match id {
                Id::EdmaRead => (
                    Syscall::EdmaRead,
                    args[0],
                    args[1],
                    args[2],
                    args[3],
                    true,
                ),
                Id::EdmaWrite => (
                    Syscall::EdmaWrite,
                    args[0],
                    args[1],
                    args[2],
                    args[3],
                    false,
                ),
                Id::EpipeReceive => {
                    (Syscall::EpipeReceive, args[0], 0, args[1], args[2], true)
                }
                Id::EpipeSend => {
                    (Syscall::EpipeSend, args[0], 0, args[1], args[2], false)
                }
                _ => {
                    return Err(failure(
                        ErrorKind::UnsupportedSyscall,
                        function,
                        pc,
                    ));
                }
            };
        let memory = memory_range(offset, len, memory_len, function, pc)?;
        let request = match operation {
            Syscall::EdmaRead | Syscall::EdmaWrite => SyscallRequest::Edma {
                endpoint,
                memory,
                operation,
                remote_offset,
            },
            Syscall::EpipeReceive | Syscall::EpipeSend => {
                SyscallRequest::Epipe {
                    memory,
                    operation,
                    pipe: endpoint,
                }
            }
        };
        Ok(Self {
            guest_writes,
            request,
        })
    }
}

fn memory_range(
    offset: u64,
    len: u64,
    memory_len: usize,
    function: u32,
    pc: u32,
) -> Result<Range<usize>> {
    let start = usize::try_from(offset)
        .map_err(|_| failure(ErrorKind::InvalidArgument, function, pc))?;
    let len = usize::try_from(len)
        .map_err(|_| failure(ErrorKind::InvalidArgument, function, pc))?;
    let end = start
        .checked_add(len)
        .filter(|end| *end <= memory_len)
        .ok_or_else(|| failure(ErrorKind::MemoryOutOfBounds, function, pc))?;
    Ok(start..end)
}

#[inline]
fn failure(kind: ErrorKind, function: u32, pc: u32) -> Error {
    Error::new(kind, function, pc)
}

#[cfg(test)]
mod tests {
    use crate::{PAGE_SIZE, portable::memory::Memory};

    use super::*;

    #[derive(Default)]
    struct RecordingHost {
        overflow: bool,
        read: bool,
        write: bool,
    }

    impl Host for RecordingHost {
        fn syscall(
            &mut self,
            request: SyscallRequest,
            memory: SyscallBuffer<'_>,
            _function: u32,
            _pc: u32,
        ) -> Result<u64> {
            self.read |= matches!(&memory, SyscallBuffer::GuestRead(_));
            self.write |= matches!(&memory, SyscallBuffer::GuestWrite(_));
            if let SyscallBuffer::GuestWrite(bytes) = memory {
                bytes.fill(0x5a);
            }
            Ok(request.len() as u64 + u64::from(self.overflow))
        }
    }

    #[test]
    fn adapted_hosts_are_complete_work_providers() {
        fn work_host<H>(host: H) -> H
        where
            H: crate::WorkHost,
        {
            host
        }

        let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
        let mut adapter = work_host(HostAdapter::new(RecordingHost::default()));

        assert!(Host::supports_portable(&adapter, Id::EpipeSend));
        assert!(PortableHost::supports(&adapter, Id::EpipeSend));
        assert_eq!(
            Host::portable_call(
                &mut adapter,
                Id::EpipeSend,
                &[7, 16, 3],
                &mut memory,
                2,
                3,
            )
            .unwrap(),
            3
        );
        assert!(adapter.host().read);
    }

    #[test]
    fn core_calls_preserve_direction_and_zero_copy_memory() {
        let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
        let mut adapter = HostAdapter::new(RecordingHost::default());

        assert_eq!(
            adapter
                .call(Id::EdmaRead, &[4, 8, 16, 3], &mut memory, 2, 3)
                .unwrap(),
            3
        );
        assert_eq!(memory.read(16, 3, 2, 3).unwrap(), &[0x5a; 3]);
        assert!(adapter.host().write);
        adapter
            .call(Id::EpipeSend, &[7, 16, 3], &mut memory, 2, 4)
            .unwrap();
        assert!(adapter.host().read);
    }

    #[test]
    fn unsupported_bad_ranges_and_host_overflow_fail_closed() {
        let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
        let mut adapter = HostAdapter::new(RecordingHost {
            overflow: true,
            ..RecordingHost::default()
        });

        assert_eq!(
            adapter
                .call(Id::RuntimeWake, &[0], &mut memory, 8, 9)
                .unwrap_err()
                .kind(),
            ErrorKind::UnsupportedSyscall
        );
        assert_eq!(
            adapter
                .call(
                    Id::EpipeReceive,
                    &[1, PAGE_SIZE as u64, 1],
                    &mut memory,
                    8,
                    10,
                )
                .unwrap_err()
                .kind(),
            ErrorKind::MemoryOutOfBounds
        );
        assert_eq!(
            adapter
                .call(Id::EpipeSend, &[1, 0, 1], &mut memory, 8, 11)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidArgument
        );
    }
}
