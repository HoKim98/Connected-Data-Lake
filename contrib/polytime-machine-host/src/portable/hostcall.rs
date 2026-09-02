use core::ops::Range;

use polyasm::Syscall;
use polyasm_format::syscall::{self, Id};

use ::polytime_core::portable::error::{Error, ErrorKind, Result};
use ::polytime_core::portable::site::Site;
use ::wasm_direct_core::primitive::BigPrimitive;

use crate::{
    portable::memory::PortableGuestMemory,
    syscall::{Host, SyscallBuffer, SyscallRequest},
};

/// A closed, numeric PolyASM-machine host-operation provider.
pub trait PortableHost {
    /// Executes one validated operation using only its stable numeric ID.
    fn call(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        site: Option<Site>,
    ) -> Result<u64>;

    /// Returns whether this provider implements `id`.
    fn supports(&self, id: Id) -> bool;

    /// Executes one operation the caller has already admitted.
    ///
    /// The default forwards to [`Self::call`], which checks everything
    /// itself. An implementor overrides this to drop a check the caller
    /// already made, which saves the second look on a dispatch that takes
    /// one per host call.
    ///
    /// The default forwarding is sound on its own; the obligation belongs to
    /// every override, which is where the checks stop being made.
    ///
    /// # Safety
    ///
    /// The caller has proven the provider serves `id`, that `args` carries
    /// the arity and the scalar domain the descriptor for `id` declares, and
    /// that `memory` is the guest memory whose extents every range in `args`
    /// is validated against. Overriding this opens the authority to act on
    /// those without looking, so a caller that has not looked hands an
    /// implementor values nothing checked.
    #[inline(always)]
    unsafe fn call_admitted(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        site: Option<Site>,
    ) -> Result<u64> {
        self.call(id, args, memory, site)
    }

    #[inline(always)]
    fn transfer_admitted<const ID: u8>(
        &mut self,
        endpoint: u64,
        remote_offset: u64,
        offset: usize,
        bytes: *mut u8,
        len: usize,
        memory: &mut dyn PortableGuestMemory,
        site: Option<Site>,
    ) -> Result<u64> {
        let request =
            transfer_request::<ID>(endpoint, remote_offset, offset, len);
        let buffer = unsafe { transfer_buffer::<ID>(bytes, len) };
        self.transfer(request, buffer, memory, site)
    }

    #[inline]
    fn transfer(
        &mut self,
        request: SyscallRequest,
        buffer: SyscallBuffer<'_>,
        memory: &mut dyn PortableGuestMemory,
        site: Option<Site>,
    ) -> Result<u64> {
        drop(buffer);
        let range = request.memory();
        let offset = u64::from_usize(range.start);
        let len = u64::from_usize(range.len());
        let (id, args, arity) = match &request {
            SyscallRequest::Edma {
                endpoint,
                operation,
                remote_offset,
                ..
            } => {
                let id = match operation {
                    Syscall::EdmaRead => Id::EdmaRead,
                    _ => Id::EdmaWrite,
                };
                (id, [*endpoint, *remote_offset, offset, len], 4)
            }
            SyscallRequest::Epipe {
                operation, pipe, ..
            } => {
                let id = match operation {
                    Syscall::EpipeReceive => Id::EpipeReceive,
                    _ => Id::EpipeSend,
                };
                (id, [*pipe, offset, len, 0], 3)
            }
        };
        let args = args
            .get(..arity)
            .ok_or_else(|| failure(ErrorKind::InvalidArgument, site))?;
        self.call(id, args, memory, site)
    }
}

#[inline]
pub const fn transfer_writes(id: u8) -> bool {
    matches!(
        transfer_syscall(id),
        Syscall::EdmaRead | Syscall::EpipeReceive
    )
}

#[inline]
const fn transfer_syscall(id: u8) -> Syscall {
    match id {
        0 => Syscall::EdmaRead,
        1 => Syscall::EdmaWrite,
        2 => Syscall::EpipeReceive,
        _ => Syscall::EpipeSend,
    }
}

#[inline(always)]
fn transfer_request<const ID: u8>(
    endpoint: u64,
    remote_offset: u64,
    offset: usize,
    len: usize,
) -> SyscallRequest {
    let memory = offset..offset.saturating_add(len);
    let operation = transfer_syscall(ID);
    if ID < 2 {
        SyscallRequest::Edma {
            endpoint,
            memory,
            operation,
            remote_offset,
        }
    } else {
        SyscallRequest::Epipe {
            memory,
            operation,
            pipe: endpoint,
        }
    }
}

#[inline(always)]
unsafe fn transfer_buffer<'memory, const ID: u8>(
    bytes: *mut u8,
    len: usize,
) -> SyscallBuffer<'memory> {
    if transfer_writes(ID) {
        SyscallBuffer::GuestWrite(unsafe {
            ::core::slice::from_raw_parts_mut(bytes, len)
        })
    } else {
        SyscallBuffer::GuestRead(unsafe {
            ::core::slice::from_raw_parts(bytes, len)
        })
    }
}

impl<T> PortableHost for &mut T
where
    T: PortableHost + ?Sized,
{
    #[inline]
    fn supports(&self, id: Id) -> bool {
        T::supports(*self, id)
    }

    #[inline(always)]
    unsafe fn call_admitted(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        site: Option<Site>,
    ) -> Result<u64> {
        // SAFETY: the obligation is forwarded whole to this caller.
        unsafe { T::call_admitted(*self, id, args, memory, site) }
    }

    #[inline(always)]
    fn transfer_admitted<const ID: u8>(
        &mut self,
        endpoint: u64,
        remote_offset: u64,
        offset: usize,
        bytes: *mut u8,
        len: usize,
        memory: &mut dyn PortableGuestMemory,
        site: Option<Site>,
    ) -> Result<u64> {
        T::transfer_admitted::<ID>(
            *self,
            endpoint,
            remote_offset,
            offset,
            bytes,
            len,
            memory,
            site,
        )
    }

    #[inline]
    fn call(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        site: Option<Site>,
    ) -> Result<u64> {
        T::call(*self, id, args, memory, site)
    }

    #[inline(always)]
    fn transfer(
        &mut self,
        request: SyscallRequest,
        buffer: SyscallBuffer<'_>,
        memory: &mut dyn PortableGuestMemory,
        site: Option<Site>,
    ) -> Result<u64> {
        T::transfer(*self, request, buffer, memory, site)
    }
}

/// Adapts the core eDMA/ePipe [`Host`] ABI to numeric PolyASM host calls.
///
/// The adapter also forwards [`Host`] itself, so wrapping any eDMA/ePipe
/// provider yields one value that satisfies both [`Host`] and [`PortableHost`]
/// (which is what `polytime`'s `WorkHost` is a blanket alias for), and
/// can back a graph-unit work lifecycle and its linked PolyASM fallback at the
/// same time.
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
        site: Option<Site>,
    ) -> Result<u64> {
        self.host.syscall(request, memory, site)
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
        site: Option<Site>,
    ) -> Result<u64> {
        self.host.portable_call(id, args, memory, site)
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

    #[inline(always)]
    fn call(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        site: Option<Site>,
    ) -> Result<u64> {
        self.host.portable_call(id, args, memory, site)
    }

    #[inline(always)]
    unsafe fn call_admitted(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        site: Option<Site>,
    ) -> Result<u64> {
        // SAFETY: the obligation is forwarded whole to this caller.
        unsafe { self.host.portable_call_admitted(id, args, memory, site) }
    }

    #[inline(always)]
    fn transfer_admitted<const ID: u8>(
        &mut self,
        endpoint: u64,
        remote_offset: u64,
        offset: usize,
        bytes: *mut u8,
        len: usize,
        _memory: &mut dyn PortableGuestMemory,
        site: Option<Site>,
    ) -> Result<u64> {
        let request =
            transfer_request::<ID>(endpoint, remote_offset, offset, len);
        let buffer = unsafe { transfer_buffer::<ID>(bytes, len) };
        let transferred = self.host.syscall(request, buffer, site)?;
        if transferred > u64::from_usize(len) {
            return Err(failure(ErrorKind::InvalidArgument, site));
        }
        Ok(transferred)
    }

    #[inline(always)]
    fn transfer(
        &mut self,
        request: SyscallRequest,
        buffer: SyscallBuffer<'_>,
        _memory: &mut dyn PortableGuestMemory,
        site: Option<Site>,
    ) -> Result<u64> {
        let len = u64::from_usize(buffer.len());
        let transferred = self.host.syscall(request, buffer, site)?;
        if transferred > len {
            return Err(failure(ErrorKind::InvalidArgument, site));
        }
        Ok(transferred)
    }
}

#[inline]
pub const fn supports_host(id: Id) -> bool {
    matches!(
        id,
        Id::EdmaRead | Id::EdmaWrite | Id::EpipeReceive | Id::EpipeSend
    )
}

#[inline(always)]
pub fn call_host<H>(
    host: &mut H,
    id: Id,
    args: &[u64],
    memory: &mut dyn PortableGuestMemory,
    site: Option<Site>,
) -> Result<u64>
where
    H: Host + ?Sized,
{
    let transfer = Transfer::new(id, args, memory.len(), site)?;
    let range = transfer.request.memory();
    let len = range.len();
    let transferred = if transfer.guest_writes {
        let bytes = memory.write(u64::from_usize(range.start), len, site)?;
        host.syscall(transfer.request, SyscallBuffer::GuestWrite(bytes), site)?
    } else {
        let bytes = memory.read(u64::from_usize(range.start), len, site)?;
        host.syscall(transfer.request, SyscallBuffer::GuestRead(bytes), site)?
    };
    if transferred > u64::from_usize(len) {
        return Err(failure(ErrorKind::InvalidArgument, site));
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
        site: Option<Site>,
    ) -> Result<u64> {
        Err(failure(ErrorKind::UnsupportedSyscall, site))
    }
}

impl Host for UnsupportedPortableHost {
    fn syscall(
        &mut self,
        _request: SyscallRequest,
        _memory: SyscallBuffer<'_>,
        site: Option<Site>,
    ) -> Result<u64> {
        Err(failure(ErrorKind::UnsupportedSyscall, site))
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
        site: Option<Site>,
    ) -> Result<Self> {
        let descriptor = syscall::by_id(id.to_byte())
            .ok_or_else(|| failure(ErrorKind::UnsupportedSyscall, site))?;
        if args.len() != descriptor.params().len() {
            return Err(failure(ErrorKind::InvalidArgument, site));
        }
        let (operation, endpoint, remote_offset, offset, len, guest_writes) =
            match (id, args) {
                (Id::EdmaRead, &[endpoint, remote_offset, offset, len, ..]) => {
                    (
                        Syscall::EdmaRead,
                        endpoint,
                        remote_offset,
                        offset,
                        len,
                        true,
                    )
                }
                (
                    Id::EdmaWrite,
                    &[endpoint, remote_offset, offset, len, ..],
                ) => (
                    Syscall::EdmaWrite,
                    endpoint,
                    remote_offset,
                    offset,
                    len,
                    false,
                ),
                (Id::EpipeReceive, &[pipe, offset, len, ..]) => {
                    (Syscall::EpipeReceive, pipe, 0, offset, len, true)
                }
                (Id::EpipeSend, &[pipe, offset, len, ..]) => {
                    (Syscall::EpipeSend, pipe, 0, offset, len, false)
                }
                (
                    Id::EdmaRead
                    | Id::EdmaWrite
                    | Id::EpipeReceive
                    | Id::EpipeSend,
                    _,
                ) => {
                    return Err(failure(ErrorKind::InvalidArgument, site));
                }
                _ => {
                    return Err(failure(ErrorKind::UnsupportedSyscall, site));
                }
            };
        let memory = memory_range(offset, len, memory_len, site)?;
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
    site: Option<Site>,
) -> Result<Range<usize>> {
    let start = usize::try_from(offset)
        .map_err(|_| failure(ErrorKind::InvalidArgument, site))?;
    let len = usize::try_from(len)
        .map_err(|_| failure(ErrorKind::InvalidArgument, site))?;
    let end = start
        .checked_add(len)
        .filter(|end| *end <= memory_len)
        .ok_or_else(|| failure(ErrorKind::MemoryOutOfBounds, site))?;
    Ok(start..end)
}

#[inline]
fn failure(kind: ErrorKind, site: Option<Site>) -> Error {
    Error::in_site(kind, site)
}

#[cfg(test)]
mod tests {
    use ::wasm_direct_core::primitive::BigPrimitive;

    use crate::consts::GUEST_PAGE_BYTES as PAGE_SIZE;

    use super::*;
    use crate::portable::memory::Memory;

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
            _site: Option<Site>,
        ) -> Result<u64> {
            self.read |= matches!(&memory, SyscallBuffer::GuestRead(_));
            self.write |= matches!(&memory, SyscallBuffer::GuestWrite(_));
            if let SyscallBuffer::GuestWrite(bytes) = memory {
                bytes.fill(0x5a);
            }
            Ok(u64::from_usize(request.len()) + u64::from(self.overflow))
        }
    }

    #[test]
    fn adapted_hosts_are_complete_work_providers() {
        /// Holds a value to both host bounds at once.
        ///
        /// `polytime` names this pair `WorkHost` and gives it a
        /// blanket impl; the bound is spelled out here because the dependency
        /// runs the other way and this crate cannot name that alias.
        fn work_host<H>(host: H) -> H
        where
            H: Host + PortableHost,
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
                Some(Site::new(2, 3)),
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
                .call(
                    Id::EdmaRead,
                    &[4, 8, 16, 3],
                    &mut memory,
                    Some(Site::new(2, 3))
                )
                .unwrap(),
            3
        );
        assert_eq!(
            memory.read(16, 3, Some(Site::new(2, 3))).unwrap(),
            &[0x5a; 3]
        );
        assert!(adapter.host().write);
        adapter
            .call(
                Id::EpipeSend,
                &[7, 16, 3],
                &mut memory,
                Some(Site::new(2, 4)),
            )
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
                .call(Id::RuntimeWake, &[0], &mut memory, Some(Site::new(8, 9)))
                .unwrap_err()
                .kind(),
            ErrorKind::UnsupportedSyscall
        );
        assert_eq!(
            adapter
                .call(
                    Id::EpipeReceive,
                    &[1, u64::from_usize(PAGE_SIZE), 1],
                    &mut memory,
                    Some(Site::new(8, 10)),
                )
                .unwrap_err()
                .kind(),
            ErrorKind::MemoryOutOfBounds
        );
        assert_eq!(
            adapter
                .call(
                    Id::EpipeSend,
                    &[1, 0, 1],
                    &mut memory,
                    Some(Site::new(8, 11))
                )
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidArgument
        );
    }
}
