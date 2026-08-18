//! Numeric PolyASM-to-core host ABI used by the production gateway.

use polyasm_runtime::{
    Host, PortableGuestMemory, PortableHost, SyscallBuffer, SyscallRequest,
    polyasm::polyasm_format::{
        pulley::{AbiExtension, AbiPurpose, AbiType},
        syscall::{self, Id},
    },
};
use wasm_direct_core::{error::bail, result::Result as CoreResult};

/// The complete non-transport core import inventory.
///
/// Transport calls use [`Host::syscall`] and are intentionally absent. A
/// provider cannot make those calls appear as portable core calls.
pub(crate) const CORE_IDS: &[Id] = &[
    Id::RuntimeAbort,
    Id::RuntimeWake,
    Id::RuntimeCurrentWake,
    Id::RuntimeCurrentId,
    Id::PipePreadRaw,
    Id::PipePwriteRaw,
    Id::PipeCopyPiped,
    Id::PipeClose,
    Id::PipeGetMaxPipeSize,
    Id::PipeGetPipeSize,
    Id::PipeReadRaw,
    Id::PipeWriteRaw,
    Id::SocketRecvRaw,
    Id::SocketSendRaw,
    Id::FilesystemOpenFileRaw,
    Id::FilesystemOpenFileWithStatxRaw,
    Id::FilesystemStatxRaw,
    Id::FilesystemMkdirRaw,
    Id::FilesystemUnlinkRaw,
    Id::FilesystemFsync,
    Id::FilesystemRmdirRaw,
    Id::FilesystemStreamListdirRaw,
    Id::ClockWallClockNowRaw,
    Id::ClockFillRandomRaw,
    Id::EpipeRunHostRaw,
    Id::EpipeSpawnRaw,
];

/// An implementation of the closed numeric core ABI.
///
/// Implementations receive guest offsets, never ambient native pointers, and
/// must access guest data through [`PortableGuestMemory`]. This makes memory
/// authority explicit and keeps providers independent from a specific
/// wasm-direct runtime or its thread-local guest context.
pub trait CoreAbi {
    /// Executes one supported numeric core call.
    fn call(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> polyasm_runtime::Result<u64>;

    /// Executes a call whose availability was just verified by
    /// [`CoreAbi::supports`].
    ///
    /// The default preserves the independently checked [`CoreAbi::call`]
    /// boundary. Providers may override this only when repeating their
    /// availability check would add work to the same synchronous dispatch.
    ///
    /// # Safety
    ///
    /// The caller must have observed `supports(id) == true` on this provider
    /// in the same thread and must not have changed the provider or its
    /// ambient execution context since that observation.
    #[inline]
    unsafe fn call_supported(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> polyasm_runtime::Result<u64> {
        self.call(id, args, memory, function, pc)
    }

    /// Revokes every operation that may still retain guest memory.
    ///
    /// [`polyasm_runtime::ErrorKind::TerminationPending`] is the only result
    /// that may retain authority for a later call. Every other error must be
    /// returned only after revocation has completed.
    #[inline]
    fn finalize_work(
        &mut self,
        _cancelled: bool,
    ) -> polyasm_runtime::Result<()> {
        Ok(())
    }

    /// Returns whether this provider implements one numeric core call.
    fn supports(&self, id: Id) -> bool;
}

/// A core provider that deliberately exposes no optional host functionality.
///
/// It is the default so constructing a host without an explicit provider can
/// never advertise or execute an unavailable operating-system capability.
#[derive(Copy, Clone, Debug, Default)]
pub struct UnavailableCoreAbi;

impl CoreAbi for UnavailableCoreAbi {
    #[inline]
    fn call(
        &mut self,
        _id: Id,
        _args: &[u64],
        _memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> polyasm_runtime::Result<u64> {
        Err(failure(
            polyasm_runtime::ErrorKind::UnsupportedSyscall,
            function,
            pc,
        ))
    }

    #[inline]
    fn supports(&self, _id: Id) -> bool {
        false
    }
}

/// A verified numeric dispatch boundary for an explicit core ABI provider.
#[derive(Clone, Debug)]
pub struct CorePortableHost<A = UnavailableCoreAbi> {
    abi: A,
}

impl CorePortableHost<UnavailableCoreAbi> {
    /// Builds a fail-closed host with no implicit operating-system provider.
    ///
    /// Use [`CorePortableHost::with_abi`] to install an implementation. The
    /// result remains fallible so every construction path independently
    /// validates the closed numeric inventory against the bytecode format.
    #[inline]
    pub fn new() -> CoreResult<Self> {
        Self::with_abi(UnavailableCoreAbi)
    }
}

impl<A> CorePortableHost<A> {
    /// Builds a gateway around an explicit core ABI provider.
    pub fn with_abi(abi: A) -> CoreResult<Self> {
        validate_inventory()?;
        Ok(Self { abi })
    }

    /// Returns the installed core ABI provider.
    #[inline]
    pub const fn abi(&self) -> &A {
        &self.abi
    }

    /// Returns the installed core ABI provider mutably.
    #[inline]
    pub const fn abi_mut(&mut self) -> &mut A {
        &mut self.abi
    }

    /// Consumes the gateway and returns its provider.
    #[inline]
    pub fn into_abi(self) -> A {
        self.abi
    }

    #[inline]
    fn is_core_id(id: Id) -> bool {
        CORE_IDS.contains(&id)
    }
}

impl<A> PortableHost for CorePortableHost<A>
where
    A: CoreAbi,
{
    #[inline]
    fn supports(&self, id: Id) -> bool {
        Self::is_core_id(id) && self.abi.supports(id)
    }

    fn call(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> polyasm_runtime::Result<u64> {
        if !self.supports(id) {
            return Err(failure(
                polyasm_runtime::ErrorKind::UnsupportedSyscall,
                function,
                pc,
            ));
        }
        let descriptor = syscall::by_id(id as u8).ok_or_else(|| {
            failure(
                polyasm_runtime::ErrorKind::UnsupportedSyscall,
                function,
                pc,
            )
        })?;
        if args.len() != descriptor.params().len()
            || descriptor
                .params()
                .iter()
                .zip(args)
                .any(|(param, value)| !value_matches(*param, *value))
        {
            return Err(failure(
                polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        }
        // SAFETY: `supports` returned true above on this provider in this
        // synchronous call. Descriptor validation is pure and neither
        // changes the provider nor leaves the current execution context.
        let value =
            unsafe { self.abi.call_supported(id, args, memory, function, pc)? };
        match descriptor.returns() {
            [] if value == 0 => Ok(0),
            [param] if value_matches(*param, value) => Ok(value),
            _ => Err(failure(
                polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            )),
        }
    }
}

impl<A> Host for CorePortableHost<A>
where
    A: CoreAbi,
{
    #[inline]
    fn finalize_work(
        &mut self,
        cancelled: bool,
    ) -> polyasm_runtime::Result<()> {
        self.abi.finalize_work(cancelled)
    }

    fn syscall(
        &mut self,
        _request: SyscallRequest,
        _memory: SyscallBuffer<'_>,
        function: u32,
        pc: u32,
    ) -> polyasm_runtime::Result<u64> {
        Err(failure(
            polyasm_runtime::ErrorKind::UnsupportedSyscall,
            function,
            pc,
        ))
    }

    #[inline]
    fn supports_portable(&self, id: Id) -> bool {
        PortableHost::supports(self, id)
    }

    #[inline]
    fn portable_call(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> polyasm_runtime::Result<u64> {
        PortableHost::call(self, id, args, memory, function, pc)
    }
}

fn validate_inventory() -> CoreResult<()> {
    for (index, id) in CORE_IDS.iter().copied().enumerate() {
        if syscall::by_id(id as u8).is_none() || CORE_IDS[..index].contains(&id)
        {
            bail!(
                InvalidData,
                "invalid PolyASM numeric core inventory entry: {}",
                id as u8
            )
        }
    }
    for descriptor in syscall::DESCRIPTORS {
        let is_transport = matches!(
            descriptor.id(),
            Id::EdmaRead
                | Id::EdmaWrite
                | Id::EpipeReceive
                | Id::EpipeSend
                | Id::EpipeHostSubmit
        );
        if CORE_IDS.contains(&descriptor.id()) == is_transport {
            bail!(
                InvalidData,
                "unclassified PolyASM numeric host call: {}",
                descriptor.id() as u8
            )
        }
    }
    Ok(())
}

#[inline]
fn value_matches(
    param: polyasm_runtime::polyasm::polyasm_format::pulley::AbiParam,
    value: u64,
) -> bool {
    if param.purpose() != AbiPurpose::Normal || param.struct_size() != 0 {
        return false;
    }
    match (param.ty(), param.extension()) {
        (AbiType::I8, AbiExtension::Unsigned) => value <= 1,
        (AbiType::I32, AbiExtension::None) => value <= u32::MAX as u64,
        (AbiType::I64, AbiExtension::None) => true,
        _ => false,
    }
}

#[inline]
fn failure(
    kind: polyasm_runtime::ErrorKind,
    function: u32,
    pc: u32,
) -> polyasm_runtime::Error {
    polyasm_runtime::Error::new(kind, function, pc)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec::Vec;

    use super::*;

    #[derive(Clone, Debug, Default)]
    struct RecordingCoreAbi {
        calls: Vec<Id>,
        result: Option<u64>,
    }

    impl CoreAbi for RecordingCoreAbi {
        fn call(
            &mut self,
            id: Id,
            _args: &[u64],
            _memory: &mut dyn PortableGuestMemory,
            _function: u32,
            _pc: u32,
        ) -> polyasm_runtime::Result<u64> {
            self.calls.push(id);
            if let Some(result) = self.result {
                return Ok(result);
            }
            match id {
                Id::RuntimeCurrentId => Ok(7),
                _ => Ok(0),
            }
        }

        fn supports(&self, _id: Id) -> bool {
            true
        }
    }

    #[test]
    fn default_host_has_no_ambient_capabilities() {
        let mut host = CorePortableHost::new().unwrap();
        let mut memory = TestMemory([0; 16]);

        for descriptor in syscall::DESCRIPTORS {
            assert!(!host.supports(descriptor.id()));
        }
        let error = host
            .call(Id::RuntimeCurrentId, &[], &mut memory, 2, 3)
            .unwrap_err();
        assert_eq!(
            error.kind(),
            polyasm_runtime::ErrorKind::UnsupportedSyscall
        );
    }

    #[test]
    fn explicit_provider_uses_only_closed_numeric_ids() {
        let mut host =
            CorePortableHost::with_abi(RecordingCoreAbi::default()).unwrap();
        let mut memory = TestMemory([0; 16]);

        assert_eq!(
            host.call(Id::RuntimeCurrentId, &[], &mut memory, 2, 3,)
                .unwrap(),
            7
        );
        assert_eq!(memory.0, [0; 16]);
        assert_eq!(host.abi().calls, [Id::RuntimeCurrentId]);

        assert!(!host.supports(Id::EdmaRead));
        let error = host
            .call(Id::EdmaRead, &[0, 0, 0, 0], &mut memory, 2, 4)
            .unwrap_err();
        assert_eq!(
            error.kind(),
            polyasm_runtime::ErrorKind::UnsupportedSyscall
        );
    }

    #[test]
    fn descriptor_arity_and_boolean_encoding_fail_before_provider() {
        let mut host =
            CorePortableHost::with_abi(RecordingCoreAbi::default()).unwrap();
        let mut memory = TestMemory([0; 16]);

        let error = host
            .call(Id::RuntimeCurrentId, &[0], &mut memory, 5, 6)
            .unwrap_err();
        assert_eq!(error.kind(), polyasm_runtime::ErrorKind::InvalidArgument);
        let error = host
            .call(
                Id::RuntimeAbort,
                &[u64::from(u32::MAX) + 1],
                &mut memory,
                5,
                7,
            )
            .unwrap_err();
        assert_eq!(error.kind(), polyasm_runtime::ErrorKind::InvalidArgument);
        let error = host
            .call(Id::PipeReadRaw, &[0, 0, 0, 0, 2], &mut memory, 5, 8)
            .unwrap_err();
        assert_eq!(error.kind(), polyasm_runtime::ErrorKind::InvalidArgument);
        assert!(host.abi().calls.is_empty());
    }

    #[test]
    fn provider_results_must_match_the_declared_numeric_abi() {
        let mut memory = TestMemory([0; 16]);
        let mut host = CorePortableHost::with_abi(RecordingCoreAbi {
            calls: Vec::new(),
            result: Some(u64::from(u32::MAX) + 1),
        })
        .unwrap();

        let error = host
            .call(Id::RuntimeCurrentId, &[], &mut memory, 5, 9)
            .unwrap_err();
        assert_eq!(error.kind(), polyasm_runtime::ErrorKind::InvalidArgument);

        host.abi_mut().result = Some(1);
        let error = host
            .call(Id::RuntimeCurrentWake, &[], &mut memory, 5, 10)
            .unwrap_err();
        assert_eq!(error.kind(), polyasm_runtime::ErrorKind::InvalidArgument);
    }

    #[test]
    fn core_inventory_is_exactly_the_nontransport_format_inventory() {
        validate_inventory().unwrap();
        assert_eq!(CORE_IDS.len(), 26);
        for descriptor in syscall::DESCRIPTORS {
            let expected = !matches!(
                descriptor.id(),
                Id::EdmaRead
                    | Id::EdmaWrite
                    | Id::EpipeReceive
                    | Id::EpipeSend
                    | Id::EpipeHostSubmit
            );
            assert_eq!(CORE_IDS.contains(&descriptor.id()), expected);
        }
    }

    #[repr(align(8))]
    struct TestMemory([u8; 16]);

    impl PortableGuestMemory for TestMemory {
        fn linear_base_ptr(&self) -> *const u8 {
            self.0.as_ptr()
        }

        fn linear_base_mut_ptr(&mut self) -> *mut u8 {
            self.0.as_mut_ptr()
        }

        fn len(&self) -> usize {
            self.0.len()
        }

        fn read(
            &self,
            address: u64,
            len: usize,
            function: u32,
            pc: u32,
        ) -> polyasm_runtime::Result<&[u8]> {
            let start = usize::try_from(address).map_err(|_| {
                failure(
                    polyasm_runtime::ErrorKind::MemoryOutOfBounds,
                    function,
                    pc,
                )
            })?;
            let end = start.checked_add(len).ok_or_else(|| {
                failure(
                    polyasm_runtime::ErrorKind::MemoryOutOfBounds,
                    function,
                    pc,
                )
            })?;
            self.0.get(start..end).ok_or_else(|| {
                failure(
                    polyasm_runtime::ErrorKind::MemoryOutOfBounds,
                    function,
                    pc,
                )
            })
        }

        fn write(
            &mut self,
            address: u64,
            len: usize,
            function: u32,
            pc: u32,
        ) -> polyasm_runtime::Result<&mut [u8]> {
            let start = usize::try_from(address).map_err(|_| {
                failure(
                    polyasm_runtime::ErrorKind::MemoryOutOfBounds,
                    function,
                    pc,
                )
            })?;
            let end = start.checked_add(len).ok_or_else(|| {
                failure(
                    polyasm_runtime::ErrorKind::MemoryOutOfBounds,
                    function,
                    pc,
                )
            })?;
            self.0.get_mut(start..end).ok_or_else(|| {
                failure(
                    polyasm_runtime::ErrorKind::MemoryOutOfBounds,
                    function,
                    pc,
                )
            })
        }
    }
}
