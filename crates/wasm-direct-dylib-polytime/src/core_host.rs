//! Numeric PolyASM-to-core host ABI used by the production gateway.
//!
//! Transplanted from `polytime-host`, which left the workspace. Its seat is
//! this crate because this is the boundary it describes: every reader of it
//! (the engine here, `hello-world-runner` and the `indis26-lakehouse-q6` pair)
//! reaches PolyASM through this crate, so the ABI lives with the
//! boundary rather than in a crate above it that only this side used.

use polyasm_format::{
    executable::{AbiParam, Extension, Purpose, ScalarType},
    syscall::{self, Id},
};
use polytime_machine_host::{
    Host, PortableGuestMemory, PortableHost, SyscallBuffer, SyscallRequest,
};
use wasm_direct_core::{primitive::U64Primitive, result::Result as CoreResult};

use crate::consts::CORE_IDS;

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
        site: Option<::polytime_core::portable::site::Site>,
    ) -> ::polytime_core::portable::error::Result<u64>;

    /// Executes a call whose availability is just verified by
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
    /// ambient execution context since that observation. Overriding this
    /// opens the authority to act without repeating the look.
    #[inline]
    unsafe fn call_supported(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        site: Option<::polytime_core::portable::site::Site>,
    ) -> ::polytime_core::portable::error::Result<u64> {
        self.call(id, args, memory, site)
    }

    /// Revokes every operation that may still retain guest memory.
    ///
    /// [`polytime_core::portable::error::ErrorKind::TerminationPending`] is the
    /// only result that may retain authority for a later call. Every other
    /// error must be returned only after revocation has completed.
    #[inline]
    fn finalize_work(
        &mut self,
        _cancelled: bool,
    ) -> ::polytime_core::portable::error::Result<()> {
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
        site: Option<::polytime_core::portable::site::Site>,
    ) -> ::polytime_core::portable::error::Result<u64> {
        Err(failure(
            ::polytime_core::portable::error::ErrorKind::UnsupportedSyscall,
            site,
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
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "core_host_with_abi",
        level = tracing::Level::INFO,
        skip(abi),
        err(Display),
    ))]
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

    #[inline(always)]
    unsafe fn call_admitted(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        site: Option<::polytime_core::portable::site::Site>,
    ) -> ::polytime_core::portable::error::Result<u64> {
        // SAFETY: the obligation is forwarded whole to this caller.
        unsafe { self.abi.call_supported(id, args, memory, site) }
    }

    #[inline(always)]
    #[cfg_attr(feature = "tracing-debug", ::tracing::instrument(
        name = "core_host_call",
        level = tracing::Level::INFO,
        skip(self, args, memory),
        err(Display),
    ))]
    fn call(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        site: Option<::polytime_core::portable::site::Site>,
    ) -> ::polytime_core::portable::error::Result<u64> {
        let direct_epipe_result =
            matches!(id, Id::EpipeReceive | Id::EpipeSend);
        let descriptor = if direct_epipe_result {
            if !self.abi.supports(id) {
                return Err(failure(
                    ::polytime_core::portable::error::ErrorKind::UnsupportedSyscall,
                    site,
                ));
            }
            if args.len() != 3 {
                return Err(failure(
                    ::polytime_core::portable::error::ErrorKind::InvalidArgument,
                    site,
                ));
            }
            None
        } else if id == Id::EpipeSpawnRaw {
            if !self.abi.supports(id) {
                return Err(failure(
                    ::polytime_core::portable::error::ErrorKind::UnsupportedSyscall,
                    site,
                ));
            }
            if args.len() != 8
                || (args[0] | args[1] | args[3] | args[5] | args[6] | args[7])
                    > u32::MAX.to_u64()
            {
                return Err(failure(
                    ::polytime_core::portable::error::ErrorKind::InvalidArgument,
                    site,
                ));
            }
            None
        } else {
            if !self.supports(id) {
                return Err(failure(
                    ::polytime_core::portable::error::ErrorKind::UnsupportedSyscall,
                    site,
                ));
            }
            let descriptor = syscall::by_id(id.to_byte()).ok_or_else(|| {
                failure(
                    ::polytime_core::portable::error::ErrorKind::UnsupportedSyscall,
                    site,
                )
            })?;
            if args.len() != descriptor.params().len()
                || descriptor.params().iter().zip(args).any(|(param, value)| {
                    !value_matches(param.at(ADDRESS_SLOT_WIDTH), *value)
                })
            {
                return Err(failure(
                    ::polytime_core::portable::error::ErrorKind::InvalidArgument,
                    site,
                ));
            }
            Some(descriptor)
        };
        // SAFETY: `supports` returned true above on this provider in this
        // synchronous call. Argument validation is pure and neither
        // changes the provider nor leaves the current execution context.
        let value = unsafe { self.abi.call_supported(id, args, memory, site)? };
        if direct_epipe_result {
            return Ok(value);
        }
        let Some(descriptor) = descriptor else {
            return if value <= u32::MAX.to_u64() {
                Ok(value)
            } else {
                Err(failure(
                    ::polytime_core::portable::error::ErrorKind::InvalidArgument,
                    site,
                ))
            };
        };
        match descriptor.returns() {
            [] if value == 0 => Ok(0),
            [::polyasm_format::syscall::Param::Scalar(param)]
                if value_matches(*param, value) =>
            {
                Ok(value)
            }
            _ => Err(failure(
                ::polytime_core::portable::error::ErrorKind::InvalidArgument,
                site,
            )),
        }
    }
}

/// The width this boundary reads an address slot at.
///
/// A registered import's address slots state no scalar, and the width that
/// fills them is the image's. Decoding fixes it: an image whose
/// imports disagree about their address width is refused before it loads, so
/// by the time a call arrives here the image has exactly one width and the
/// only question left is whether the value fits an address. The wider of the
/// two answers that for both, and reading it narrower would refuse a
/// sixty-four-bit image's own addresses.
const ADDRESS_SLOT_WIDTH: ::polyasm_format::syscall::PointerWidth =
    ::polyasm_format::syscall::PointerWidth::Bits64;

impl<A> Host for CorePortableHost<A>
where
    A: CoreAbi,
{
    portable_host_override!();

    #[inline]
    #[cfg_attr(feature = "tracing-debug", ::tracing::instrument(
        name = "core_finalize_work",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    fn finalize_work(
        &mut self,
        cancelled: bool,
    ) -> ::polytime_core::portable::error::Result<()> {
        self.abi.finalize_work(cancelled)
    }

    fn syscall(
        &mut self,
        _request: SyscallRequest,
        _memory: SyscallBuffer<'_>,
        site: Option<::polytime_core::portable::site::Site>,
    ) -> ::polytime_core::portable::error::Result<u64> {
        Err(failure(
            ::polytime_core::portable::error::ErrorKind::UnsupportedSyscall,
            site,
        ))
    }
}

#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "validate_core_inventory",
    level = tracing::Level::INFO,
    skip(),
    err(Display),
))]
fn validate_inventory() -> CoreResult<()> {
    for (index, id) in CORE_IDS.iter().copied().enumerate() {
        if syscall::by_id(id.to_byte()).is_none()
            || CORE_IDS.get(..index).is_some_and(|seen| seen.contains(&id))
        {
            refuse!(
                InvalidData,
                "invalid PolyASM numeric core inventory entry: {}",
                id.to_byte()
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
            refuse!(
                InvalidData,
                "unclassified PolyASM numeric host call: {}",
                descriptor.id().to_byte()
            )
        }
        if !crate::publish::PUBLISHED.contains(&descriptor.id().to_byte()) {
            refuse!(
                InvalidData,
                "this process publishes no entry symbol for PolyASM numeric \
                 host call {}, so no lowered guest that reaches it opens",
                descriptor.id().to_byte()
            )
        }
    }
    for named in crate::publish::PUBLISHED {
        if Id::from_byte(*named).is_none() {
            refuse!(
                InvalidData,
                "an entry symbol is published for PolyASM numeric host call \
                 {named}, which the closed table registers nothing under"
            )
        }
    }
    Ok(())
}

#[inline]
fn value_matches(param: AbiParam, value: u64) -> bool {
    if param.purpose != Purpose::Normal || param.struct_size.is_some() {
        return false;
    }
    match (param.ty, param.extension) {
        (ScalarType::I8, Extension::Unsigned) => value <= 1,
        (ScalarType::I32, Extension::None) => value <= u32::MAX.to_u64(),
        (ScalarType::I64, Extension::None) => true,
        _ => false,
    }
}

#[inline]
fn failure(
    kind: ::polytime_core::portable::error::ErrorKind,
    site: Option<::polytime_core::portable::site::Site>,
) -> ::polytime_core::portable::error::Error {
    ::polytime_core::portable::error::Error::in_site(
        ::polytime_core::portable::error::InSite { kind, site },
    )
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec::Vec;

    use super::*;
    use crate::consts::TEST_MEMORY_BYTES;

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
            _site: Option<::polytime_core::portable::site::Site>,
        ) -> ::polytime_core::portable::error::Result<u64> {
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
        let mut memory = TestMemory([0; TEST_MEMORY_BYTES]);

        for descriptor in syscall::DESCRIPTORS {
            assert!(!host.supports(descriptor.id()));
        }
        let error = host
            .call(
                Id::RuntimeCurrentId,
                &[],
                &mut memory,
                Some(::polytime_core::portable::site::Site {
                    function: 2,
                    pc: 3,
                }),
            )
            .unwrap_err();
        assert_eq!(
            error.kind(),
            ::polytime_core::portable::error::ErrorKind::UnsupportedSyscall
        );
    }

    #[test]
    fn explicit_provider_uses_only_closed_numeric_ids() {
        let mut host =
            CorePortableHost::with_abi(RecordingCoreAbi::default()).unwrap();
        let mut memory = TestMemory([0; TEST_MEMORY_BYTES]);

        assert_eq!(
            host.call(
                Id::RuntimeCurrentId,
                &[],
                &mut memory,
                Some(::polytime_core::portable::site::Site {
                    function: 2,
                    pc: 3,
                })
            )
            .unwrap(),
            7
        );
        assert_eq!(memory.0, [0; 16]);
        assert_eq!(host.abi().calls, [Id::RuntimeCurrentId]);

        assert!(!host.supports(Id::EdmaRead));
        let error = host
            .call(
                Id::EdmaRead,
                &[0, 0, 0, 0],
                &mut memory,
                Some(::polytime_core::portable::site::Site {
                    function: 2,
                    pc: 4,
                }),
            )
            .unwrap_err();
        assert_eq!(
            error.kind(),
            ::polytime_core::portable::error::ErrorKind::UnsupportedSyscall
        );
    }

    #[test]
    fn descriptor_arity_and_boolean_encoding_fail_before_provider() {
        let mut host =
            CorePortableHost::with_abi(RecordingCoreAbi::default()).unwrap();
        let mut memory = TestMemory([0; TEST_MEMORY_BYTES]);

        let error = host
            .call(
                Id::RuntimeCurrentId,
                &[0],
                &mut memory,
                Some(::polytime_core::portable::site::Site {
                    function: 5,
                    pc: 6,
                }),
            )
            .unwrap_err();
        assert_eq!(
            error.kind(),
            ::polytime_core::portable::error::ErrorKind::InvalidArgument
        );
        let error = host
            .call(
                Id::RuntimeAbort,
                &[u64::from(u32::MAX) + 1],
                &mut memory,
                Some(::polytime_core::portable::site::Site {
                    function: 5,
                    pc: 7,
                }),
            )
            .unwrap_err();
        assert_eq!(
            error.kind(),
            ::polytime_core::portable::error::ErrorKind::InvalidArgument
        );
        let error = host
            .call(
                Id::PipeReadRaw,
                &[0, 0, 0, 0, 2],
                &mut memory,
                Some(::polytime_core::portable::site::Site {
                    function: 5,
                    pc: 8,
                }),
            )
            .unwrap_err();
        assert_eq!(
            error.kind(),
            ::polytime_core::portable::error::ErrorKind::InvalidArgument
        );
        assert!(host.abi().calls.is_empty());
    }

    #[test]
    fn provider_results_must_match_the_declared_numeric_abi() {
        let mut memory = TestMemory([0; TEST_MEMORY_BYTES]);
        let mut host = CorePortableHost::with_abi(RecordingCoreAbi {
            calls: Vec::new(),
            result: Some(u64::from(u32::MAX) + 1),
        })
        .unwrap();

        let error = host
            .call(
                Id::RuntimeCurrentId,
                &[],
                &mut memory,
                Some(::polytime_core::portable::site::Site {
                    function: 5,
                    pc: 9,
                }),
            )
            .unwrap_err();
        assert_eq!(
            error.kind(),
            ::polytime_core::portable::error::ErrorKind::InvalidArgument
        );

        host.abi_mut().result = Some(1);
        let error = host
            .call(
                Id::RuntimeCurrentWake,
                &[],
                &mut memory,
                Some(::polytime_core::portable::site::Site {
                    function: 5,
                    pc: 10,
                }),
            )
            .unwrap_err();
        assert_eq!(
            error.kind(),
            ::polytime_core::portable::error::ErrorKind::InvalidArgument
        );
    }

    #[test]
    fn core_inventory_is_exactly_the_nontransport_format_inventory() {
        validate_inventory().unwrap();
        assert_eq!(CORE_IDS.len(), 31);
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

    /// One fixed aligned guest memory every test here drives.
    ///
    /// It came from a macro in `polytime-host`, which left the workspace with
    /// its one other expander, so a macro that is expanded once is written
    /// once instead. What it describes is the whole of what these tests need
    /// of a guest memory: a bounded window with out-of-bounds reported rather
    /// than trapped.
    #[repr(align(8))]
    struct TestMemory([u8; TEST_MEMORY_BYTES]);

    impl TestMemory {
        /// Answers the byte range one access names, or refuses it.
        fn span(
            address: u64,
            len: usize,
            site: Option<::polytime_core::portable::site::Site>,
        ) -> ::polytime_core::portable::error::Result<(usize, usize)> {
            let out = || {
                failure(
                    ::polytime_core::portable::error::ErrorKind::MemoryOutOfBounds,
                    site,
                )
            };
            let start = usize::try_from(address).map_err(|_| out())?;
            let end = start.checked_add(len).ok_or_else(out)?;
            Ok((start, end))
        }
    }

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
            site: Option<::polytime_core::portable::site::Site>,
        ) -> ::polytime_core::portable::error::Result<&[u8]> {
            let (start, end) = Self::span(address, len, site)?;
            self.0.get(start..end).ok_or_else(|| {
                failure(
                    ::polytime_core::portable::error::ErrorKind::MemoryOutOfBounds,
                    site,
                )
            })
        }

        fn write(
            &mut self,
            address: u64,
            len: usize,
            site: Option<::polytime_core::portable::site::Site>,
        ) -> ::polytime_core::portable::error::Result<&mut [u8]> {
            let (start, end) = Self::span(address, len, site)?;
            self.0.get_mut(start..end).ok_or_else(|| {
                failure(
                    ::polytime_core::portable::error::ErrorKind::MemoryOutOfBounds,
                    site,
                )
            })
        }
    }
}

/// Converts a location-aware PolyASM result into the common core result.
///
/// The runtime owns the category mapping, so a trapped work handle and this
/// boundary cannot disagree about what a PolyASM failure means.
///
/// The category is all the core result keeps, so the whole of what the PolyASM
/// value says goes out here, where the value still holds it: the record, the
/// instruction, and the place in the tree that refused.
#[inline]
pub fn map_result<T>(
    result: ::polytime_core::portable::error::Result<T>,
) -> ::wasm_direct_core::result::Result<T> {
    result.map_err(|error| {
        #[cfg(feature = "tracing")]
        ::tracing::error!("polytime: {error}");
        error.into()
    })
}
