//! Numeric PolyASM-to-core host ABI used by the production gateway.
//!
//! Transplanted from `polytime-host`, which left the workspace. Its seat is
//! this crate because this is the boundary it describes: every reader of it
//! (the engine here and `wasm-direct-example-hello-world`)
//! reaches PolyASM through this crate, so the ABI lives with the
//! boundary rather than in a crate above it that only this side used.

use polyasm_format::{
    executable::{AbiParam, Extension, Purpose, ScalarType},
    syscall::{self, Id},
};
use polytime_core::portable::{
    error::{Error, ErrorKind, InSite, Result as PortableResult},
    site::Site,
};
use polytime_machine_host::{
    Host, PortableGuestMemory, PortableHost, SyscallBuffer, SyscallRequest,
};
use wasm_direct_core::{
    error::bail, primitive::U64Primitive, result::Result as CoreResult,
};

use crate::consts::CORE_IDS;
use crate::consts::core_host::ADDRESS_SLOT_WIDTH;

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
        site: Option<Site>,
    ) -> PortableResult<u64>;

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
        site: Option<Site>,
    ) -> PortableResult<u64> {
        self.call(id, args, memory, site)
    }

    /// Revokes every operation that may still retain guest memory.
    ///
    /// [`polytime_core::portable::error::ErrorKind::TerminationPending`] is the
    /// only result that may retain authority for a later call. Every other
    /// error must be returned only after revocation has completed.
    #[inline]
    fn finalize_work(&mut self, _cancelled: bool) -> PortableResult<()> {
        Ok(())
    }

    /// Returns whether this provider implements one numeric core call.
    fn supports(&self, id: Id) -> bool;

    /// Performs one runtime-work row against the runtime this provider
    /// drives; a provider that drives none stops it.
    #[inline]
    fn runtime_work(
        &mut self,
        _opcode: ::polyasm_format::executable::Opcode,
        _operand: u64,
        site: Option<Site>,
    ) -> PortableResult<u64> {
        Err(failure(ErrorKind::UnsupportedSyscall, site))
    }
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
        site: Option<Site>,
    ) -> PortableResult<u64> {
        Err(failure(ErrorKind::UnsupportedSyscall, site))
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
    #[::wasm_direct_core::tracing::instrument(
        name = "core_host_with_abi",
        level = Level::INFO,
        err(Display),
    )]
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

    #[inline]
    fn runtime_work(
        &mut self,
        opcode: ::polyasm_format::executable::Opcode,
        operand: u64,
        site: Option<Site>,
    ) -> PortableResult<u64> {
        self.abi.runtime_work(opcode, operand, site)
    }

    #[inline(always)]
    unsafe fn call_admitted(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        site: Option<Site>,
    ) -> PortableResult<u64> {
        // SAFETY: the obligation is forwarded whole to this caller.
        unsafe { self.abi.call_supported(id, args, memory, site) }
    }

    #[inline(always)]
    #[cfg_attr(
        feature = "tracing-debug",
        ::wasm_direct_core::tracing::instrument(
            name = "core_host_call",
            level = Level::INFO,
            fields(id = ?id, site = ?site),
            err(Display),
        )
    )]
    fn call(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        site: Option<Site>,
    ) -> PortableResult<u64> {
        let direct_epipe_result =
            matches!(id, Id::EpipeReceive | Id::EpipeSend);
        let descriptor = if direct_epipe_result {
            if !self.abi.supports(id) {
                return Err(failure(ErrorKind::UnsupportedSyscall, site));
            }
            if args.len() != 3 {
                return Err(failure(ErrorKind::InvalidArgument, site));
            }
            None
        } else {
            if !self.supports(id) {
                return Err(failure(ErrorKind::UnsupportedSyscall, site));
            }
            let descriptor = syscall::by_id(id.to_byte())
                .ok_or_else(|| failure(ErrorKind::UnsupportedSyscall, site))?;
            if args.len() != descriptor.params().len()
                || descriptor.params().iter().zip(args).any(|(param, value)| {
                    !value_matches(param.at(ADDRESS_SLOT_WIDTH), *value)
                })
            {
                return Err(failure(ErrorKind::InvalidArgument, site));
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
                Err(failure(ErrorKind::InvalidArgument, site))
            };
        };
        match descriptor.returns() {
            [] if value == 0 => Ok(0),
            [::polyasm_format::syscall::Param::Scalar(param)]
                if value_matches(*param, value) =>
            {
                Ok(value)
            }
            _ => Err(failure(ErrorKind::InvalidArgument, site)),
        }
    }
}

impl<A> Host for CorePortableHost<A>
where
    A: CoreAbi,
{
    portable_host_override!();

    #[inline]
    #[cfg_attr(
        feature = "tracing-debug",
        ::wasm_direct_core::tracing::instrument(
            name = "core_finalize_work",
            level = Level::INFO,
            fields(cancelled = ?cancelled),
            err(Display),
        )
    )]
    fn finalize_work(&mut self, cancelled: bool) -> PortableResult<()> {
        self.abi.finalize_work(cancelled)
    }

    fn syscall(
        &mut self,
        _request: SyscallRequest,
        _memory: SyscallBuffer<'_>,
        site: Option<Site>,
    ) -> PortableResult<u64> {
        Err(failure(ErrorKind::UnsupportedSyscall, site))
    }
}

#[::wasm_direct_core::tracing::instrument(
    name = "validate_core_inventory",
    level = Level::INFO,
    err(Display),
)]
fn validate_inventory() -> CoreResult<()> {
    for (index, id) in CORE_IDS.iter().copied().enumerate() {
        if syscall::by_id(id.to_byte()).is_none()
            || CORE_IDS.get(..index).is_some_and(|seen| seen.contains(&id))
        {
            bail!(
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
            bail!(
                InvalidData,
                "unclassified PolyASM numeric host call: {}",
                descriptor.id().to_byte()
            )
        }
        if !crate::publish::PUBLISHED.contains(&descriptor.id().to_byte()) {
            bail!(
                InvalidData,
                "this process publishes no entry symbol for PolyASM numeric \
                 host call {}, so no lowered guest that reaches it opens",
                descriptor.id().to_byte()
            )
        }
    }
    for named in crate::publish::PUBLISHED {
        if Id::from_byte(*named).is_none() {
            bail!(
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
fn failure(kind: ErrorKind, site: Option<Site>) -> Error {
    Error::in_site(InSite { kind, site })
}

/// Converts a location-aware PolyASM result into the common core result.
///
/// The runtime owns the category mapping, so a trapped work handle and this
/// boundary cannot disagree about what a PolyASM failure means.
///
/// The category is all the core result keeps, so the whole of what the PolyASM
/// value says goes out here, where the value still holds it: the record, the
/// instruction, and the place in the tree that stopped.
#[inline]
pub fn map_result<T>(
    result: PortableResult<T>,
) -> ::wasm_direct_core::result::Result<T> {
    result.map_err(|error| {
        ::wasm_direct_core::tracing::error!("polytime: {error}");
        error.into()
    })
}
