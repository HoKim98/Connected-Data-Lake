//! The symbols every host operation of an emitted guest is entered through.
//!
//! One per registered operation, and not one dispatcher for all of them. An
//! emitted body enters the operation it names directly, so the number that
//! used to say which operation was asked for is gone from the call site, from
//! the register file and from this side of the boundary: which operation is
//! served is decided when the body is written, and what is left here is
//! serving it.
//!
//! What that removes is a search per call. The one dispatcher had to narrow
//! the ordinal to a byte, decode it into an identity, find the descriptor that
//! identity names in the closed table and read the arity off it, all before
//! the first argument could be read. Every one of those is answered at compile
//! time now, and a number that names no operation cannot arrive at all: the
//! object names one symbol per registered operation and the loader binds them,
//! so a library that reached an unregistered one would not have linked.
//!
//! Two arguments and no assembly. A body enters this with the guest register
//! file in the first argument register and the base of guest linear memory in
//! the second, which is exactly this host's C convention, so the operation is
//! an ordinary function and the emitted call site an ordinary call.
//!
//! What is *not* here is a way to report a refusal to the guest. The emitted
//! call site drops what this answers, so a call the host cannot serve leaves
//! the guest's own answer register untouched and the guest reads whatever it
//! last held. The status is answered anyway, in the register a body answers
//! its own status in, so the day the machine learns to read it there is
//! nothing to add on this side.

use ::polyasm_format::syscall::{self, Id};
use ::polytime_core::portable::{
    error::{Error, ErrorKind, InSite, Result},
    site::Site,
};
use ::polytime_machine_host::{PortableGuestMemory, consts::HOST_CALL_WIDTH};
use ::wasm_direct_core::primitive::Primitive;

use crate::{
    consts::{GUEST_RESULT, REFUSED_ANSWER},
    core_host::CoreAbi,
    global::{guest_memory_bytes, machine_options},
};

/// The fixed guest memory one emitted image runs in.
///
/// It is the reservation [`crate::reserve_aot_guest_memory`] made and nothing
/// of its own: the base is what the emitted code is linked to address and the
/// length is what that reservation covers, so a bound checked here is the same
/// bound the mapping enforces.
struct FixedGuestMemory {
    /// Where guest offset zero sits in this process.
    base: *mut u8,
    /// How many bytes past it the reservation covers.
    len: usize,
}

impl FixedGuestMemory {
    /// Answers the byte range one access names, or refuses it.
    fn span(
        &self,
        address: u64,
        len: usize,
        site: Option<Site>,
    ) -> Result<(usize, usize)> {
        let refused = || self::failure(ErrorKind::MemoryOutOfBounds, site);
        let start = address.try_to_usize().ok_or_else(refused)?;
        let end = start.checked_add(len).ok_or_else(refused)?;
        if end > self.len {
            return Err(refused());
        }
        Ok((start, end))
    }
}

impl PortableGuestMemory for FixedGuestMemory {
    #[inline]
    fn linear_base_ptr(&self) -> *const u8 {
        self.base
    }

    #[inline]
    fn linear_base_mut_ptr(&mut self) -> *mut u8 {
        self.base
    }

    #[inline]
    fn len(&self) -> usize {
        self.len
    }

    fn read(
        &self,
        address: u64,
        len: usize,
        site: Option<Site>,
    ) -> Result<&[u8]> {
        let (start, end) = self.span(address, len, site)?;
        // SAFETY: the reservation covers `self.len` bytes from `self.base`,
        // and the range is just proven to end inside it.
        Ok(unsafe {
            ::core::slice::from_raw_parts(self.base.add(start), end - start)
        })
    }

    fn write(
        &mut self,
        address: u64,
        len: usize,
        site: Option<Site>,
    ) -> Result<&mut [u8]> {
        let (start, end) = self.span(address, len, site)?;
        // SAFETY: the same reservation, and the guest's memory is writable for
        // its whole length.
        Ok(unsafe {
            ::core::slice::from_raw_parts_mut(self.base.add(start), end - start)
        })
    }
}

/// Reports one refusal at the place it happened.
#[inline]
fn failure(kind: ErrorKind, site: Option<Site>) -> Error {
    Error::in_site(InSite { kind, site })
}

/// What one registered numeric identity is, read once at compile time.
///
/// A type and not a pair of `const` blocks in the function body, so that both
/// facts are named where they are declared and neither can be spelled from a
/// different number than the other. Nothing is ever constructed: the type
/// exists to carry the two associated constants its parameter decides.
struct Operation<const NAMED: u8>;

impl<const NAMED: u8> Operation<NAMED> {
    /// How many of the guest's argument registers this operation reads.
    ///
    /// Nothing where the number names no registered operation, which is what
    /// refuses the call rather than reading an arity of zero for it.
    const ARITY: Option<usize> = syscall::arity(NAMED);
    /// Which operation of the closed table this is.
    const ID: Option<Id> = Id::from_byte(NAMED);
}

/// The symbol one host operation of an emitted guest is entered through.
///
/// The arity is what says how much of the guest's file is this operation's
/// arguments, and PolyASM's own placement says where they are: the first
/// integer argument is guest register zero and the rest follow it. The answer
/// goes back to the same slot the result of an ordinary call would.
///
/// # Safety
///
/// The caller is emitted code, which enters this with the register file it is
/// itself entered with and the base of the guest memory that image is linked
/// to address. Both are the ones [`crate::reserve_aot_guest_memory`] set up,
/// so the file is at least as wide as the machine's register set and the
/// memory covers the reservation this reads its length from.
///
/// Every refusal writes the guest's answer slot before it answers the trapped
/// status, for the reason the refusal body writes it: the emitted call site
/// drops the status, so a refusal that wrote only that left the guest reading
/// whatever the call before it had left in its answer register. That is how
/// `time::sleep-raw` — declared in the core inventory and missing from the
/// link table — became a guest waiting forever on an eDMA identity it had
/// read out of a previous call, and a host spinning in its poll loop with an
/// empty queue rather than a run that ended.
///
/// The symbol is published by whoever links this library into a process a
/// guest can be loaded into, and not here. What this crate can answer is the
/// operation; what it cannot answer is whether the process it is linked into
/// carries the runtime the operation reaches, and a library that exported the
/// symbol anyway would refuse to link anywhere that runtime is absent.
pub unsafe fn host_call<const NAMED: u8>(
    file: *mut u64,
    memory: *mut u8,
) -> u64 {
    let options = machine_options();
    let (Some(bytes), Some(id), Some(wanted), false, false) = (
        guest_memory_bytes(),
        Operation::<NAMED>::ID,
        Operation::<NAMED>::ARITY,
        file.is_null(),
        memory.is_null(),
    ) else {
        return u64::from(options.status_trapped);
    };
    let mut window = FixedGuestMemory {
        base: memory,
        len: bytes,
    };
    // SAFETY: the file a body is entered with is the one the object defined,
    // which is `register_file_bytes` wide, and this reads only the argument
    // and answer slots of its integer bank.
    let file =
        unsafe { ::core::slice::from_raw_parts_mut(file, HOST_CALL_WIDTH) };
    let mut abi = crate::abi::LinkedCoreAbi::new();
    let served = match file.get(..wanted) {
        Some(args) => {
            #[cfg(feature = "std")]
            crate::offload::observe_host_call(id, args);
            // Device bytes come back exactly where this operation reads or
            // writes guest memory.
            #[cfg(feature = "std")]
            let gated = crate::offload::gate_host_call(id, args, memory).map_err(|error| {
                #[cfg(feature = "tracing")]
                ::tracing::warn!("resident host call {id:?}: {error}");
                #[cfg(not(feature = "tracing"))] crate::unsaid(&error);
                ::polytime_core::portable::error::Error::in_module(
                    ::polytime_core::portable::error::ErrorKind::InvalidArgument)
            });
            #[cfg(not(feature = "std"))]
            let gated = Ok(());
            gated.and_then(|()| {
                // A read of a stored object completes here, its whole pages
                // mapped from the object.
                #[cfg(feature = "std")]
                if let Some(answer) = crate::offload::origin::host_call(id, args, memory, bytes) {
                    return Ok(answer);
                }
                CoreAbi::call(&mut abi, id, args, &mut window, None)
            })
        }
        None => Err(::polytime_core::portable::error::Error::in_module(
            ::polytime_core::portable::error::ErrorKind::InvalidArgument,
        )),
    };
    let Some(slot) = file.get_mut(usize::from(GUEST_RESULT)) else {
        return u64::from(options.status_trapped);
    };
    let Ok(answer) = served else {
        *slot = u64::from(REFUSED_ANSWER);
        return u64::from(options.status_trapped);
    };
    *slot = answer;
    u64::from(options.status_returned)
}
