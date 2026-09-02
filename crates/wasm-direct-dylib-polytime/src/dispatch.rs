//! The one address every host operation of an emitted guest is reached
//! through.
//!
//! An emitted body reaches the host through a pointer the register file
//! carries, at the slot
//! [`::polytime_machine_host::options::NativeMachineOptions::host_dispatch_slot`]
//! names, because that address is the one thing not known when the body is
//! written. The object leaves a weakly undefined symbol there and the loader
//! fills it, so what remains is for the host process to define that symbol.
//! This is it.
//!
//! Three arguments and no assembly, which is what deciding the ordinal's
//! register bought. A body enters this with the guest register file in the
//! first argument register, the base of guest linear memory in the second, and
//! the ordinal of the operation in the third (exactly the C convention), so
//! the dispatcher is an ordinary function and the emitted call site is an
//! ordinary call.
//!
//! What is *not* here is a way to report a refusal to the guest. The emitted
//! call site drops what this answers, so a call the host cannot serve leaves
//! the guest's own answer register untouched and the guest reads whatever it
//! last held. The status is answered anyway, in the register a body answers
//! its own status in, so the day the machine learns to read it there is
//! nothing to add on this side.

use ::polyasm_format::syscall::{self, Id};
use ::polytime_core::portable::{
    error::{Error, ErrorKind, Result},
    site::Site,
};
use ::polytime_machine_host::{PortableGuestMemory, machine::HOST_CALL_WIDTH};
use ::wasm_direct_core::primitive::Primitive;

use crate::{
    consts::GUEST_RESULT,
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
    Error::in_site(kind, site)
}

/// Serves one host operation an emitted body asked for.
///
/// The ordinal names the operation, the descriptor says how many arguments it
/// takes, and PolyASM's own placement says where they are: the first integer
/// argument is guest register zero and the rest follow it. The answer goes
/// back to the same slot the result of an ordinary call would.
fn serve(file: &mut [u64], memory: &mut FixedGuestMemory, ordinal: u64) -> u32 {
    let options = machine_options();
    let Some(descriptor) = ordinal
        .try_to_u8()
        .and_then(Id::from_byte)
        .and_then(|id| syscall::by_id(id.to_byte()))
    else {
        return options.status_trapped;
    };
    let mut taken = [0_u64; HOST_CALL_WIDTH];
    let wanted = descriptor.params().len();
    let (Some(args), Some(read)) =
        (taken.get_mut(..wanted), file.get(..wanted))
    else {
        return options.status_trapped;
    };
    args.copy_from_slice(read);
    let mut abi = crate::abi::LinkedCoreAbi::new();
    let served = CoreAbi::call(&mut abi, descriptor.id(), args, memory, None);
    let (Ok(answer), Some(slot)) =
        (served, file.get_mut(usize::from(GUEST_RESULT)))
    else {
        return options.status_trapped;
    };
    *slot = answer;
    options.status_returned
}

/// The symbol an emitted guest's every host operation is reached through.
///
/// # Safety
///
/// The caller is emitted code, which enters this with the register file it is
/// itself entered with and the base of the guest memory that image is linked
/// to address. Both are the ones [`crate::reserve_aot_guest_memory`] set up,
/// so the file is at least as wide as the machine's register set and the
/// memory covers the reservation this reads its length from.
/// The symbol is published by whoever links this library into a process a
/// guest can be loaded into, and not here. What this crate can answer is the
/// operation; what it cannot answer is whether the process it is linked into
/// carries the runtime the operation reaches, and a library that exported the
/// symbol anyway would refuse to link anywhere that runtime is absent.
pub unsafe fn host_dispatch(
    file: *mut u64,
    memory: *mut u8,
    ordinal: u64,
) -> u64 {
    let options = machine_options();
    let (Some(bytes), false, false) =
        (guest_memory_bytes(), file.is_null(), memory.is_null())
    else {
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
    u64::from(self::serve(file, &mut window, ordinal))
}
