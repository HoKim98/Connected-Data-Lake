//! Registry of System V ABI unwind information for JIT-emitted code.
//!
//! A frame the process unwinds through has to be described to the platform
//! unwinder before the first unwind reaches it, and JIT-emitted code carries
//! no such description until one is registered by hand. [`UnwindRegistration`]
//! holds the registration for as long as the code it describes is mapped and
//! withdraws it on drop, so a frame table never outlives the addresses it
//! names.

use alloc::vec::Vec;
use core::ptr::NonNull;

use wasm_direct_core::{error::bail, result::Result};

/// A pointer the registry only ever hands back to the platform unwinder.
///
/// The pointee is owned by the caller that supplied the `.eh_frame` bytes and
/// is never read or written through this value, so moving one across threads
/// exposes nothing beyond what the caller exposes.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct SendSyncPtr<T>(NonNull<T>);

// SAFETY: the pointee is never dereferenced through this type; the address is
// only passed back to `__deregister_frame`, which takes the same address the
// caller's buffer publishes.
unsafe impl<T> Send for SendSyncPtr<T> {}

// SAFETY: the pointee is never dereferenced through this type, so a shared
// reference to one grants no access that would need synchronising.
unsafe impl<T> Sync for SendSyncPtr<T> {}

impl<T> SendSyncPtr<T> {
    /// Wraps an address the unwinder will later be handed back.
    #[inline]
    const fn new(ptr: NonNull<T>) -> Self {
        Self(ptr)
    }

    /// Answers the wrapped address.
    #[inline]
    const fn as_ptr(&self) -> *mut T {
        self.0.as_ptr()
    }
}

/// The width of the length field that opens every `.eh_frame` entry.
///
/// The field states the byte count of what follows it and does not count
/// itself, so a walk stepping to the next entry adds this width back on top of
/// the stated length. A section also closes with a zero of the same width,
/// which is why the walk stops this far short of the end.
const ENTRY_LENGTH_FIELD: usize = size_of::<u32>();

cfg_select! {
    target_arch = "arm" => {
        /// Accepts a frame description and keeps none.
        ///
        /// The `gcc-arm-linux-gnueabihf` toolchain on Ubuntu publishes
        /// neither this symbol nor its counterpart the way the other targets
        /// do, so this arm stands in for them. The cost is the fidelity a
        /// runtime-generated backtrace carries elsewhere, and no test reads
        /// that.
        unsafe extern "C" fn __register_frame(_: *const u8) {}

        /// Withdraws nothing, no registration ever having been made.
        ///
        /// The counterpart to the stub above, absent for the same reason.
        unsafe extern "C" fn __deregister_frame(_: *const u8) {}
    },
    _ => {
        unsafe extern "C" {
            /// Publishes one frame description to the platform unwinder.
            ///
            /// What the argument points at depends on the unwinder:
            /// [`using_libunwind`] decides between a single FDE and a
            /// null-terminated list of them.
            fn __register_frame(fde: *const u8);

            /// Withdraws a description published by
            /// [`__register_frame`], named by the same address.
            fn __deregister_frame(fde: *const u8);
        }
    }
}

/// Answers whether the platform unwinder is libunwind rather than libgcc.
///
/// The two spell `__register_frame` apart: libunwind takes a pointer to one
/// FDE, libgcc takes a null-terminated list of them, so the walk has to settle
/// which one it addresses before it starts.
///
/// LLVM's `RTDyldMemoryManager.cpp` detects libunwind by the presence of
/// `__unw_add_dynamic_fde`, which no `extern` block here can ask for, weak
/// symbols being inexpressible in Rust. macOS never reaches the libgcc
/// interface, so the target settles it instead. The unrelated project at
/// https://www.nongnu.org/libunwind/ carries no `__register_frame` and takes
/// no part in this.
const fn using_libunwind() -> bool {
    cfg!(target_os = "macos")
}

/// A live registration of frame descriptions with the platform unwinder.
#[derive(Debug)]
pub struct UnwindRegistration {
    /// Every address published to the unwinder, in walk order.
    ///
    /// libgcc keeps its frame entries as a linked list sorted by decreasing
    /// program counter, so withdrawing them in the order the walk adds them
    /// pops the far end of that list each time and costs `O(n^2)`.
    /// Recording the walk order lets [`Drop`] run it backwards and pop the
    /// head instead.
    ///
    /// Declared first so that it is dropped first: every description is
    /// withdrawn before `section` frees the bytes those descriptions name.
    registrations: Vec<SendSyncPtr<u8>>,
    /// The `.eh_frame` section the registration points into, when the
    /// registry owns it.
    ///
    /// [`UnwindRegistration::from_section`] takes the section, which is what
    /// makes the addresses above outlive nothing.
    /// [`UnwindRegistration::new`] leaves this empty, the section then being
    /// held open by the caller for as long as the answer lives.
    section: Option<Vec<u8>>,
}

impl UnwindRegistration {
    /// The object-file section the described frames are read out of.
    pub const SECTION_NAME: &'static str = ".eh_frame";

    /// Publishes precompiled unwind information to the platform unwinder.
    ///
    /// `unwind_info` and `unwind_len` describe an in-memory `.eh_frame`
    /// section. `_base_address` is what other platforms load the described
    /// addresses relative to and is unread here, System V frame descriptions
    /// carrying their own.
    ///
    /// # Errors
    ///
    /// Answers [`ErrorKind::InvalidInput`] when the section is too short to
    /// hold its own terminator, and [`ErrorKind::InvalidData`] when an entry
    /// states a length that walks past the address space or sits at a null
    /// address. Whatever the walk publishes before the refusal is withdrawn on
    /// the way out.
    ///
    /// # Walk
    ///
    /// Under libunwind the section is walked entry by entry and every entry
    /// but the first is published. The first is the CIE, which libunwind
    /// reads through the FDEs pointing back at it and takes no registration
    /// of its own. Under libgcc the section head is published
    /// once and the unwinder does the walking.
    ///
    /// # Safety
    ///
    /// `unwind_info` must address `unwind_len` initialised bytes that stay
    /// mapped and unmoved for as long as the answer lives. What is checked
    /// below is that the section holds its terminator and that every entry's
    /// stated length walks inside it; what is not checked is that those
    /// entries are well-formed frame descriptions, which stays the caller's
    /// to guarantee.
    ///
    /// [`ErrorKind::InvalidData`]: wasm_direct_core::error::ErrorKind::InvalidData
    /// [`ErrorKind::InvalidInput`]: wasm_direct_core::error::ErrorKind::InvalidInput
    pub unsafe fn new(
        _base_address: *const u8,
        unwind_info: *const u8,
        unwind_len: usize,
    ) -> Result<Self> {
        let mut this = Self {
            registrations: Vec::new(),
            section: None,
        };

        let Some(head) = NonNull::new(unwind_info.cast_mut()) else {
            bail!(InvalidInput, "eh_frame section at a null address")
        };
        let Some(body_len) = unwind_len.checked_sub(ENTRY_LENGTH_FIELD) else {
            bail!(
                InvalidInput,
                "eh_frame section of {unwind_len} bytes is shorter than \
its own terminator",
            )
        };

        if !using_libunwind() {
            // SAFETY: the caller states that `unwind_info` addresses the
            // section, whose entries are the whole of what libgcc's entry
            // point reads.
            unsafe { __register_frame(unwind_info) };
            this.registrations.push(SendSyncPtr::new(head));
            return Ok(this);
        }

        // SAFETY: the caller states that `unwind_len` bytes are addressable
        // from `unwind_info`, and `body_len` is smaller than that.
        let fdes = unsafe { Self::walk_fdes(unwind_info, body_len) }?;
        for fde in fdes {
            // SAFETY: each address is one whole FDE inside the caller's
            // section, which is what libunwind's entry point reads.
            unsafe { __register_frame(fde.as_ptr()) };
            this.registrations.push(fde);
        }

        Ok(this)
    }

    /// Answers the address of every FDE in a `.eh_frame` section.
    ///
    /// The walk is what libunwind needs and libgcc does for itself: the
    /// section opens with a CIE, which is skipped, and every entry after it
    /// is an FDE whose address the unwinder is handed one at a time.
    ///
    /// Progress is tracked as an offset, so an entry stating a length that
    /// leaves the section is refused before any address outside it takes
    /// shape.
    ///
    /// # Errors
    ///
    /// Answers [`ErrorKind::InvalidData`] when an entry states a length that
    /// exceeds this address space, that overflows the walk, or that ends past
    /// the section it sits in.
    ///
    /// # Safety
    ///
    /// `start` must address at least `body_len + ENTRY_LENGTH_FIELD`
    /// initialised bytes that stay mapped for the whole of the call.
    ///
    /// [`ErrorKind::InvalidData`]: wasm_direct_core::error::ErrorKind::InvalidData
    unsafe fn walk_fdes(
        start: *const u8,
        body_len: usize,
    ) -> Result<Vec<SendSyncPtr<u8>>> {
        let mut fdes = Vec::new();
        let mut offset = 0_usize;

        while offset < body_len {
            // SAFETY: `offset` is below `body_len`, so the length field that
            // opens the entry lies inside the caller's bytes.
            let entry = unsafe { start.add(offset) };
            // SAFETY: the four bytes of the length field are addressable for
            // the same reason, and an unaligned read imposes no more.
            let stated = unsafe { entry.cast::<u32>().read_unaligned() };
            let Ok(stated) = usize::try_from(stated) else {
                bail!(
                    InvalidData,
                    "eh_frame entry states {stated} bytes, past this address \
space",
                )
            };

            let Some(step) = stated.checked_add(ENTRY_LENGTH_FIELD) else {
                bail!(
                    InvalidData,
                    "eh_frame entry of {stated} bytes overflows its walk",
                )
            };
            let Some(next) = offset.checked_add(step) else {
                bail!(
                    InvalidData,
                    "eh_frame entry at offset {offset} overflows its walk",
                )
            };
            if next > body_len {
                bail!(
                    InvalidData,
                    "eh_frame entry at offset {offset} ends at {next}, past \
the {body_len} bytes of its section",
                )
            }

            if offset > 0 {
                let Some(fde) = NonNull::new(entry.cast_mut()) else {
                    bail!(InvalidData, "eh_frame entry at a null address")
                };
                fdes.push(SendSyncPtr::new(fde));
            }
            offset = next;
        }

        Ok(fdes)
    }

    /// Publishes a `.eh_frame` section the registry then owns.
    ///
    /// Taking the section is what settles the lifetime question
    /// [`UnwindRegistration::new`] leaves to its caller: a `Vec` keeps its
    /// heap buffer where it is across the move, so every address published
    /// out of `section` stays valid until this answer is dropped, and the
    /// field order withdraws them before the buffer is freed.
    ///
    /// # Errors
    ///
    /// Answers whatever [`UnwindRegistration::new`] refuses with.
    pub fn from_section(section: Vec<u8>) -> Result<Self> {
        // SAFETY: `section` addresses its own initialised bytes and is moved
        // into the answer below without its buffer moving, so the bytes stay
        // mapped and unmoved for as long as the registration lives.
        let mut this = unsafe {
            Self::new(::core::ptr::null(), section.as_ptr(), section.len())
        }?;
        this.section = Some(section);
        Ok(this)
    }
}

impl Drop for UnwindRegistration {
    /// Withdraws every published description, newest first.
    ///
    /// The reverse order is what keeps libgcc's removal linear; see
    /// [`UnwindRegistration::registrations`].
    fn drop(&mut self) {
        for fde in self.registrations.iter().rev() {
            // SAFETY: each address comes from `__register_frame` in `new`, and
            // this is the only place that withdraws one, so no address
            // reaches the unwinder twice.
            unsafe { __deregister_frame(fde.as_ptr()) };
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use wasm_direct_core::error::ErrorKind;

    use super::*;

    /// Builds a `.eh_frame`-shaped section whose entries state `lengths`.
    ///
    /// Each entry opens with its stated length and is padded out to it, and
    /// the section closes with the zero terminator every walk stops short of.
    /// The bytes are not well-formed frame descriptions and are never handed
    /// to an unwinder: what the walk reads is the length fields alone.
    fn section(lengths: &[u32]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for length in lengths {
            bytes.extend_from_slice(&length.to_ne_bytes());
            let body = usize::try_from(*length).expect("a 32-bit length fits");
            bytes.extend_from_slice(&vec![0_u8; body]);
        }
        bytes.extend_from_slice(&[0_u8; ENTRY_LENGTH_FIELD]);
        bytes
    }

    /// The walk skips the opening CIE and answers every FDE after it.
    ///
    /// The offsets are what the unwinder is handed, so they are asserted
    /// rather than the count alone: a walk that stepped by the wrong width
    /// would still find the right number of entries in a section of equal
    /// ones.
    #[test]
    fn the_walk_skips_the_cie_and_answers_every_fde() {
        let bytes = section(&[8, 12, 4]);
        let body_len = bytes.len() - ENTRY_LENGTH_FIELD;

        // SAFETY: `bytes` holds `body_len + ENTRY_LENGTH_FIELD` initialised
        // bytes and outlives the call.
        let fdes =
            unsafe { UnwindRegistration::walk_fdes(bytes.as_ptr(), body_len) }
                .expect("a well-formed section should walk");

        let base = bytes.as_ptr().addr();
        let offsets: Vec<usize> =
            fdes.iter().map(|fde| fde.as_ptr().addr() - base).collect();
        assert_eq!(offsets, vec![12, 28]);
    }

    /// A section holding nothing but its CIE answers no FDE at all.
    #[test]
    fn a_section_of_one_entry_answers_no_fde() {
        let bytes = section(&[8]);
        let body_len = bytes.len() - ENTRY_LENGTH_FIELD;

        // SAFETY: `bytes` holds the whole section and outlives the call.
        let fdes =
            unsafe { UnwindRegistration::walk_fdes(bytes.as_ptr(), body_len) }
                .expect("a section of one entry should walk");

        assert!(fdes.is_empty());
    }

    /// An entry stating a length that ends past its section is refused.
    ///
    /// This is the refusal that keeps the walk inside the caller's bytes: a
    /// step past the end would otherwise form an address outside them.
    #[test]
    fn an_entry_reaching_past_its_section_is_refused() {
        let mut bytes = section(&[8, 12]);
        let lying = u32::try_from(bytes.len()).expect("the section is small");
        bytes[12..16].copy_from_slice(&lying.to_ne_bytes());
        let body_len = bytes.len() - ENTRY_LENGTH_FIELD;

        // SAFETY: `bytes` holds the whole section and outlives the call, and
        // the refusal lands before any address outside `bytes` takes shape.
        let answer =
            unsafe { UnwindRegistration::walk_fdes(bytes.as_ptr(), body_len) };

        let error = answer.expect_err("a lying length must be refused");
        assert_eq!(error.kind(), &ErrorKind::InvalidData);
    }

    /// A section too short to hold its own terminator is refused before any
    /// address is published, on either unwinder.
    ///
    /// The check sits ahead of the branch on [`using_libunwind`] on purpose:
    /// libgcc walks the section itself, so a length it cannot trust has to be
    /// refused before the section is handed over.
    #[test]
    fn a_section_shorter_than_its_terminator_is_refused() {
        let bytes = [0_u8; ENTRY_LENGTH_FIELD - 1];

        // SAFETY: the bytes are initialised, addressable and outlive the
        // call, which is the whole of what `new` requires of its caller.
        let answer = unsafe {
            UnwindRegistration::new(
                ::core::ptr::null(),
                bytes.as_ptr(),
                bytes.len(),
            )
        };

        let error = answer.expect_err("a short section must be refused");
        assert_eq!(error.kind(), &ErrorKind::InvalidInput);
    }

    /// A null section is refused rather than handed to the unwinder.
    #[test]
    fn a_null_section_is_refused() {
        // SAFETY: nothing is dereferenced; the null address is what the
        // refusal under test is keyed on.
        let answer = unsafe {
            UnwindRegistration::new(
                ::core::ptr::null(),
                ::core::ptr::null(),
                ENTRY_LENGTH_FIELD,
            )
        };

        let error = answer.expect_err("a null section must be refused");
        assert_eq!(error.kind(), &ErrorKind::InvalidInput);
    }
}
