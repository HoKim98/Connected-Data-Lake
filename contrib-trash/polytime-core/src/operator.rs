//! The host's answer to PolyASM's operator rows.
//!
//! An operator row's register holds the guest address of a descriptor, and
//! [`answer`] reads that descriptor out of guest memory, resolves every
//! operand run [`::polyasm_format::operator::runs`] names into the memory the
//! caller lends, and computes the operator with
//! `wasm_direct_core::math::kernel::execute`: the same bodies the guest's own
//! record runs, compiled for the host. The interpreter answers the rows here,
//! and the host entries every compiled lane enters answer them here too, so
//! every lane computes the same bits.

use ::polyasm_format::operator::{Descriptor, Head, Role, WORDS};
use ::wasm_direct_core::{
    math::kernel::{OPERANDS, execute, status},
    primitive::BigPrimitive,
};

/// Lends one run of guest memory to the host: the guest address of its first
/// byte, how many bytes it spans and whether the row writes it. Answers the
/// host address of the first byte, or nothing where the run leaves the
/// memory the caller lends.
pub trait Lend {
    /// Answers the host address of one guest run.
    fn lend(
        &mut self,
        address: u64,
        bytes: u64,
        writes: bool,
    ) -> Option<*mut u8>;
}

impl<F> Lend for F
where
    F: FnMut(u64, u64, bool) -> Option<*mut u8>,
{
    #[inline]
    fn lend(
        &mut self,
        address: u64,
        bytes: u64,
        writes: bool,
    ) -> Option<*mut u8> {
        self(address, bytes, writes)
    }
}

/// Reads one little-endian word at a host address.
#[inline]
fn word(at: *const u8) -> u64 {
    // SAFETY: the caller lent these eight bytes.
    u64::from_le_bytes(unsafe {
        ::core::ptr::read_unaligned(at.cast::<[u8; 8]>())
    })
}

/// Answers the operator whose descriptor stands at guest address
/// `descriptor`, and the status word the row writes into guest register
/// zero: zero where the operator completed.
///
/// A run outside the lent memory answers
/// [`status::BOUNDS`](::wasm_direct_core::math::kernel::status::BOUNDS) and
/// touches nothing.
pub fn answer(descriptor: u64, memory: &mut impl Lend) -> u64 {
    answer_with(descriptor, memory, execute)
}

/// What answers a descriptor once every operand is resolved: the words and
/// the base of each operand, answering the status word.
pub type Execute = unsafe fn(&[u64], &[*mut u8; OPERANDS]) -> u64;

/// Answers the operator whose descriptor stands at guest address
/// `descriptor` as [`answer`] does, computing it with `execute`: the
/// reference bodies, or a host's own kernels whose every output bit equals
/// them.
pub fn answer_with(
    descriptor: u64,
    memory: &mut impl Lend,
    execute: Execute,
) -> u64 {
    let Some(head) = memory.lend(descriptor, 8, false) else {
        return status::BOUNDS;
    };
    let Some(head) = Head::from_word(word(head)) else {
        return status::MALFORMED;
    };
    let count = head.words();
    let Some(held) = memory.lend(descriptor, u64::from_usize(count * 8), false)
    else {
        return status::BOUNDS;
    };
    let mut words = [0_u64; WORDS];
    for (index, slot) in words.iter_mut().enumerate().take(count) {
        // SAFETY: the run of `count` words is lent.
        *slot = word(unsafe { held.add(index * 8) });
    }
    let Some(read) = Descriptor::read(&words[..count]) else {
        return status::MALFORMED;
    };
    let mut bases = [::core::ptr::null_mut::<u8>(); OPERANDS];
    for (slot, operand) in read.operands.iter().enumerate() {
        let Some(operand) = operand else { continue };
        let Some((start, bytes)) = operand.run() else {
            // An operand of no elements names no byte.
            continue;
        };
        let writes = matches!(operand.role, Role::Write | Role::ReadWrite);
        let Some(host) = memory.lend(start, bytes, writes) else {
            return status::BOUNDS;
        };
        let Some(ahead) = operand
            .address
            .checked_sub(start)
            .and_then(|ahead| usize::try_from(ahead).ok())
        else {
            return status::MALFORMED;
        };
        // SAFETY: `ahead` lies inside the lent run: the run starts at the
        // lowest element and the operand's first element is at or above it.
        bases[slot] = host.wrapping_add(ahead);
    }
    // SAFETY: every base points at its operand's element zero inside a run
    // the caller lent for the direction the role names.
    unsafe { execute(&words[..count], &bases) }
}
