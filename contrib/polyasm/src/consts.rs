//! Every constant this crate defines.
//!
//! Almost nothing, and that is the point. The `.poly` record sizes, the
//! module limits and the reserved spellings are the PolyASM specification's
//! own numbers, so they live in `polyasm-format` and this crate imports them;
//! a size restated here would be a second statement of the format that could
//! come to disagree with the first, which is what happened while a payload
//! bound is declared in both places and in two different widths.
//!
//! What is left is this crate's own: the host-operation arities it lowers
//! against, and one unit definition. The compile-time assertions at the end
//! hold the format's declared sizes against the types this crate builds to
//! realise them, which is a check only this crate can make.

use polyasm_format::record::INSTRUCTION_SIZE;

use crate::instruction::{Instruction, ValueType};

/// Holds the in-memory instruction to the width the wire format declares.
///
/// [`INSTRUCTION_SIZE`] is what every encoder, decoder and verifier advances
/// by, and [`Instruction`] is what the decoded form occupies. If a field are
/// added to one without the other, every offset in the crate would be wrong
/// by the difference; this fails the build instead.
const _: () = assert!(size_of::<Instruction>() == INSTRUCTION_SIZE);

/// How many nanoseconds one second holds.
///
/// A clock schedule is a cycle count over a frequency in hertz, so turning it
/// into nanoseconds scales by this. It is the definition of the unit rather
/// than a choice, and it is named so the scaling factor is not a nine-digit
/// literal in the middle of a checked multiplication.
pub(crate) const NANOSECONDS_PER_SECOND: u128 = 1_000_000_000;

/// How many argument registers an eDMA host operation reads.
///
/// The same count [`EDMA_PARAMETERS`] has, declared in the width the
/// instruction's operand field carries. The assertion at the end of this file
/// holds the two together, so a parameter added to the slice without a change
/// here stops the build.
pub(crate) const EDMA_ARITY: u16 = 4;

/// The parameter types of every eDMA syscall.
///
/// Four `u64`s, because an eDMA transfer names a source, a destination, a
/// length and a flag word, and each is a full machine word. Read and write
/// share the one signature, so it is declared once and both name it: a
/// direction that changed the parameter list would be a different call, not
/// the same call with a different table entry.
pub(crate) const EDMA_PARAMETERS: [ValueType; 4] = [
    ValueType::U64,
    ValueType::U64,
    ValueType::U64,
    ValueType::U64,
];

/// How many argument registers an ePipe host operation reads.
///
/// The counterpart of [`EDMA_ARITY`], held to [`EPIPE_PARAMETERS`] by the
/// same assertion.
pub(crate) const EPIPE_ARITY: u16 = 3;

/// The parameter types of every ePipe syscall.
///
/// Three `u64`s: a buffer offset, a length, and the endpoint the transfer is
/// on. Send and receive share the one signature for the same reason the eDMA
/// pair does, and the types are all `U64` because every one of them is a
/// guest-address-sized quantity.
pub(crate) const EPIPE_PARAMETERS: [ValueType; 3] =
    [ValueType::U64, ValueType::U64, ValueType::U64];

/// Holds each host operation's declared arity to its parameter slice.
///
/// The arity is declared in the operand field's own width so that a `const
/// fn` never has to narrow a slice length, and this is what keeps the two
/// spellings from drifting: adding a parameter without changing the arity
/// stops the build here rather than emitting a call that reads one register
/// too few.
const _: () = {
    assert!(usize::from(EDMA_ARITY) == EDMA_PARAMETERS.len());
    assert!(usize::from(EPIPE_ARITY) == EPIPE_PARAMETERS.len());
};
