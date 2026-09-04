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

/// The parameter types of every ePipe syscall.
///
/// Three `u64`s: a buffer offset, a length, and the endpoint the transfer is
/// on. Send and receive share the one signature for the same reason the eDMA
/// pair does, and the types are all `U64` because every one of them is a
/// guest-address-sized quantity.
pub(crate) const EPIPE_PARAMETERS: [ValueType; 3] =
    [ValueType::U64, ValueType::U64, ValueType::U64];

/// Holds the two host-operation parameter lists apart.
///
/// A pair of arity constants stood here, one per family, each held to its
/// slice by an assertion — needed only because the arity was narrowed to the
/// width of the instruction's third register slot and written there. Nothing
/// writes an arity on the wire now, so the arity is the slice's own length
/// and the two constants are gone. What is left worth checking is that the
/// two families are not the same list: they are read through one syscall
/// number, and a change that made them agree would let a caller pass eDMA's
/// four arguments to an ePipe operation with nothing to object.
const _: () = assert!(EDMA_PARAMETERS.len() != EPIPE_PARAMETERS.len());
