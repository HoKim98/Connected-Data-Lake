//! How wide a constant one instruction carries reaches its register.
//!
//! A PolyASM schema states how many bytes an immediate occupies and stops
//! there. `Xadd64U32` and `Xband64S32` are both `TwoRegistersU32`, both put
//! four bytes in the same unsigned field, and the thirty-two bits mean a
//! count up to four thousand million in one and a mask that reaches below
//! zero in the other. Only the opcode separates them, and the opcode
//! separates them by its **name**, which is a thing a reader spells out and
//! a compiler checks nothing about.
//!
//! So consumers wrote the separation down again. `polytime-machine-ebpf`
//! carried a six-opcode list of the signed spellings and it is short by two:
//! `Xmul32S32` and `Xmul64S32` fold a signed constant through the same
//! schema, and an eBPF body multiplying by minus one folded four thousand
//! million. That is one more table beside this registry to be quietly
//! incomplete, and the answer is the one the access and the banks
//! reach: **the row answers, every row answers, and a row that says nothing
//! fails to compile.**
//!
//! Four schemas carry more than one answer, which is the whole of why the
//! schema is unable to serve: `Atomic` (a fence carries no displacement while
//! every other atomic carries a signed one), the two branch-immediate
//! schemas, and `TwoRegistersU32` — in each of those three a signed relation
//! and an unsigned one are written in one schema.
//!
//! `Xconst64` carries `RegisterI64` and `FConst64` carries `RegisterF64`, so
//! those two schemas each force one answer. In the three named above the
//! split is a **sign** and nothing else, which is the shape a machine
//! branches on: it reads this column to decide whether the field it holds
//! counts up or masks below zero.

use crate::executable::{Opcode, RelocationKind};

/// How one instruction's immediate field reaches the width it is used at.
///
/// The question a consumer asks is what to do with the bytes above the
/// field, so that is what this names. A `bool` said it in three separate
/// consumers and a `bool` invites the reading "is this a number with a
/// sign", which a floating-point constant answers with neither yes nor no
/// while still having one correct extension.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Immediate {
    /// The field's top bit fills the width above it.
    ///
    /// Every displacement, every signed comparison operand and every mask
    /// that reaches below zero. A consumer that zero extends one of these
    /// turns a small negative number into a large positive one, which is a
    /// value the guest would reach only through arithmetic it did write.
    Signed,

    /// Zero fills the width above the field.
    ///
    /// Counts, lane indices, shift amounts, guarded displacements and the
    /// bit patterns of floating-point constants. A pattern belongs here
    /// because zero filling is what carries its bits unchanged, and the
    /// answer stays about the bits above the field and never about whether
    /// the value below is a number.
    Unsigned,
}

/// Answers how one opcode's immediate reaches its width, or `None` where the
/// opcode carries none.
///
/// A delegation, because the answer is declared on the opcode itself. It
/// stands here so a consumer reaches for this the way it reaches for
/// [`crate::access::access`] and [`crate::bank::banks`].
#[inline]
pub const fn immediate(opcode: Opcode) -> Option<Immediate> {
    opcode.immediate()
}

/// Answers how the bytes one relocation writes are read above their width.
///
/// The same question as [`immediate`] asked of the linker's end of the field
/// rather than the row's, and the two have to agree: a relocation writes a
/// number into an operand and the row says how that operand's top is filled,
/// so a linker writing an address into a field the row calls signed hands the
/// guest a different number from the one it placed.
///
/// Three of the four are addresses and are unsigned. A guest address has no
/// sign: an image placed in the upper half of a thirty-two-bit space carries
/// a top bit that is part of the address and not a sign, and the register it
/// lands in is wider than the field. [`RelocationKind::PcRelative32`] is the
/// one displacement here and reaches backwards as readily as forwards, so it
/// is the one signed answer.
///
/// # Where this and the registry disagree
///
/// `the_registry_holds_no_unsigned_four_byte_integer_constant` states it and
/// holds it: `RelocationKind::Absolute32` is unsigned, every four-byte
/// integer constant in the registry reads its field as signed, and a producer
/// landing that relocation on one of them has placed an address the machine
/// sign extends. Two ways out of it are open and neither is this module's to
/// take. A producer may place the address in `Xconst64`, which is correct and
/// spends four more bytes of immediate; or the registry may gain an unsigned
/// four-byte integer constant, which is a row three lowering lanes would have
/// to spell.
///
/// Clearing the top afterwards, which is what the LLVM lane does, is correct
/// in what the register ends up holding, and it is spent only where the
/// linker can place an address the field cannot hold. An ordinary data object
/// sits below the end of the initialized data and its address has no top bit
/// to clear; the heap boundaries are the host's answer about a mapping it
/// lent and are the addresses that can carry one, so the lane masks those and
/// nothing else. `benchmarks/progressing/agent-mach-unsigned-pointer-cost.sh`
/// counts what that costs in the standing image: 225 masked addresses, a
/// constant and an `and` each, against 2645944 instructions, which is 0.017
/// percent of the image. Neither way out above buys that back, and the row
/// stays where it is until something else makes the case.
#[inline]
pub const fn relocated(kind: RelocationKind) -> Immediate {
    match kind {
        RelocationKind::Absolute32
        | RelocationKind::Absolute64
        | RelocationKind::HostCall8 => Immediate::Unsigned,
        RelocationKind::PcRelative32 => Immediate::Signed,
    }
}
