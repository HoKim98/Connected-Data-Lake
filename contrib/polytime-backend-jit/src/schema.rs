//! What this backend asks of one operand schema, stated once and exhaustively.
//!
//! Six questions in this crate are answered by a row's operand schema and by
//! nothing else: whether it reads one register and writes another, whether it
//! is the three-register form a vector step takes, whether it combines a
//! register with a constant, whether it is a byte shuffle, whether it carries
//! a hundred-and-twenty-eight-bit mask, and whether its word is two halves.
//! Each of them stood as a `matches!` naming the schemas it wanted.
//!
//! **A `matches!` over a schema is exactly as silent as a `_` arm.** One falls
//! to a default and the other falls to `false`, and neither is written down
//! anywhere a compiler can hold it. That is not an argument: `polyasm-format`
//! split `Atomic` into `Atomic`, `AtomicLoad` and `AtomicStore`, the
//! exhaustive `match` in [`crate::analysis::passes`] would not compile until
//! all three were named, and the `matches!(layout, Atomic)` in
//! [`crate::walk`] went quietly false and took three of this guest's bodies
//! out of the count with it — one atomic load and two atomic stores, three
//! bodies, six directives, and every number matched.
//!
//! So every one of them is asked of [`Schema`], which is one exhaustive
//! `match` over every variant the registry declares. A schema that splits
//! breaks this file and nothing else, and it breaks it at compile time rather
//! than in a count somebody happens to be comparing that day.
//!
//! The bank a slot names is **not** here. That is a second column of the
//! registry and it answers for itself, so a reader wanting both asks this for
//! the shape and `polyasm_format::bank` for the file, and neither restates
//! the other.

use ::polyasm_format::executable::{Opcode, OperandLayout};

/// Which field of a step the constant its row names is read out of.
///
/// A row's constant lives in one of two places on a decoded step, and which
/// one is the operand schema's answer. It stood as a `match` with a `_` arm
/// in [`crate::walk::immediate_of`], and that arm said "the immediate field"
/// for every schema nobody had thought about — including a schema added
/// afterwards that puts its constant in the auxiliary word, which would have
/// been read as whatever the immediate field happened to hold. Named here, a
/// schema that joins the registry has to be placed in the one exhaustive
/// match this module is.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Constant {
    /// The step's own signed immediate field.
    Immediate,

    /// The auxiliary word, read as the registry's immediate column says.
    ///
    /// The column answers signed or unsigned, and a row that answers neither
    /// is read unsigned, because a word with no sign column is a width and
    /// not a value that can be negative.
    Auxiliary,

    /// The auxiliary word, read as the six packed bits a shift amount is.
    Packed,
}

/// What one operand schema is, as far as this backend's questions of it go.
///
/// A record of answers and not a flag anything branches on: every field is
/// read by exactly one caller, which asks the question it names and nothing
/// else. A caller handed the whole record and choosing among its fields would
/// be the schema match written a second time, inside the caller.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Schema {
    /// One register read and another written, with no immediate beside them.
    ///
    /// The schema alone does not answer it. Seventy-seven rows carry two
    /// registers and seventy-five of them write the first; `MemoryCopy8` and
    /// `MemoryCopy64` hold two addresses and write the guest's memory, so
    /// stating the whole schema unary states something false of those two.
    /// It stood as `true` for all seventy-seven and survived only because
    /// [`crate::walk`] asks the registry's run column first, which is a fact
    /// about one caller's order and not about the schema.
    /// [`::polyasm_format::written::writes_a_register`] is the registry's own
    /// answer and is what parts them here.
    pub unary: bool,
    /// Three registers and nothing else, which is what a vector step takes.
    pub three_registers: bool,
    /// Two registers read and a third written, in either three-register form.
    ///
    /// Both the packed spelling and the plain one, because the difference
    /// between them is how the wire packs three slots and never what the row
    /// computes. [`Self::three_registers`] is the narrower question a vector
    /// step asks, and the two are separate fields because a reader wanting
    /// one must not be handed the other.
    pub combines: bool,
    /// A register combined with a constant the row carries.
    pub combines_constant: bool,
    /// Three registers and a mask, which is the byte shuffle.
    pub shuffle: bool,
    /// A hundred and twenty-eight bits of constant beside the registers.
    pub wide_constant: bool,
    /// One word read as two halves, which is a frame extent and its bank.
    pub halved_word: bool,
    /// Four registers, three read and the fourth chosen between the two.
    ///
    /// The select. It shared `FourRegisters` with the fused multiply-add
    /// until the registry told them apart, and while it did, four opcode
    /// names stood here saying what the schema now says.
    pub selects: bool,
    /// Four registers, two multiplied and a third added into the fourth.
    ///
    /// The fused multiply-add, told apart from the select by the registry
    /// rather than by the two names this crate used to carry.
    pub accumulates: bool,
    /// Two registers multiplied into a pair of registers.
    ///
    /// The wide multiply, which the registry now tells apart from every other
    /// four-register form. Two opcode names stood here for it.
    pub wide_multiply: bool,
    /// A register compared against a constant, with a landing beside it.
    ///
    /// The forty branch rows a hand-written inverse table left out, asked as
    /// the schema they share rather than as the names they are. It is here
    /// and not written as a `matches!` at the one site that asks it, because
    /// a `matches!` at that site is the shape this whole file exists to
    /// refuse — including when the person writing it had just proved so.
    pub compares_immediate: bool,
    /// The row's operands name a landing: a step of this record, or the
    /// record a direct call enters.
    ///
    /// Both sources and not one, because the question this answers is
    /// whether the number may be left unstated, and neither may. Fifty-two
    /// rows say yes — forty-seven name a step and five name a record — and
    /// the other four hundred and seventy-six say no.
    ///
    /// It exists because [`::polyasm_format::decode::Fields`] carries one
    /// plain `u32` for both, so a reader with no landing to give has to hand
    /// over *some* number. For a row that reads it, any number is a
    /// destination, and the one nothing chose is step zero of the record —
    /// which every record has. So a door that cannot resolve a landing has to
    /// refuse, and this is what tells it whether it is about to.
    ///
    /// **`RegisterDisplacement` reads `(target)` and answers `false` here**,
    /// and that is the one place this and the registry's source column part.
    /// The number that row carries is a **relocated address**: `polytime-core`
    /// resolves no step index for it and leaves the linked address where the
    /// linker put it, which is why the schema is its own and not `Target`.
    /// Answering `true` for it would refuse every program that takes a
    /// record's address, and reading its operand as a landing would give it a
    /// transfer to the first step of its own record.
    pub names_a_landing: bool,
    /// The row's trailing operand names a **record** the step enters.
    ///
    /// The five direct-call schemas and nothing else. It is a narrower
    /// question than [`Self::names_a_landing`], which nine schemas answer:
    /// that one asks whether a number may be left unstated, this one asks
    /// whether the step is an entry, and a reader wanting the second is not
    /// served by the first.
    ///
    /// It is here rather than as a `matches!` at the site that asks, because
    /// the site that asks reads the **argument count** off the bank column
    /// and a schema it failed to name would answer no arguments — a silent
    /// zero, which is the loss the module note above describes and not a
    /// refusal anybody would see.
    pub enters_a_record: bool,
    /// Which field of a step this row's constant is read out of.
    ///
    /// Not a `bool`, because the question has three answers and a pair of
    /// flags would let a row claim two of them at once.
    pub constant: Constant,
}

/// Nothing this backend asks about is true of this schema.
const NOTHING: Schema = Schema {
    unary: false,
    three_registers: false,
    combines: false,
    combines_constant: false,
    shuffle: false,
    wide_constant: false,
    halved_word: false,
    selects: false,
    accumulates: false,
    wide_multiply: false,
    compares_immediate: false,
    names_a_landing: false,
    enters_a_record: false,
    constant: Constant::Immediate,
};

/// Answers what one row's operand schema is.
///
/// Exhaustive, with no `_` arm and no `matches!`, which is the whole point of
/// the file. Every schema the registry declares is named, so one that splits
/// in two is a compile error here and a reader has to say which half each new
/// name is — which is the question that went unasked the last three times a
/// schema split under this crate.
#[must_use]
pub const fn schema(opcode: Opcode) -> Schema {
    match opcode.operand_layout() {
        OperandLayout::TwoRegisters => Schema {
            unary: ::polyasm_format::written::writes_a_register(opcode),
            ..NOTHING
        },
        OperandLayout::ThreeRegisters => Schema {
            three_registers: true,
            combines: true,
            ..NOTHING
        },
        OperandLayout::PackedRegisters => Schema {
            combines: true,
            ..NOTHING
        },
        OperandLayout::TwoRegistersU8 | OperandLayout::TwoRegistersI8 => {
            Schema {
                combines_constant: true,
                ..NOTHING
            }
        }
        OperandLayout::TwoRegistersU32 => Schema {
            combines_constant: true,
            constant: Constant::Auxiliary,
            ..NOTHING
        },
        OperandLayout::PackedU6 => Schema {
            combines_constant: true,
            constant: Constant::Packed,
            ..NOTHING
        },
        OperandLayout::ThreeRegistersU128 => Schema {
            shuffle: true,
            wide_constant: true,
            ..NOTHING
        },
        OperandLayout::RegisterU128 => Schema {
            wide_constant: true,
            ..NOTHING
        },
        OperandLayout::TwoU16 => Schema {
            halved_word: true,
            ..NOTHING
        },
        OperandLayout::RegisterImmediate8Target
        | OperandLayout::RegisterImmediate32Target
        | OperandLayout::SteppedTarget => Schema {
            compares_immediate: true,
            names_a_landing: true,
            ..NOTHING
        },
        OperandLayout::Target
        | OperandLayout::RegisterTarget
        | OperandLayout::TwoRegistersTarget => Schema {
            names_a_landing: true,
            ..NOTHING
        },
        OperandLayout::Record
        | OperandLayout::OneRegisterRecord
        | OperandLayout::TwoRegistersRecord
        | OperandLayout::ThreeRegistersRecord
        | OperandLayout::FourRegistersRecord => Schema {
            names_a_landing: true,
            enters_a_record: true,
            ..NOTHING
        },
        OperandLayout::SelectRegisters => Schema {
            selects: true,
            ..NOTHING
        },
        OperandLayout::AccumulateRegisters => Schema {
            accumulates: true,
            ..NOTHING
        },
        OperandLayout::WideMultiply => Schema {
            wide_multiply: true,
            ..NOTHING
        },
        OperandLayout::IntegerSpill | OperandLayout::IntegerRestore => NOTHING,
        OperandLayout::EpipeRunHost => NOTHING,
        OperandLayout::PacketAbsolute
        | OperandLayout::PacketIndirect
        | OperandLayout::PacketRange
        | OperandLayout::PacketBoundary => NOTHING,
        OperandLayout::RuntimeWorkRead => NOTHING,
        OperandLayout::RuntimeWorkAbort => NOTHING,
        OperandLayout::RuntimeWorkWake => NOTHING,
        OperandLayout::RuntimeWorkWakeCurrent => NOTHING,
        OperandLayout::None
        | OperandLayout::Site
        | OperandLayout::Register
        | OperandLayout::RegisterDisplacement
        | OperandLayout::RegisterRelocation
        | OperandLayout::JumpTable
        | OperandLayout::RegisterI8
        | OperandLayout::RegisterI16
        | OperandLayout::RegisterI32
        | OperandLayout::RegisterI64
        | OperandLayout::RegisterF64
        | OperandLayout::RegisterIndirect
        | OperandLayout::CountedCopy
        | OperandLayout::CountedFill
        | OperandLayout::CountedCompare
        | OperandLayout::AddressOffsetLoad
        | OperandLayout::AddressOffsetStore
        | OperandLayout::AddressGuardedLoad
        | OperandLayout::AddressGuardedStore
        | OperandLayout::AddressIndexedLoad
        | OperandLayout::AddressIndexedStore
        | OperandLayout::U32
        | OperandLayout::SyscallId
        | OperandLayout::RegisterU32
        // The one schema whose register slot is both an operand and the
        // destination, and this crate has no shape that says so. Named here
        // rather than beside `TwoRegistersU32`, whose flag would send the
        // walk to `Shape::BinaryConstant` and have it read a second register
        // slot the row does not carry.
        | OperandLayout::AccumulateU32
        | OperandLayout::ThreeRegistersU8
        | OperandLayout::SixRegisters
        | OperandLayout::AtomicLoad
        | OperandLayout::AtomicStore
        | OperandLayout::Atomic => NOTHING,
    }
}
