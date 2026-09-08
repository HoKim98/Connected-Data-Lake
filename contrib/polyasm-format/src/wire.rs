//! Which wire byte of one operand schema spells which operand.
//!
//! # What stood here
//!
//! The registry answered one number per schema: how many operand bytes a
//! decoder advances by. `RegisterDisplacement` and `RegisterU32` were both
//! "five", and nothing anywhere said that the first of those five is a
//! register and the remaining four are an address in one row and a constant
//! in the other. **Which byte is which operand lived in no declaration at
//! all.**
//!
//! So each side decided for itself. The encoder wrote the operands in the
//! order it happened to hold them, the decoder read them in the order it
//! happened to be written, and the two agreeing was a property of two
//! separately maintained match statements. Three of the schemas do not even
//! write their operands in the order their signature names them — the offset
//! store, the indexed store and the guarded store each put the value register
//! last or the address word first — and nothing but the two sides being
//! edited together kept that true.
//!
//! A third statement of the same thing sat outside the crate: a consumer that
//! asks where an operand landed, so it may write a relocation there, was
//! handed a raw byte index it computed itself.
//! [`crate::executable::OperandSite`] takes an `operand: usize`, and the
//! callers spell it as a literal or as an arity — a number whose meaning is
//! the schema's byte order, arrived at by reading the decoder.
//!
//! # What is here instead
//!
//! One declaration per schema, in wire order: what each run of bytes spells
//! and how many bytes it takes. Everything that used to be its own reading is
//! derived from it — the schema's byte length is the sum
//! ([`extent`]), where an operand sits is the running total
//! ([`offset`]), and how many register slots a schema names is the count of
//! its register fields ([`register_slots`]).
//!
//! A schema added to [`OperandLayout`] without a map here fails to compile,
//! because [`fields`] is one exhaustive match and no arm answers for a
//! schema that did not name itself.
//!
//! # Why some fields spell more than one operand
//!
//! Four schemas pack several operands into one word, and the word is one run
//! of bytes on the wire. A map that split such a word into per-operand fields
//! would be claiming byte boundaries that are not there — the guarded address
//! word puts three registers and a displacement inside four bytes, five bits
//! at a time. Each packing is therefore one named field, and what is inside
//! it is answered where the packing itself is declared:
//! [`crate::access::GuardedRegisters`] for the address word and
//! [`crate::saved`] for the frame-save word.
//!
//! # Why the arms are counted and not fixed
//!
//! One schema's length is not a constant. A jump table carries a landing per
//! arm and the count is on the wire ahead of them, so its last field is a
//! [`WireExtent::Counted`] run whose length is the number the field before it
//! holds. It is the only such field in the registry, and it is why [`extent`]
//! reads bytes at all rather than being a `const fn` of the schema.

use crate::{
    bank::SCHEMA_SLOTS,
    consts::TRANSFER_BYTES,
    error::{Error, ErrorKind},
    executable::OperandLayout,
    result::Result,
};

/// How many bytes one wire field takes.
///
/// A closed set of the extents the format spells, and never a number: an
/// extent written as a `usize` beside a field accepts a count, an offset and
/// a register number alike. Each answers its byte length as the size of the
/// scalar it is the wire spelling of, so nothing here is a written-down
/// number that could drift from what a decoder reads.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WireWidth {
    /// One byte, as a register slot and a byte-wide immediate take.
    One,

    /// Two bytes, as a half-word immediate and every packed word take.
    Two,

    /// Four bytes, as a landing, an address and a word-wide immediate take.
    Four,

    /// Eight bytes, as a double-word immediate takes.
    Eight,

    /// Sixteen bytes, as a shuffle mask and a vector constant take.
    Sixteen,
}

impl WireWidth {
    /// How many bytes of the wire this extent covers.
    #[inline]
    #[must_use]
    pub const fn bytes(self) -> usize {
        match self {
            Self::One => size_of::<u8>(),
            Self::Two => size_of::<u16>(),
            Self::Four => size_of::<u32>(),
            Self::Eight => size_of::<u64>(),
            Self::Sixteen => size_of::<u128>(),
        }
    }
}

/// The four-byte extent is the one a landing takes.
///
/// [`TRANSFER_BYTES`] is the specification's own statement of how wide a
/// landing is, and it knows nothing about the extents above. A landing
/// widened in one and not the other stops the build here rather than leaving
/// every transfer in a body four bytes from where the map says it sits.
const _: () = assert!(
    WireWidth::Four.bytes() == TRANSFER_BYTES,
    "the landing extent is not the width the specification declares",
);

/// Which of a decoded step's register slots one field fills.
///
/// A name and never an index, for the reason
/// [`crate::register::Register`] is: a slot ordinal written as a number sits
/// beside a register number, a byte count and a scale, and every one of them
/// type-checks where a slot is wanted.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SchemaSlot {
    /// The first slot a step carries.
    First,

    /// The second slot a step carries.
    Second,

    /// The third slot a step carries.
    Third,

    /// The fourth slot a step carries.
    Fourth,

    /// The fifth slot a step carries.
    Fifth,

    /// The sixth slot a step carries.
    Sixth,
}

impl SchemaSlot {
    /// Every slot a decoded step carries, in the order a step holds them.
    pub const EVERY: [Self; SCHEMA_SLOTS] = [
        Self::First,
        Self::Second,
        Self::Third,
        Self::Fourth,
        Self::Fifth,
        Self::Sixth,
    ];

    /// Where this slot sits in a step's own register array.
    ///
    /// The one way out to a number, for a reader indexing
    /// [`crate::decode::Fields::registers`] or the bank list beside it.
    #[inline]
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::First => 0,
            Self::Second => 1,
            Self::Third => 2,
            Self::Fourth => 3,
            Self::Fifth => 4,
            Self::Sixth => 5,
        }
    }
}

/// The named slots are as many as a decoded step carries.
///
/// Two statements of one width held against each other: the names above are
/// this module's, [`SCHEMA_SLOTS`] is the one a step's array is declared at,
/// and a schema that grew a seventh register would stop the build here rather
/// than have its last slot fall off the end of an array.
const _: () = assert!(
    SchemaSlot::EVERY.len() == SCHEMA_SLOTS,
    "the named schema slots are not as many as a step carries",
);

/// What one run of wire bytes spells.
///
/// The same vocabulary [`crate::signature`] states its sources in, minus the
/// one source that is not on the wire — a refusal's own program counter is
/// where the row was read and no byte carries it — and plus the packed words,
/// which are runs of bytes spelling several operands at once.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WireOperand {
    /// The register named in one of the step's slots.
    Register(SchemaSlot),

    /// The step's signed immediate.
    Signed,

    /// The step's unsigned immediate.
    Unsigned,

    /// The step's hundred-and-twenty-eight-bit immediate.
    Wide,

    /// The landing a transfer within this body reaches.
    Target,

    /// The record a direct call enters.
    Record,

    /// The image address a linker resolved into this row.
    Address,

    /// The indexed relocation target this row names.
    TargetIndex,

    /// The byte offset within the indexed relocation target.
    TargetOffset,

    /// The syscall this row names.
    SyscallId,

    /// How many landings this row's jump table holds.
    ArmCount,

    /// One landing of this row's jump table.
    Arm,

    /// The word packing three register slots.
    ///
    /// What is inside it is declared where the packing is, which is
    /// [`crate::consts::PACKED_REGISTER_BITS`] and the mask beside it.
    PackedRegisterWord,

    /// The word packing two register slots and a shift amount.
    PackedShiftWord,

    /// The word packing a base, a bound, an address and a displacement.
    ///
    /// [`crate::access::GuardedRegisters`] is what reads it, and is the one
    /// statement of which bits name which register.
    GuardedAddressWord,

    /// The word packing a frame's extent and the bank it preserves.
    ///
    /// [`crate::saved`] is what halves it, and is the one statement of which
    /// half is which.
    FrameSaveWord,

    /// An invocation-private slot identity, never a guest byte address.
    SpillSlot,
}

/// How many times one field's bytes appear.
///
/// Two answers and no third. A field either takes its extent once, or takes
/// it as many times as the number the field before it holds — which is the
/// jump table's landings and nothing else in the registry.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WireExtent {
    /// The field takes its extent exactly once.
    Once(WireWidth),

    /// The field takes its extent once per element, as many elements as the
    /// field declared immediately before it holds.
    Counted(WireWidth),
}

impl WireExtent {
    /// The extent one element of this field takes.
    #[inline]
    #[must_use]
    pub const fn width(self) -> WireWidth {
        match self {
            Self::Once(width) | Self::Counted(width) => width,
        }
    }
}

/// One run of a schema's operand bytes, named by what it spells.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WireField {
    /// What this run of bytes spells.
    pub operand: WireOperand,

    /// How many bytes it takes.
    pub extent: WireExtent,
}

/// Declares one schema's wire fields, in the order they are written.
///
/// The bodies below are lists and nothing else — no arithmetic, no repeated
/// spelling of a register slot's ordinal — so this exists to keep the
/// declarations to the one thing each of them states.
macro_rules! wire_fields {
    ($($operand:expr => $extent:ident($width:ident)),* $(,)?) => {
        &[$(WireField {
            operand: $operand,
            extent: WireExtent::$extent(WireWidth::$width),
        }),*]
    };
}

/// The wire fields one operand schema is written as, in wire order.
///
/// One exhaustive match and one arm per schema, so a schema added to
/// [`OperandLayout`] without a map here is named by the compiler.
///
/// A schema whose answer is empty carries no operand bytes at all, which is
/// two schemas: the row with no operands, and the row that refuses at the
/// counter it sits at and reads that counter from where it was decoded.
#[inline]
#[must_use]
pub const fn fields(layout: OperandLayout) -> &'static [WireField] {
    match layout {
        OperandLayout::None => &[],
        OperandLayout::Site => &[],
        OperandLayout::Target => wire_fields! {
            WireOperand::Target => Once(Four),
        },
        OperandLayout::Record => wire_fields! {
            WireOperand::Record => Once(Four),
        },
        OperandLayout::OneRegisterRecord => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Record => Once(Four),
        },
        OperandLayout::TwoRegistersRecord => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Register(SchemaSlot::Second) => Once(One),
            WireOperand::Record => Once(Four),
        },
        OperandLayout::ThreeRegistersRecord => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Register(SchemaSlot::Second) => Once(One),
            WireOperand::Register(SchemaSlot::Third) => Once(One),
            WireOperand::Record => Once(Four),
        },
        OperandLayout::FourRegistersRecord => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Register(SchemaSlot::Second) => Once(One),
            WireOperand::Register(SchemaSlot::Third) => Once(One),
            WireOperand::Register(SchemaSlot::Fourth) => Once(One),
            WireOperand::Record => Once(Four),
        },
        OperandLayout::Register => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
        },
        OperandLayout::RegisterIndirect => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
        },
        OperandLayout::RegisterTarget => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Target => Once(Four),
        },
        OperandLayout::RegisterDisplacement => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Address => Once(Four),
        },
        OperandLayout::RegisterRelocation => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::TargetIndex => Once(Four),
            WireOperand::TargetOffset => Once(Four),
        },
        OperandLayout::TwoRegistersTarget => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Register(SchemaSlot::Second) => Once(One),
            WireOperand::Target => Once(Four),
        },
        OperandLayout::RegisterImmediate8Target => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Unsigned => Once(One),
            WireOperand::Target => Once(Four),
        },
        OperandLayout::RegisterImmediate32Target => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Unsigned => Once(Four),
            WireOperand::Target => Once(Four),
        },
        OperandLayout::SteppedTarget => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Signed => Once(Four),
            WireOperand::Unsigned => Once(Four),
            WireOperand::Target => Once(Four),
        },
        OperandLayout::JumpTable => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::ArmCount => Once(Four),
            WireOperand::Arm => Counted(Four),
        },
        OperandLayout::TwoRegisters => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Register(SchemaSlot::Second) => Once(One),
        },
        OperandLayout::RegisterI8 => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Signed => Once(One),
        },
        OperandLayout::RegisterI16 => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Signed => Once(Two),
        },
        OperandLayout::RegisterI32 => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Signed => Once(Four),
        },
        OperandLayout::RegisterI64 => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Signed => Once(Eight),
        },
        OperandLayout::RegisterF64 => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Signed => Once(Eight),
        },
        OperandLayout::PackedRegisters => wire_fields! {
            WireOperand::PackedRegisterWord => Once(Two),
        },
        OperandLayout::PackedU6 => wire_fields! {
            WireOperand::PackedShiftWord => Once(Two),
        },
        OperandLayout::TwoRegistersU8 => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Register(SchemaSlot::Second) => Once(One),
            WireOperand::Signed => Once(One),
        },
        OperandLayout::TwoRegistersI8 => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Register(SchemaSlot::Second) => Once(One),
            WireOperand::Signed => Once(One),
        },
        OperandLayout::TwoRegistersU32 => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Register(SchemaSlot::Second) => Once(One),
            WireOperand::Unsigned => Once(Four),
        },
        OperandLayout::AccumulateRegisters => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Register(SchemaSlot::Second) => Once(One),
            WireOperand::Register(SchemaSlot::Third) => Once(One),
            WireOperand::Register(SchemaSlot::Fourth) => Once(One),
        },
        OperandLayout::SelectRegisters => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Register(SchemaSlot::Second) => Once(One),
            WireOperand::Register(SchemaSlot::Third) => Once(One),
            WireOperand::Register(SchemaSlot::Fourth) => Once(One),
        },
        OperandLayout::WideMultiply => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Register(SchemaSlot::Second) => Once(One),
            WireOperand::Register(SchemaSlot::Third) => Once(One),
            WireOperand::Register(SchemaSlot::Fourth) => Once(One),
        },
        OperandLayout::CountedCompare => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Register(SchemaSlot::Second) => Once(One),
            WireOperand::Register(SchemaSlot::Third) => Once(One),
            WireOperand::Register(SchemaSlot::Fourth) => Once(One),
        },
        OperandLayout::CountedCopy => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Register(SchemaSlot::Second) => Once(One),
            WireOperand::Register(SchemaSlot::Third) => Once(One),
        },
        OperandLayout::CountedFill => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Register(SchemaSlot::Second) => Once(One),
            WireOperand::Register(SchemaSlot::Third) => Once(One),
        },
        OperandLayout::AddressOffsetLoad => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Register(SchemaSlot::Second) => Once(One),
            WireOperand::Signed => Once(Four),
        },
        OperandLayout::AddressOffsetStore => wire_fields! {
            WireOperand::Register(SchemaSlot::Second) => Once(One),
            WireOperand::Signed => Once(Four),
            WireOperand::Register(SchemaSlot::First) => Once(One),
        },
        OperandLayout::AddressGuardedLoad => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::GuardedAddressWord => Once(Four),
        },
        OperandLayout::AddressGuardedStore => wire_fields! {
            WireOperand::GuardedAddressWord => Once(Four),
            WireOperand::Register(SchemaSlot::First) => Once(One),
        },
        OperandLayout::AddressIndexedLoad => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Register(SchemaSlot::Second) => Once(One),
            WireOperand::Register(SchemaSlot::Third) => Once(One),
            WireOperand::Unsigned => Once(One),
            WireOperand::Signed => Once(Four),
        },
        OperandLayout::AddressIndexedStore => wire_fields! {
            WireOperand::Register(SchemaSlot::Second) => Once(One),
            WireOperand::Register(SchemaSlot::Third) => Once(One),
            WireOperand::Unsigned => Once(One),
            WireOperand::Signed => Once(Four),
            WireOperand::Register(SchemaSlot::First) => Once(One),
        },
        OperandLayout::U32 => wire_fields! {
            WireOperand::Unsigned => Once(Four),
        },
        OperandLayout::TwoU16 => wire_fields! {
            WireOperand::FrameSaveWord => Once(Four),
        },
        OperandLayout::SyscallId => wire_fields! {
            WireOperand::SyscallId => Once(One),
        },
        OperandLayout::EpipeRunHost => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Register(SchemaSlot::Second) => Once(One),
            WireOperand::Register(SchemaSlot::Third) => Once(One),
            WireOperand::Register(SchemaSlot::Fourth) => Once(One),
        },
        OperandLayout::RuntimeWorkRead
        | OperandLayout::RuntimeWorkAbort
        | OperandLayout::RuntimeWorkWake => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
        },
        OperandLayout::RuntimeWorkWakeCurrent => &[],
        OperandLayout::PacketAbsolute => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Register(SchemaSlot::Second) => Once(One),
            WireOperand::Signed => Once(Four),
        },
        OperandLayout::PacketIndirect => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Register(SchemaSlot::Second) => Once(One),
            WireOperand::Register(SchemaSlot::Third) => Once(One),
        },
        OperandLayout::IntegerSpill | OperandLayout::IntegerRestore => {
            wire_fields! {
                WireOperand::Register(SchemaSlot::First) => Once(One),
                WireOperand::SpillSlot => Once(Two),
            }
        }
        OperandLayout::PacketRange => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Register(SchemaSlot::Second) => Once(One),
            WireOperand::Register(SchemaSlot::Third) => Once(One),
            WireOperand::Unsigned => Once(Four),
        },
        OperandLayout::PacketBoundary => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Register(SchemaSlot::Second) => Once(One),
        },
        OperandLayout::AccumulateU32 => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Unsigned => Once(Four),
        },
        OperandLayout::RegisterU32 => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Unsigned => Once(Four),
        },
        OperandLayout::RegisterU128 => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Wide => Once(Sixteen),
        },
        OperandLayout::ThreeRegisters => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Register(SchemaSlot::Second) => Once(One),
            WireOperand::Register(SchemaSlot::Third) => Once(One),
        },
        OperandLayout::ThreeRegistersU8 => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Register(SchemaSlot::Second) => Once(One),
            WireOperand::Register(SchemaSlot::Third) => Once(One),
            WireOperand::Unsigned => Once(One),
        },
        OperandLayout::ThreeRegistersU128 => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Register(SchemaSlot::Second) => Once(One),
            WireOperand::Register(SchemaSlot::Third) => Once(One),
            WireOperand::Wide => Once(Sixteen),
        },
        OperandLayout::SixRegisters => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Register(SchemaSlot::Second) => Once(One),
            WireOperand::Register(SchemaSlot::Third) => Once(One),
            WireOperand::Register(SchemaSlot::Fourth) => Once(One),
            WireOperand::Register(SchemaSlot::Fifth) => Once(One),
            WireOperand::Register(SchemaSlot::Sixth) => Once(One),
        },
        OperandLayout::AtomicLoad => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Register(SchemaSlot::Second) => Once(One),
            WireOperand::Signed => Once(Four),
        },
        OperandLayout::AtomicStore => wire_fields! {
            WireOperand::Register(SchemaSlot::Second) => Once(One),
            WireOperand::Signed => Once(Four),
            WireOperand::Register(SchemaSlot::Third) => Once(One),
        },
        OperandLayout::Atomic => wire_fields! {
            WireOperand::Register(SchemaSlot::First) => Once(One),
            WireOperand::Register(SchemaSlot::Second) => Once(One),
            WireOperand::Signed => Once(Four),
            WireOperand::Register(SchemaSlot::Third) => Once(One),
        },
    }
}

/// How many bytes one schema's operands take, read off the map.
///
/// The sum of the map's fields, which is the whole of what a schema's length
/// is. One field is a counted run, and the count is the number the field
/// before it holds, so the bytes read so far are consulted for it — which is
/// why this takes the operands rather than being a `const fn` of the schema
/// alone.
///
/// Refuses where the bytes in hand do not reach as far as the map says the
/// schema goes, so a caller holding the answer is holding a length its own
/// slice covers.
pub fn extent(layout: OperandLayout, operands: &[u8]) -> Result<usize> {
    let mut reached = 0_usize;
    for field in fields(layout) {
        let width = field.extent.width().bytes();
        let taken = match field.extent {
            WireExtent::Once(_) => width,
            WireExtent::Counted(_) => {
                let count = counted(operands, reached)?;
                count
                    .checked_mul(width)
                    .ok_or_else(|| Error::module(ErrorKind::LimitExceeded))?
            }
        };
        reached = reached
            .checked_add(taken)
            .ok_or_else(|| Error::module(ErrorKind::LimitExceeded))?;
    }
    if operands.len() < reached {
        return Err(Error::module(ErrorKind::UnexpectedEnd));
    }
    Ok(reached)
}

/// Where one operand's bytes begin within a schema's operands.
///
/// The running total of the map up to the named operand, which is the number
/// [`crate::executable::OperandSite`] wants and which every caller of it
/// computes for itself today.
///
/// Answers nothing for an operand the schema does not carry, and nothing for
/// an operand sitting **past** a counted run, because where such a field
/// begins is not a property of the schema. A counted run itself does have an
/// offset and answers it. No schema in the registry writes a field after its
/// counted run, so the second refusal is one this map cannot currently reach
/// and is here because the map admits it.
#[must_use]
pub fn offset(layout: OperandLayout, operand: WireOperand) -> Option<usize> {
    let mut reached = 0_usize;
    for field in fields(layout) {
        if field.operand == operand {
            return Some(reached);
        }
        match field.extent {
            WireExtent::Once(width) => {
                reached = reached.checked_add(width.bytes())?;
            }
            WireExtent::Counted(_) => return None,
        }
    }
    None
}

/// How many register slots one schema's own bytes name.
///
/// The count of the map's register fields. A packed word names registers too,
/// and this does not count them: what is inside a packing is answered where
/// the packing is declared, and a caller that wants the whole slot list asks
/// [`crate::bank::banks`], which is the registry's own per-slot column.
#[inline]
#[must_use]
pub fn register_slots(layout: OperandLayout) -> usize {
    fields(layout)
        .iter()
        .filter(|field| matches!(field.operand, WireOperand::Register(_)))
        .count()
}

/// Reads the count a counted run's length comes from.
///
/// The four bytes immediately before the run, which is where the map put the
/// field that holds it. A count of zero is refused: a jump table with no arms
/// is a transfer that reaches nothing and no writer emits one.
fn counted(operands: &[u8], at: usize) -> Result<usize> {
    let width = WireWidth::Four.bytes();
    let start = at
        .checked_sub(width)
        .ok_or_else(|| Error::module(ErrorKind::InvalidSection))?;
    let spelled = operands
        .get(start..at)
        .and_then(|bytes| <[u8; size_of::<u32>()]>::try_from(bytes).ok())
        .map(u32::from_le_bytes)
        .filter(|count| *count != 0)
        .ok_or_else(|| Error::module(ErrorKind::InvalidSection))?;
    usize::try_from(spelled)
        .map_err(|_| Error::module(ErrorKind::LimitExceeded))
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use super::{
        SchemaSlot, WireExtent, WireOperand, WireWidth, extent, fields, offset,
        register_slots,
    };
    use crate::{
        bank::{SCHEMA_SLOTS, banks},
        executable::Opcode,
        transfer::{branches, calls_direct},
    };

    /// Every opcode the registry names, in tag order.
    fn every_opcode() -> Vec<Opcode> {
        (0..=u16::MAX).filter_map(Opcode::from_tag).collect()
    }

    /// Every slot answers the index of its own place in the list.
    #[test]
    fn a_named_slot_indexes_where_it_stands() {
        let mut walked = 0_usize;
        for (at, slot) in SchemaSlot::EVERY.into_iter().enumerate() {
            assert_eq!(
                slot.index(),
                at,
                "a schema slot does not index where it is declared",
            );
            walked += 1;
        }

        assert_eq!(
            walked, SCHEMA_SLOTS,
            "the named slots are not as many as a step carries",
        );
    }

    /// Every row of the registry has a map, and the map covers its bytes.
    ///
    /// The denominator is every opcode the registry names. A row whose schema
    /// had no map could not reach this, because the match that answers one is
    /// exhaustive; what this counts is that the answer is a map of the row's
    /// **own** bytes, which is the register fields agreeing with the row's
    /// declared bank list.
    ///
    /// A packed word is the negative side: three schemas name registers the
    /// map does not carry as register fields, because the wire holds them
    /// inside one word, and those rows are counted apart rather than folded
    /// into the agreement.
    #[test]
    fn every_row_has_a_map_and_its_register_fields_are_the_row_s_slots() {
        let mut mapped = 0_usize;
        let mut agreeing = 0_usize;
        let mut packed = 0_usize;
        for opcode in every_opcode() {
            let layout = opcode.operand_layout();
            mapped += 1;
            let named = banks(opcode).named();
            let fielded = register_slots(layout);
            if fielded == named {
                agreeing += 1;
                continue;
            }
            assert!(
                fields(layout).iter().any(|field| matches!(
                    field.operand,
                    WireOperand::PackedRegisterWord
                        | WireOperand::PackedShiftWord
                        | WireOperand::GuardedAddressWord
                )),
                "{opcode:?} names {named} registers and its map carries \
                 {fielded} register fields with no packed word between them",
            );
            packed += 1;
        }

        assert_eq!(
            (mapped, agreeing + packed, agreeing, packed),
            (every_opcode().len(), mapped, 484, 123),
            "the map does not cover every row the registry names",
        );
    }

    #[test]
    fn fixed_copies_encode_destination_before_source() {
        let expected = [
            WireOperand::Register(SchemaSlot::First),
            WireOperand::Register(SchemaSlot::Second),
        ];
        for opcode in [Opcode::MemoryCopy8, Opcode::MemoryCopy64] {
            let actual: Vec<WireOperand> = fields(opcode.operand_layout())
                .iter()
                .map(|field| field.operand)
                .collect();
            assert_eq!(actual, expected);
            assert_eq!(extent(opcode.operand_layout(), &[3, 7]), Ok(2));
        }
    }

    /// Dedicated ePipe and runtime rows carry registers only, in the field
    /// order their operand structs name.
    #[test]
    fn epipe_and_runtime_rows_have_dedicated_wire_contracts() {
        let epipe = Opcode::EpipeRunHost.operand_layout();
        let actual: Vec<WireOperand> =
            fields(epipe).iter().map(|field| field.operand).collect();
        assert_eq!(Opcode::EpipeRunHost.tag(), 5146);
        assert_eq!(
            actual,
            [
                WireOperand::Register(SchemaSlot::First),
                WireOperand::Register(SchemaSlot::Second),
                WireOperand::Register(SchemaSlot::Third),
                WireOperand::Register(SchemaSlot::Fourth),
            ]
        );
        assert_eq!(extent(epipe, &[0; 4]), Ok(4));

        for (opcode, tag) in [
            (Opcode::RuntimeWorkRead, 5147),
            (Opcode::RuntimeWorkAbort, 5148),
            (Opcode::RuntimeWorkWake, 5149),
        ] {
            let layout = opcode.operand_layout();
            assert_eq!(opcode.tag(), tag);
            let actual: Vec<WireOperand> =
                fields(layout).iter().map(|field| field.operand).collect();
            assert_eq!(actual, [WireOperand::Register(SchemaSlot::First)]);
            assert_eq!(extent(layout, &[0]), Ok(1));
        }

        let current = Opcode::RuntimeWorkWakeCurrent.operand_layout();
        assert_eq!(Opcode::RuntimeWorkWakeCurrent.tag(), 5150);
        assert!(fields(current).is_empty());
        assert_eq!(extent(current, &[]), Ok(0));
    }

    #[test]
    fn address_targets_encode_index_before_offset() {
        let expected = [
            WireOperand::Register(SchemaSlot::First),
            WireOperand::TargetIndex,
            WireOperand::TargetOffset,
        ];
        for (opcode, tag) in
            [(Opcode::DataAddress, 5136), (Opcode::FunctionAddress, 5137)]
        {
            let layout = opcode.operand_layout();
            let actual: Vec<WireOperand> =
                fields(layout).iter().map(|field| field.operand).collect();
            assert_eq!(opcode.tag(), tag);
            assert_eq!(opcode.access(), None);
            assert_eq!(actual, expected);
            assert_eq!(offset(layout, WireOperand::TargetIndex), Some(1));
            assert_eq!(offset(layout, WireOperand::TargetOffset), Some(5));
            assert_eq!(extent(layout, &[0; 9]), Ok(9));
        }
    }

    /// Every field of every map begins where the running total says.
    ///
    /// Walks each schema's own map and asks [`offset`] for each field
    /// independently, so the two readings of one map are held against each
    /// other. A counted run has an offset of its own — it begins where the
    /// map put it — and what has none is anything written after one, which
    /// is why the walk also holds a counted run to being its schema's last
    /// field.
    ///
    /// The negative side is an operand no schema carries: every map is asked
    /// for the hundred-and-twenty-eight-bit immediate, and the two schemas
    /// that carry one are the only ones that answer.
    #[test]
    fn every_field_of_a_map_sits_where_the_running_total_puts_it() {
        let mut placed = 0_usize;
        let mut counted = 0_usize;
        let mut carries_wide = 0_usize;
        let mut carries_no_wide = 0_usize;
        let mut schemas = Vec::new();
        for opcode in every_opcode() {
            let layout = opcode.operand_layout();
            if schemas.contains(&layout) {
                continue;
            }
            schemas.push(layout);

            let mut reached = 0_usize;
            let mut written = 0_usize;
            let carried = fields(layout).len();
            for field in fields(layout) {
                assert_eq!(
                    offset(layout, field.operand),
                    Some(reached),
                    "{layout:?} places {:?} elsewhere",
                    field.operand,
                );
                written += 1;
                match field.extent {
                    WireExtent::Once(width) => {
                        placed += 1;
                        reached += width.bytes();
                    }
                    WireExtent::Counted(_) => {
                        counted += 1;
                        assert_eq!(
                            written, carried,
                            "{layout:?} writes a field after a counted run",
                        );
                    }
                }
            }

            match offset(layout, WireOperand::Wide) {
                Some(_) => carries_wide += 1,
                None => carries_no_wide += 1,
            }
        }

        assert_eq!(
            (schemas.len(), placed + counted, counted, carries_wide),
            (65, 165, 1, 2),
            "the maps do not place their fields where they are written",
        );
        assert_eq!(
            carries_no_wide,
            schemas.len() - carries_wide,
            "a schema neither carries a wide immediate nor refuses one",
        );
    }

    /// A branch ends its map in a landing and a direct call ends it in a
    /// record.
    ///
    /// [`branches`] and [`calls_direct`] are two readings this map knows
    /// nothing about: both name schemas outright, and both were written
    /// before the map existed. What they claim about a row is a claim about
    /// its **tail** — a branch reaches a step of the body it is in, a direct
    /// call reaches a record of the image — so a map whose last field spelled
    /// the other of the two would be a row where a rewrite that repairs
    /// landings walked into the record table.
    ///
    /// The remainder is counted rather than asserted away, because one row
    /// legitimately falls outside both readings: the unconditional jump ends
    /// in a landing and takes no branch, and the crate has no reading that
    /// names it. What must be **nothing** is a row ending in a record that no
    /// direct-call reading claims — that would be a row reaching the image's
    /// table with nobody resolving it. The jump table is what makes the count
    /// bite, since it carries landings and none of them at the tail.
    #[test]
    fn a_branch_ends_in_a_landing_and_a_direct_call_ends_in_a_record() {
        let mut branching = 0_usize;
        let mut calling = 0_usize;
        let mut unconditional = 0_usize;
        let mut stray = 0_usize;
        let mut neither = 0_usize;
        for opcode in every_opcode() {
            let last = fields(opcode.operand_layout()).last().copied();
            let tail = last.map(|field| field.operand);
            let landing = Some(WireExtent::Once(WireWidth::Four));
            if branches(opcode) {
                branching += 1;
                assert_eq!(
                    (tail, last.map(|field| field.extent)),
                    (Some(WireOperand::Target), landing),
                    "{opcode:?} branches and its map ends in {last:?}",
                );
                continue;
            }
            if calls_direct(opcode) {
                calling += 1;
                assert_eq!(
                    (tail, last.map(|field| field.extent)),
                    (Some(WireOperand::Record), landing),
                    "{opcode:?} calls a record and its map ends in {last:?}",
                );
                continue;
            }
            match tail {
                Some(WireOperand::Target) => unconditional += 1,
                Some(WireOperand::Record) => stray += 1,
                _ => neither += 1,
            }
        }

        assert_eq!(
            (
                branching,
                calling,
                unconditional,
                stray,
                neither,
                branching + calling + unconditional + stray + neither,
            ),
            (62, 5, 3, 0, 537, every_opcode().len()),
            "the transfer readings do not agree with the maps' tails",
        );
    }

    /// A schema's byte length is the sum of its map, arms included.
    ///
    /// The jump table is walked apart because its length is not a constant:
    /// a table of one arm and a table of sixteen are the same schema and
    /// different lengths, and a map that answered one number for both would
    /// be the fixed-length reading this replaced.
    #[test]
    fn a_counted_run_lengthens_the_schema_by_what_it_counts() {
        let mut counts = 0_usize;
        for arms in 1..=16_u32 {
            let mut operands = Vec::new();
            operands.push(0);
            operands.extend_from_slice(&arms.to_le_bytes());
            for arm in 0..arms {
                operands.extend_from_slice(&arm.to_le_bytes());
            }
            let layout = Opcode::BrTable32.operand_layout();
            assert_eq!(
                extent(layout, &operands).ok(),
                Some(operands.len()),
                "a jump table of {arms} arms is not its own length",
            );
            counts += 1;

            let short = operands.get(..operands.len() - 1).unwrap_or_default();
            assert!(
                extent(layout, short).is_err(),
                "a jump table of {arms} arms accepts one byte too few",
            );
        }

        assert_eq!(counts, 16, "the counted run was not walked");
    }
}
