//! Which wire byte of one operand schema spells which operand.
//!
//! # Why a map
//!
//! A schema's byte count alone leaves open which byte is which operand:
//! `RegisterDisplacement` and `RegisterU32` are both five bytes, a register
//! then an address in one row and a register then a constant in the other.
//! Three schemas write their operands in an order apart from their signature
//! — the offset store, the indexed store and the guarded store put the value
//! register last or the address word first. So the encoder, the decoder and
//! every consumer that writes a relocation through
//! [`crate::executable::OperandSite`] read one map.
//!
//! # The map
//!
//! One declaration per schema, in wire order: what each run of bytes spells
//! and how many bytes it takes. Every reading is derived from it — the schema's
//! byte length is the sum ([`extent`]), where an operand sits is the running
//! total ([`offset`]), and how many register slots a schema names is the count
//! of its register fields ([`register_slots`]).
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
/// one source the wire leaves out — a trap's own program counter is where the
/// row was read and no byte carries it — and plus the packed words,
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
/// two schemas: the row with no operands, and the row that stops at the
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
/// Stops where the bytes in hand end before the map says the schema ends, so a
/// caller holding the answer is holding a length its own slice covers.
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
/// [`crate::executable::OperandSite`] wants.
///
/// Answers nothing for an operand the schema does not carry, and nothing for
/// an operand sitting **past** a counted run, because where such a field
/// begins is not a property of the schema. A counted run itself does have an
/// offset and answers it. Every schema in the registry ends with its counted
/// run, and the second `None` stays because the map admits that shape.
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
/// field that holds it. A count of zero stops the read: a jump table with no
/// arms is a transfer that reaches nothing and no writer emits one.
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
