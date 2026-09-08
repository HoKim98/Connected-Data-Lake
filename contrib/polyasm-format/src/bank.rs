//! Which register file each operand slot of one instruction names.
//!
//! A PolyASM step carries [`SCHEMA_SLOTS`] register slots and a machine has
//! to know, for each one, which of its register files that slot indexes.
//! [`Access`] answers where the *memory* side of an instruction goes and it
//! answers for the two hundred and twenty-eight rows of the registry that
//! touch memory, which is a little over two fifths of it; the
//! floating-point and vector opcodes that touch none had nowhere to say which
//! file they name at all, and a machine reading them off the opcode's spelling
//! is reading a name, not a declaration.
//!
//! **One bank per opcode does not serve.** A hundred and thirty rows name
//! more than one file at once. `Feq32` reads two floating-point registers and
//! writes an *integer* one; `Vbitmask8x16` reads a vector and writes an
//! integer; `VSplatF32` reads a float and writes a vector; every shift of a
//! vector by a scalar takes its amount from the integer file. `FSelect32`
//! settles the shape on its own: its condition is an integer and its other
//! three operands are floats, so no pairing of "what it writes" with "what it
//! reads" can state it and only a per-slot answer can.
//!
//! The answer is declared on the opcode, in `opcode.rs`, beside the tag, the
//! operand schema and the access, and it is **not optional there**. A row that
//! says nothing about memory is saying it touches none, which is the ordinary
//! case; a row that said nothing about banks would be saying nothing at all,
//! and a reader would have to guess. A table standing beside the registry
//! goes wrong in a way nothing detects, which is what every module of this
//! crate that answers such a question replaced. The registry
//! is the only place that knows the whole set, so it is the only place that can
//! be made to answer for all of it.
//!
//! # How a row spells it
//!
//! One bracketed file per slot, in slot order, and `_` for a slot the row
//! names no register in: `[Float Float Float]`, `[Vector Integer]`,
//! `[_ Integer Integer]` for the atomic store that names no destination, `[]`
//! for a row that names none at all. Not an expression — **tokens**, because
//! the two readings below both need them and one of the two cannot read an
//! expression at all.
//!
//! A count spelling stood here — `integers(3)`, `floats(2)` — beside four
//! constructors for the rows whose slots differ, and a literal array for the
//! one shape none of them could say. Six ways to write one column, and the
//! column was still only ever read as a value.
//!
//! # The two readings
//!
//! [`crate::bank_slots`] reads the tokens as the [`Banks`] a machine asks for
//! at run time. [`crate::bank_file`] reads the same tokens as the [`File`]
//! **type** one slot's operand carries, which is what [`crate::signature`]
//! writes a row's operand struct from — so `Fadd32`'s `lhs` is a floating-point
//! register in the type system and an integer one written there does not
//! compile.
//!
//! Two readings, one statement. A row's banks cannot say one thing to the
//! machine and another to the compiler, because there is only the one row to
//! change.
//!
//! [`Access`]: crate::access::Access

use crate::{access::Span, executable::Opcode};

/// How many register slots one decoded instruction carries.
///
/// Re-exported here because this is the module that says what each slot
/// names, and a consumer holding an array of slots has to be able to spell
/// its length. Nothing outside this crate could, so
/// `polytime-machine-polyasm` recovered the number by asking an empty
/// [`Banks`] how many slots it has — a second statement of one length,
/// right only while the two agree, and a consumer that got it wrong would
/// size an array the decoder writes past.
pub use crate::consts::SCHEMA_SLOTS;

/// One of the register files a PolyASM operand slot can name.
///
/// A closed set and not a number, because a machine picks a physical file by
/// what the bank *is*: an ordinal would make that choice a comparison against
/// a value whose meaning lived in this declaration's ordering, and adding a
/// file would silently renumber every consumer that had written one down.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Bank {
    /// The floating-point file, holding one scalar `f32` or `f64`.
    Float,

    /// The integer file, holding one whole register-wide integer.
    ///
    /// Also what every address, every branch condition, every call argument
    /// and every vector shift amount names, which is why this is the answer
    /// most slots give.
    Integer,

    /// The vector file, holding one packed value of the opcode's own width.
    Vector,
}

impl Bank {
    /// How wide one register of this file is.
    ///
    /// A machine laying out a guest register file has to know how far apart
    /// two registers of a bank sit, and the format stated it for two of the
    /// three: [`crate::executable::STACK_SLOT_BYTES`] says a scalar register is
    /// eight bytes, and nothing said what a vector register is. So every
    /// machine wrote sixteen beside its own layout, as a bare number of its
    /// own, and the width the registry's packed rows actually use and the
    /// width a spill slot is sized at were two statements free to drift.
    ///
    /// This is the one. It answers a [`Span`] and not a byte count, because a
    /// register width and an access width are the same closed set of seven and
    /// a machine holding one already knows what to do with it — a `u8` here
    /// would be a number a reader has to bound before it can trust it, which
    /// is the shape [`Span`] exists to remove.
    ///
    /// The vector answer is [`Span::Sixteen`], which is the width every packed
    /// row of the registry lands in: `lane.bytes * lane.lanes` is sixteen for
    /// all twelve rows that index a lane, and the test beside this holds it
    /// there, so a wider vector bank cannot arrive here without the rows that
    /// would fill it.
    #[inline]
    #[must_use]
    pub const fn register_span(self) -> Span {
        match self {
            Self::Float | Self::Integer => Span::Eight,
            Self::Vector => Span::Sixteen,
        }
    }
}

/// Which register file each of one instruction's register slots names.
///
/// Indexed exactly as a decoded instruction holds its register slots, so a
/// reader zips the two and never has to know how the operands are laid out on
/// the wire. A slot that names no register at all answers `None`, an
/// instruction that names two registers leaves the last four unnamed, an
/// atomic store names no destination and leaves its *first* slot unnamed, and
/// a `PackedU6` shift carries its amount in the third slot as a number, so
/// that slot names no register. `None` is the whole of that statement, so
/// nothing has to compare a slot against a count or a sentinel to learn it
/// holds nothing.
///
/// The array is the only spelling. A row writes it through
/// [`crate::bank_slots`], which reads one bracketed file per slot and `_` for
/// a slot that names none, so a row whose named slots are not the leading ones
/// says so directly rather than through a constructor picked to match its
/// shape.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Banks(pub [Option<Bank>; SCHEMA_SLOTS]);

impl Banks {
    /// Answers how many of the slots name a register.
    ///
    /// What a walk that has to visit every register operand asks, and what
    /// the completeness test compares against the operand schema: the two are
    /// independent statements of the same count, and a row that miscounts is
    /// exactly the quietly-wrong table this declaration exists to prevent.
    #[inline]
    pub const fn named(&self) -> usize {
        let mut count = 0;
        let mut at = 0;
        while at < SCHEMA_SLOTS {
            if let Some(slot) = self.0.get(at)
                && slot.is_some()
            {
                count += 1;
            }
            at += 1;
        }
        count
    }

    /// Answers what each slot names, in the order a decoded step holds them.
    ///
    /// The whole array is borrowed, because an accessor taking a slot
    /// number has to answer something for a number past the last slot, and
    /// every answer it could give is a lie: `None` says "this slot names no
    /// register" about a slot the width leaves out. Handing back the array
    /// leaves the reader's own `get` to say that.
    #[inline]
    pub const fn slots(&self) -> &[Option<Bank>; SCHEMA_SLOTS] {
        &self.0
    }
}

/// Answers which register file each of one opcode's slots names.
///
/// A delegation, because the answer is declared on the opcode itself. It is
/// here so a consumer that reads [`crate::access::access`] reaches for
/// both the same way, and so this module owns the vocabulary and the accessor
/// together the way `access` does.
#[inline]
pub const fn banks(opcode: Opcode) -> Banks {
    opcode.banks()
}

/// One register file, named as a type rather than as a value.
///
/// [`Bank`] answers "which file does this slot name" to a reader holding a
/// value; this answers the same question to the **compiler**, so that a
/// register operand of one file cannot be written where another is wanted.
/// Every implementor is a unit struct with no state, so a register carrying
/// its file costs exactly what a register costs.
///
/// Sealed, because the specification names three files and a fourth
/// implementor written outside this crate would be a file the registry
/// cannot spell — [`crate::bank_file`] answers only these three names.
pub trait File: private::Sealed + Copy + core::fmt::Debug {
    /// Which file this type names, for a reader that wants the value.
    ///
    /// The one way back from the type to [`Bank`], so nothing has to keep a
    /// second table pairing the two.
    const BANK: Bank;

    /// The one value this file has.
    ///
    /// A file type is a unit struct, so it has exactly one value and naming
    /// the type names it. This is what lets a **derived** writer — a decoder
    /// assembling a row out of the registry's own tokens — fill the field
    /// without spelling a file it would otherwise be stating a second time.
    /// A hand-written site spells the unit struct instead, which is the whole
    /// point of the field being there.
    const FILE: Self;
}

/// Keeps the file set closed at three.
mod private {
    /// Implemented for the three files this module names and nothing else.
    pub trait Sealed {}
}

/// The floating-point file, as a type.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FloatFile;

impl private::Sealed for FloatFile {}

impl File for FloatFile {
    const BANK: Bank = Bank::Float;
    const FILE: Self = Self;
}

/// The integer file, as a type.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IntegerFile;

impl private::Sealed for IntegerFile {}

impl File for IntegerFile {
    const BANK: Bank = Bank::Integer;
    const FILE: Self = Self;
}

/// The vector file, as a type.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VectorFile;

impl private::Sealed for VectorFile {}

impl File for VectorFile {
    const BANK: Bank = Bank::Vector;
    const FILE: Self = Self;
}

/// Names the [`File`] one slot of a row's bank declaration spells.
///
/// The registry spells a row's banks as one bracketed file per slot —
/// `[Float Integer Integer]` — and [`crate::signature`] carries those tokens
/// to the place a row's operand struct is written. This is what turns the
/// slot's token into the type that slot's register operand carries, so
/// `Fadd32`'s `lhs` is a floating-point register and an integer one written
/// there is a compile error at that field.
///
/// # Why by index and not by munching
///
/// `macro_rules` cannot subtract one from a literal, so the index cannot be
/// counted down while the list is peeled. One rule per slot is the whole of
/// the alternative, and it is bounded by [`SCHEMA_SLOTS`] the same way the
/// slots themselves are: a row that named a seventh would match no rule.
///
/// A slot the registry leaves unnamed is spelled `_`, and no rule answers a
/// file for it. That is deliberate — a signature reading a register out of a
/// slot the row names nothing in is reading an array cell no decoder wrote,
/// and it stops the build at the row rather than being caught by a walk.
#[macro_export]
macro_rules! bank_file {
    ([$named:tt $($rest:tt)*] 0) => { $crate::bank_file!(@name $named) };
    ([$_0:tt $named:tt $($rest:tt)*] 1) => {
        $crate::bank_file!(@name $named)
    };
    ([$_0:tt $_1:tt $named:tt $($rest:tt)*] 2) => {
        $crate::bank_file!(@name $named)
    };
    ([$_0:tt $_1:tt $_2:tt $named:tt $($rest:tt)*] 3) => {
        $crate::bank_file!(@name $named)
    };
    ([$_0:tt $_1:tt $_2:tt $_3:tt $named:tt $($rest:tt)*] 4) => {
        $crate::bank_file!(@name $named)
    };
    ([$_0:tt $_1:tt $_2:tt $_3:tt $_4:tt $named:tt $($rest:tt)*] 5) => {
        $crate::bank_file!(@name $named)
    };
    (@name Float) => { $crate::bank::FloatFile };
    (@name Integer) => { $crate::bank::IntegerFile };
    (@name Vector) => { $crate::bank::VectorFile };
}

/// Reads a row's bank declaration as the [`Banks`] the row states.
///
/// The other half of [`crate::bank_file`]: that one answers a type for one
/// slot, this one answers the whole row's value for [`Opcode::banks`]. Both
/// read the same tokens, so the value a machine asks for at run time and the
/// type its operand carries at compile time cannot part.
///
/// # Why one rule per arity
///
/// The array a [`Banks`] holds is [`SCHEMA_SLOTS`] wide and a row names as
/// many slots as it names, so the rest are padded with the absence
/// [`Banks`]'s own array spells. The padding is written out because a row
/// naming more slots than the width has to stop the build, and matching one
/// rule per arity is what makes it stop: there is no seventh rule.
///
/// The width is not written down twice. Each rule spells an array literal
/// that has to be a `[Option<Bank>; SCHEMA_SLOTS]`, so a width changed at
/// [`SCHEMA_SLOTS`]'s own declaration and not here fails at these expressions
/// and names them.
#[macro_export]
macro_rules! bank_slots {
    ([]) => {
        $crate::bank::Banks([
            ::core::option::Option::None,
            ::core::option::Option::None,
            ::core::option::Option::None,
            ::core::option::Option::None,
            ::core::option::Option::None,
            ::core::option::Option::None,
        ])
    };
    ([$a:tt]) => {
        $crate::bank::Banks([
            $crate::bank_slots!(@slot $a),
            ::core::option::Option::None,
            ::core::option::Option::None,
            ::core::option::Option::None,
            ::core::option::Option::None,
            ::core::option::Option::None,
        ])
    };
    ([$a:tt $b:tt]) => {
        $crate::bank::Banks([
            $crate::bank_slots!(@slot $a),
            $crate::bank_slots!(@slot $b),
            ::core::option::Option::None,
            ::core::option::Option::None,
            ::core::option::Option::None,
            ::core::option::Option::None,
        ])
    };
    ([$a:tt $b:tt $c:tt]) => {
        $crate::bank::Banks([
            $crate::bank_slots!(@slot $a),
            $crate::bank_slots!(@slot $b),
            $crate::bank_slots!(@slot $c),
            ::core::option::Option::None,
            ::core::option::Option::None,
            ::core::option::Option::None,
        ])
    };
    ([$a:tt $b:tt $c:tt $d:tt]) => {
        $crate::bank::Banks([
            $crate::bank_slots!(@slot $a),
            $crate::bank_slots!(@slot $b),
            $crate::bank_slots!(@slot $c),
            $crate::bank_slots!(@slot $d),
            ::core::option::Option::None,
            ::core::option::Option::None,
        ])
    };
    ([$a:tt $b:tt $c:tt $d:tt $e:tt]) => {
        $crate::bank::Banks([
            $crate::bank_slots!(@slot $a),
            $crate::bank_slots!(@slot $b),
            $crate::bank_slots!(@slot $c),
            $crate::bank_slots!(@slot $d),
            $crate::bank_slots!(@slot $e),
            ::core::option::Option::None,
        ])
    };
    ([$a:tt $b:tt $c:tt $d:tt $e:tt $f:tt]) => {
        $crate::bank::Banks([
            $crate::bank_slots!(@slot $a),
            $crate::bank_slots!(@slot $b),
            $crate::bank_slots!(@slot $c),
            $crate::bank_slots!(@slot $d),
            $crate::bank_slots!(@slot $e),
            $crate::bank_slots!(@slot $f),
        ])
    };
    (@slot _) => { ::core::option::Option::None };
    (@slot Float) => {
        ::core::option::Option::Some($crate::bank::Bank::Float)
    };
    (@slot Integer) => {
        ::core::option::Option::Some($crate::bank::Bank::Integer)
    };
    (@slot Vector) => {
        ::core::option::Option::Some($crate::bank::Bank::Vector)
    };
}

/// The width the padding above writes out is the width a row is allowed.
///
/// [`bank_slots`] has one rule per arity up to six, and six is what
/// [`SCHEMA_SLOTS`] says. A width raised in [`crate::consts`] would leave the
/// last slots of every row unreachable by any rule, and a width lowered would
/// stop the arrays above from being [`Banks`] at all — this says the first of
/// those out loud rather than leaving it to a row nobody adds.
const _: () = assert!(
    SCHEMA_SLOTS == 6,
    "the bank declaration has one rule per slot and the width moved",
);

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use super::*;
    use crate::{
        access::{AddressFamily, GUARDED_REGISTERS, Value, access},
        executable::{AtomicOperation, OperandLayout},
        packed::packed,
    };

    /// The vector bank's register width is the width the packed rows fill.
    ///
    /// [`Bank::register_span`] declares sixteen and the registry states the
    /// same number a second way: every row that indexes a lane says how wide
    /// one lane is and how many of them the register holds, and the product is
    /// the register. If a wider vector family ever lands, its rows say so here
    /// first and this test is what refuses the stale declaration — which is
    /// the whole reason a machine reads the width from the format rather than
    /// writing sixteen beside its own file layout.
    #[test]
    fn every_packed_row_fills_the_span_the_vector_bank_declares() {
        let declared = Bank::Vector.register_span().bytes();
        let rows: Vec<(Opcode, u8)> = (0..=u16::MAX)
            .filter_map(Opcode::from_tag)
            .filter_map(|opcode| {
                packed(opcode)
                    .map(|lane| (opcode, lane.bytes.wrapping_mul(lane.lanes)))
            })
            .collect();

        assert_eq!(rows.len(), 12);
        for (opcode, filled) in rows {
            assert_eq!(filled, declared, "{opcode:?} fills {filled} bytes");
        }
    }

    /// A scalar register of either scalar bank is the stack slot the
    /// specification fixes.
    ///
    /// The integer and floating files are eight bytes because a PolyASM
    /// register is sixty-four bits, and
    /// [`crate::executable::STACK_SLOT_BYTES`] is where that is stated.
    /// Holding the two together is what stops [`Bank::register_span`] from
    /// becoming a third, private width.
    #[test]
    fn both_scalar_banks_are_one_stack_slot_wide() {
        for bank in [Bank::Float, Bank::Integer] {
            assert_eq!(
                usize::from(bank.register_span().bytes()),
                crate::executable::STACK_SLOT_BYTES,
            );
        }
    }

    /// How many register slots one operand schema carries.
    ///
    /// A second statement of the registry's own layouts, and deliberately so:
    /// a test exists to hold two independent declarations against each other,
    /// and this one is what makes a row's slot count answerable at all. The
    /// match is exhaustive, so a schema added to [`OperandLayout`] stops the
    /// build here rather than joining the set of rows nothing checks.
    ///
    /// One schema answers `None` because it determines no count. `Atomic`
    /// carries a destination and a source only where its operation names
    /// them, which is why the atomics are held by a test of their own.
    ///
    /// This counts the registers the schema's **bytes** name. A guarded
    /// access names three more inside its word, and those are added by the
    /// caller from the access's own family.
    ///
    /// The schema says which it is now. `RegisterU32` used to be carried by a
    /// guarded float load and by `FConst32` alike — one schema whose word is
    /// three packed registers and a displacement in one row and a plain
    /// constant in the other — so this could not answer and the caller had to
    /// reach past it. The guarded rows carry `AddressGuardedLoad` and
    /// `AddressGuardedStore`, which are also what say which end of the
    /// schema the value register sits at.
    fn schema_slots(layout: OperandLayout) -> Option<usize> {
        Some(match layout {
            OperandLayout::None
            | OperandLayout::Site
            | OperandLayout::Target
            | OperandLayout::Record
            | OperandLayout::U32
            | OperandLayout::TwoU16
            | OperandLayout::SyscallId
            | OperandLayout::RuntimeWorkWakeCurrent => 0,
            OperandLayout::JumpTable
            | OperandLayout::Register
            | OperandLayout::RegisterIndirect
            | OperandLayout::RegisterTarget
            | OperandLayout::RegisterDisplacement
            | OperandLayout::RegisterRelocation
            | OperandLayout::RegisterI8
            | OperandLayout::RegisterI16
            | OperandLayout::RegisterI32
            | OperandLayout::RegisterI64
            | OperandLayout::RegisterF64
            | OperandLayout::RegisterImmediate8Target
            | OperandLayout::RegisterImmediate32Target
            | OperandLayout::SteppedTarget
            | OperandLayout::AccumulateU32
            | OperandLayout::RegisterU32
            | OperandLayout::RegisterU128
            | OperandLayout::AddressGuardedLoad
            | OperandLayout::AddressGuardedStore
            | OperandLayout::OneRegisterRecord
            | OperandLayout::RuntimeWorkRead
            | OperandLayout::RuntimeWorkAbort
            | OperandLayout::RuntimeWorkWake
            | OperandLayout::IntegerSpill
            | OperandLayout::IntegerRestore => 1,
            OperandLayout::PacketAbsolute
            | OperandLayout::PacketBoundary
            | OperandLayout::TwoRegisters
            | OperandLayout::TwoRegistersRecord
            | OperandLayout::TwoRegistersTarget
            | OperandLayout::TwoRegistersU8
            | OperandLayout::TwoRegistersI8
            | OperandLayout::TwoRegistersU32
            | OperandLayout::AddressOffsetLoad
            | OperandLayout::AddressOffsetStore
            | OperandLayout::PackedU6 => 2,
            OperandLayout::PacketRange
            | OperandLayout::PacketIndirect
            | OperandLayout::PackedRegisters
            | OperandLayout::ThreeRegisters
            | OperandLayout::CountedCopy
            | OperandLayout::CountedFill
            | OperandLayout::ThreeRegistersU8
            | OperandLayout::ThreeRegistersU128
            | OperandLayout::AddressIndexedLoad
            | OperandLayout::AddressIndexedStore
            | OperandLayout::ThreeRegistersRecord => 3,
            OperandLayout::AtomicLoad => 2,
            OperandLayout::FourRegistersRecord
            | OperandLayout::AccumulateRegisters
            | OperandLayout::SelectRegisters
            | OperandLayout::WideMultiply
            | OperandLayout::CountedCompare
            | OperandLayout::EpipeRunHost => 4,
            OperandLayout::SixRegisters => 6,
            OperandLayout::AtomicStore | OperandLayout::Atomic => {
                return None;
            }
        })
    }

    /// Every opcode the registry names, in tag order.
    fn every_opcode() -> Vec<Opcode> {
        (0..=u16::MAX).filter_map(Opcode::from_tag).collect()
    }

    /// Every row answers, and its count agrees with its operand schema.
    ///
    /// The two are independent statements of the same number (one written on
    /// the row beside the banks, one derived from the schema the decoder
    /// advances by), so a row that names three files where its schema carries
    /// two fails here. That is the whole guard against the shape every module
    /// of this crate names: a table beside the registry that is quietly
    /// short, and nothing that notices.
    ///
    /// The covered count is asserted so that a schema joining the walk shows
    /// up here as a change, and never as coverage arriving unremarked. The
    /// rows outside it are the ninety-nine atomics, which are covered
    /// elsewhere. [`the_registry_splits_the_way_this_modules_prose_says`]
    /// holds that number and this walk's own count together, so a schema
    /// joining moves both at once or fails.
    #[test]
    fn every_row_names_as_many_slots_as_its_schema_carries() {
        let mut covered = 0;
        let mut guarded = 0;
        for opcode in every_opcode() {
            let Some(slots) = schema_slots(opcode.operand_layout()) else {
                continue;
            };
            covered += 1;
            let packed = access(opcode).is_some_and(|shape| {
                matches!(shape.family, AddressFamily::Guarded)
            });
            if packed {
                guarded += 1;
            }
            let expected = slots + if packed { GUARDED_REGISTERS } else { 0 };

            assert_eq!(
                opcode.banks().named(),
                expected,
                "{opcode:?} names a different number of slots than it carries"
            );
        }

        assert_eq!(covered, 515);
        assert_eq!(guarded, 39);
    }

    /// The three moves are one schema and three files.
    ///
    /// A move is the one operation every bank has, and the registry spells it
    /// once per bank rather than once per width: `Xmov`, `Fmov` and `Vmov`
    /// name two registers each and differ in nothing but which file those
    /// registers index. A move whose row states no schema is a move no image
    /// holds: a decoder advances by the schema, so with none it stops at the
    /// tag, and a vector register is then something a body may name, add to,
    /// compare and store, and never *copy*. `Vmov` stands in this list to
    /// keep it stating one.
    ///
    /// Three rows and not a `VectorMoveX128`, `X256` and `X512` beside them,
    /// because the width of a move is the width of the register it names, and
    /// [`Bank::Vector`] is what says which register that is. A per-width
    /// spelling would be three more rows for one operation, two of them
    /// reachable by no machine in this tree, and the bank would still be the
    /// thing that decided what moved.
    #[test]
    fn the_three_moves_are_one_schema_and_three_files() {
        for (opcode, bank) in [
            (Opcode::Xmov, Bank::Integer),
            (Opcode::Fmov, Bank::Float),
            (Opcode::Vmov, Bank::Vector),
        ] {
            assert_eq!(
                opcode.operand_layout(),
                OperandLayout::TwoRegisters,
                "{opcode:?} carries some other schema than the move beside it"
            );
            assert_eq!(
                opcode.banks(),
                Banks([Some(bank), Some(bank), None, None, None, None]),
                "{opcode:?}"
            );
            assert_eq!(opcode.immediate(), None, "{opcode:?}");
            assert_eq!(access(opcode), None, "{opcode:?} touches no memory");
        }
    }

    /// No row names a slot past the width a step carries.
    ///
    /// The named slots are the leading ones for every row but the atomic
    /// stores, which name no destination; nothing else leaves a hole, so a
    /// hole anywhere else is a row that meant to name a different slot.
    #[test]
    fn the_named_slots_are_contiguous_but_for_an_atomic_store() {
        for opcode in every_opcode() {
            let banks = opcode.banks();
            let leading = banks
                .slots()
                .iter()
                .take_while(|slot| slot.is_some())
                .count();
            if leading == banks.named() {
                continue;
            }

            assert_eq!(
                AtomicOperation::from_opcode(opcode),
                Some(AtomicOperation::Store),
                "{opcode:?} leaves a hole no operation explains"
            );
        }
    }

    /// An access names its value in its own file and its address in the
    /// integer one.
    ///
    /// The two answers are declared separately (the banks on the row, the
    /// access beside them), and this is what holds them to one story. A guarded
    /// access names three integer registers where the other families name one:
    /// its base, its bound and its guest address ride packed inside the
    /// schema's word, and [`GuardedRegisters`] is what recovers them. The slot
    /// order follows the word's own fields from the top down, so slot one is
    /// the base in all three families and a reader never has to ask which
    /// family it is holding to find the base.
    ///
    /// [`GuardedRegisters`]: crate::access::GuardedRegisters
    #[test]
    fn an_access_names_its_value_in_the_file_the_value_belongs_to() {
        let mut checked = 0;
        for opcode in every_opcode() {
            let Some(shape) = access(opcode) else {
                continue;
            };
            if shape.atomic.is_some() {
                continue;
            }
            checked += 1;
            let banks = opcode.banks();
            let slots = banks.slots();
            let value = match shape.value {
                Value::Integer { .. } => Bank::Integer,
                Value::Float => Bank::Float,
                Value::Vector { .. } => Bank::Vector,
            };

            assert_eq!(slots[0], Some(value), "{opcode:?} moves a {value:?}");
            assert_eq!(
                slots[1],
                Some(Bank::Integer),
                "{opcode:?} addresses through a base register"
            );
            match shape.family {
                AddressFamily::Guarded => {
                    assert_eq!(slots[2], Some(Bank::Integer), "{opcode:?}");
                    assert_eq!(slots[3], Some(Bank::Integer), "{opcode:?}");
                }
                AddressFamily::Indexed => {
                    assert_eq!(
                        slots[2],
                        Some(Bank::Integer),
                        "{opcode:?} indexes through an integer register"
                    );
                    assert_eq!(
                        slots[3], None,
                        "{opcode:?} names a base and an index and no third \
                         address register"
                    );
                }
                AddressFamily::Offset | AddressFamily::Zero => {
                    assert_eq!(slots[2], None, "{opcode:?} names one address");
                }
            }
        }

        assert_eq!(checked, 130);
    }

    /// An atomic names a destination and a source exactly when its schema
    /// carries one, and every slot it names is an integer.
    ///
    /// The schema is what says which slots a row has. It used to be the
    /// operation, recovered by dividing the atomic run's tags, and the
    /// destination and the source were two calls off that — `names_destination`
    /// and `names_source`, each a `matches!` against one operation name. Both
    /// are gone: `AtomicLoad` names a destination and no source, `AtomicStore`
    /// names a source and no destination, and `Atomic` names both, which is
    /// the whole of what those two calls said.
    #[test]
    fn an_atomic_names_the_slots_its_schema_carries() {
        let mut walked = 0;
        for opcode in every_opcode() {
            let carried = match opcode.operand_layout() {
                OperandLayout::AtomicLoad => (true, false),
                OperandLayout::AtomicStore => (false, true),
                OperandLayout::Atomic => (true, true),
                _ => continue,
            };
            walked += 1;
            let banks = opcode.banks();
            let slots = banks.slots();
            let named = |present: bool| present.then_some(Bank::Integer);

            assert_eq!(slots[0], named(carried.0), "{opcode:?}");
            assert_eq!(slots[1], Some(Bank::Integer), "{opcode:?}");
            assert_eq!(slots[2], named(carried.1), "{opcode:?}");
        }

        assert_eq!(walked, 98, "the atomic schemas are not the run they were");
        assert_eq!(Opcode::AtomicFence.banks(), crate::bank_slots!([]));
        assert_eq!(AtomicOperation::from_opcode(Opcode::AtomicFence), None);
    }

    /// A packed shift amount is a number and not a register.
    ///
    /// The `PackedU6` schema packs two registers and a six-bit amount into
    /// one word, and a decoder writes the amount into the third slot. A row
    /// naming three integer slots would have a register allocator keep a
    /// value alive for an operand that is not one.
    #[test]
    fn a_packed_shift_amount_names_no_register() {
        for opcode in [
            Opcode::Xshl32U6,
            Opcode::Xshr32SU6,
            Opcode::Xshr32UU6,
            Opcode::Xshl64U6,
            Opcode::Xshr64SU6,
            Opcode::Xshr64UU6,
        ] {
            assert_eq!(
                opcode.banks().slots(),
                &[
                    Some(Bank::Integer),
                    Some(Bank::Integer),
                    None,
                    None,
                    None,
                    None
                ]
            );
        }
    }

    /// The rows that name more than one file, named one by one.
    ///
    /// Nothing in these spellings says which file each slot belongs to.
    /// `Feq32` writes an integer, `Vbitmask8x16` writes an integer, `VSplatF32`
    /// reads a float and writes a vector, and `FSelect32` puts an integer
    /// condition between three floats. The count is asserted so a row that
    /// stops crossing files, or starts, is a change here and not a silent one.
    #[test]
    fn the_cross_bank_rows_are_these_and_there_are_this_many() {
        for (opcode, expected) in [
            (Opcode::Feq32, crate::bank_slots!([Integer Float Float])),
            (Opcode::Flteq64, crate::bank_slots!([Integer Float Float])),
            (
                Opcode::FSelect32,
                crate::bank_slots!([Float Integer Float Float]),
            ),
            (
                Opcode::FSelect64,
                crate::bank_slots!([Float Integer Float Float]),
            ),
            (
                Opcode::BitcastIntFromFloat32,
                crate::bank_slots!([Integer Float]),
            ),
            (
                Opcode::BitcastFloatFromInt64,
                crate::bank_slots!([Float Integer]),
            ),
            (Opcode::F64FromX32S, crate::bank_slots!([Float Integer])),
            (Opcode::X64FromF32USat, crate::bank_slots!([Integer Float])),
            (Opcode::Fload32LeO32, crate::bank_slots!([Float Integer])),
            (Opcode::Fstore64LeZ, crate::bank_slots!([Float Integer])),
            (Opcode::XExtractV16x8, crate::bank_slots!([Integer Vector])),
            (Opcode::FExtractV32x4, crate::bank_slots!([Float Vector])),
            (
                Opcode::VInsertX32,
                crate::bank_slots!([Vector Vector Integer]),
            ),
            (
                Opcode::VInsertF64,
                crate::bank_slots!([Vector Vector Float]),
            ),
            (
                Opcode::VectorSplat8X256,
                crate::bank_slots!([Vector Integer]),
            ),
            (
                Opcode::VectorBitmask8X512,
                crate::bank_slots!([Integer Vector]),
            ),
            (
                Opcode::VectorShiftLeft8X128,
                crate::bank_slots!([Vector Vector Integer]),
            ),
            (Opcode::VectorLoadX512, crate::bank_slots!([Vector Integer])),
            (
                Opcode::Fload64LeG32,
                crate::bank_slots!([Float Integer Integer Integer]),
            ),
            (
                Opcode::Fstore32LeG32,
                crate::bank_slots!([Float Integer Integer Integer]),
            ),
            (
                Opcode::VLoad128G32,
                crate::bank_slots!([Vector Integer Integer Integer]),
            ),
        ] {
            assert_eq!(opcode.banks(), expected, "{opcode:?}");
        }

        let crossing = every_opcode()
            .into_iter()
            .filter(|opcode| {
                let mut files = opcode
                    .banks()
                    .slots()
                    .iter()
                    .filter_map(|slot| *slot)
                    .collect::<Vec<_>>();
                files.dedup();
                files.sort_by_key(|bank| match bank {
                    Bank::Float => 0,
                    Bank::Integer => 1,
                    Bank::Vector => 2,
                });
                files.dedup();
                files.len() > 1
            })
            .count();

        assert_eq!(crossing, 99);
    }

    /// The registry split by what the module doc above states about it.
    ///
    /// Three numbers this file's prose names and nothing computed. Each of
    /// them is a share of the registry a reader takes on trust, and one of
    /// them stood at a hundred and twenty-four while the walk ten lines above
    /// asserted a hundred and thirty. A number in prose beside a number in a
    /// test is a table beside the registry, which is the shape this module
    /// exists to remove, so the prose now quotes what this walk answers.
    ///
    /// The share that touches memory is stated as a rounded percentage in the
    /// doc and as its two terms here, because a percentage that moves by one
    /// row is a percentage nobody can hold to a number.
    #[test]
    fn the_registry_splits_the_way_this_modules_prose_says() {
        let rows = every_opcode().len();
        let addressing = every_opcode()
            .into_iter()
            .filter(|opcode| opcode.access().is_some())
            .count();
        let atomics = every_opcode()
            .into_iter()
            .filter(|opcode| {
                matches!(
                    opcode.operand_layout(),
                    crate::executable::OperandLayout::AtomicLoad
                        | crate::executable::OperandLayout::AtomicStore
                        | crate::executable::OperandLayout::Atomic
                )
            })
            .count();
        assert_eq!(
            (rows, addressing, atomics),
            (606, 228, 98),
            "the registry is not the shape this module's prose states",
        );
        assert_eq!(
            atomics - 7,
            rows - 515,
            "the rows outside what the schema walk covers are not the \
             atomic stores and the read-modify-writes",
        );
    }

    /// Only the instructions with no register operand answer nothing.
    ///
    /// Thirteen of them: the transfers that name no register, the frame and
    /// stack directives whose operand is a count, the trap, the host call
    /// named by a byte, and the fence. Any other row answering nothing is a
    /// row that is never filled in, which is precisely the failure a
    /// mandatory declaration exists to make impossible.
    #[test]
    fn only_the_registerless_instructions_answer_nothing() {
        let silent = every_opcode()
            .into_iter()
            .filter(|opcode| opcode.banks() == crate::bank_slots!([]))
            .collect::<Vec<_>>();

        assert_eq!(
            silent,
            [
                Opcode::Nop,
                Opcode::Ret,
                Opcode::Call,
                Opcode::Jump,
                Opcode::PushFrame,
                Opcode::PopFrame,
                Opcode::PushFrameSave,
                Opcode::PopFrameRestore,
                Opcode::StackAlloc32,
                Opcode::StackFree32,
                Opcode::Trap,
                Opcode::CallIndirectHost,
                Opcode::AtomicFence,
                Opcode::RuntimeWorkWakeCurrent,
            ]
        );
    }
}
