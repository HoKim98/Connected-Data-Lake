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
    /// all twelve rows that index a lane.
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
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FloatFile;

impl private::Sealed for FloatFile {}

impl File for FloatFile {
    const BANK: Bank = Bank::Float;
    const FILE: Self = Self;
}

/// The integer file, as a type.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IntegerFile;

impl private::Sealed for IntegerFile {}

impl File for IntegerFile {
    const BANK: Bank = Bank::Integer;
    const FILE: Self = Self;
}

/// The vector file, as a type.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
