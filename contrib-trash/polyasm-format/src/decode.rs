//! Building one [`OpCode`] out of what a decoder read.
//!
//! [`crate::operands`] gave the tree a type that carries a row and its
//! operands together, and every crate in the tree left it unmade: **zero
//! constructions and zero functions answering it**. A trait method that
//! answers `Option<OpCode<'_>>` was therefore
//! unanswerable, and a consumer that wrote the five-hundred-and-twenty-eight
//! arm construction by hand would be writing the second road this whole crate
//! exists to remove.
//!
//! So the construction is derived here, from the same statement the
//! parameters come from. [`crate::signature`] says, for every operand of
//! every row, **which field of a decoded step it was read into** — and that
//! table read the other way round *is* the assembly. Zero lines are written per
//! row.
//!
//! # Where each piece comes from
//!
//! Eight of the ten sources are wire-local: the register slots, the signed
//! immediate, the frame extent, the unsigned one, the wide one and the
//! relocated address all come out of the bytes the decoder walked. `(pc)` is
//! the counter the row sits at, which the decoder knows because it is where
//! the row was read.
//!
//! `(extent)` reads the same field `(signed)` does and answers a different
//! type for it. A frame extent of zero bytes is a row that reserves zero bytes,
//! and a machine handed the number zero writes an adjustment of the stack
//! pointer by zero: three thousand one hundred and fourteen such adjustments
//! stood in one shipped image, and a machine dropped them only through a
//! branch in an `emit_*` body, which this crate's owner forbids. Absence is
//! an [`Option`] here for the same reason it is one everywhere else, and the
//! machine that reads it writes an adjustment for a `Some` and zero rows
//! for a `None`, comparing zero values.
//!
//! The other two come from the caller, and they are the whole of what it
//! supplies:
//!
//! * **`(target)` and `(record)`** are ordinals, and the wire holds a
//!   displacement. Turning one into the other is the program's arithmetic
//!   rather than the row's.
//! * **`(arms)`** is a borrow, and it is the reason [`OpCode`] has a lifetime
//!   at all.
//!
//! # Why the arms are borrowed rather than decoded
//!
//! **The wire spells a landing as four little-endian bytes and a caller wants
//! `&[Option<u32>]`.** A slice of `u32` borrowed out of a byte buffer is out
//! of reach: the alignment is open and the byte order is the wire's rather
//! than the host's. A decoder that answered a borrowed slice from bytes would
//! be reinterpreting memory whose layout it lacks.
//!
//! So the landings live in a column the program keeps, decoded once, and this
//! borrows from there. **That is the answer to what a program stores**: every
//! other row of [`OpCode`] is owned and `Copy`, so the only thing a program
//! must keep addressable is its jump-table landings.
//!
//! # The arms are record-local, like every other landing
//!
//! [`crate::ir::Program::commit`] repairs *"every target"* when steps move,
//! and a target is an index **within** the record — that is the rule the
//! whole rewrite path rests on. An arm is a landing of the same kind, so it
//! is numbered the same way. Numbering it program-wide would carry two
//! numbering systems in one row, and the half unknown to `commit`
//! would point at the wrong step the first time anything was inserted.
//!
//! The column a program keeps therefore holds **record-local** landings
//! already. It has to: a borrow stays as it is on the way out, because
//! `&self` has zero places to put the rebased value.
//!
//! # Why an arm carries its absence
//!
//! An arm that reaches zero steps — a switch slot every case left unclaimed and
//! every default leaves uncovered, or one whose destination left the record —
//! has to be told apart from an arm that reaches step zero. A reserved number
//! in a plain `u32` falls short of that, and zero is a step every record has.

use crate::{
    consts::SCHEMA_SLOTS,
    error::{Error, ErrorKind},
    executable::Opcode,
    operands::{OpCode, carried},
    register::Register,
    result::Result,
};

/// What a decoder read for one row, before it is a whole instruction.
///
/// **Every field is named** because five of them are integers and a
/// positional call would let any two of the same width change places in
/// silence.
///
/// A field a row leaves unnamed stays unread. `Nop` names zero of them, and
/// what says which are live is the row's own operand schema — rather than
/// this struct's shape.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Fields<'a> {
    /// The row this is the operands of.
    pub opcode: Opcode,

    /// The register slots the row's schema named, in schema order.
    ///
    /// Indexed exactly as [`crate::bank::banks`] is, so the two are read
    /// together: this says which register each slot holds and that says which
    /// file the slot indexes.
    ///
    /// A slot the row's schema leaves unnamed holds an empty value, and a slot
    /// whose wire byte lies outside the registers of the file holds an
    /// empty value too — the two are the same statement to a reader: the
    /// slot is empty, and every register a rewrite downstream sees is one
    /// the wire spelled.
    pub registers: [Option<Register>; SCHEMA_SLOTS],

    /// The signed immediate the row's schema named.
    pub immediate: i64,

    /// The unsigned immediate the row's schema named.
    pub auxiliary: u32,

    /// The step a row adds to its own operand before it reads it.
    ///
    /// One row family carries a landing and two constants, and the two other
    /// immediate fields are spent on the landing and on the constant the sum
    /// is compared against. A third field says so rather than a reader
    /// guessing which of the two a step is.
    pub step: i32,

    /// The hundred-and-twenty-eight-bit immediate the row's schema named.
    pub mask: u128,

    /// The ordinal this row's transfer reaches, record-local, and an absent
    /// ordinal where the caller resolved zero landings.
    ///
    /// One field for `(target)` and `(record)` both, because a row names at
    /// most one landing and the two sources are two readings of one number in
    /// the wire's own spelling.
    ///
    /// **The one field here the caller computes rather than reads.** Every
    /// other one is what the decoder walked out of the bytes; a landing is a
    /// displacement rebased against a record, or a call's destination looked
    /// up in a record table, and either resolution fails at times. An `Option`
    /// is the absence, so every unresolved landing reads as absent rather than
    /// step zero, and a row that names a landing and is handed `None` stops
    /// here.
    ///
    /// A row that names zero landings is handed `None` and leaves it unread.
    /// That is the ordinary case: four hundred and ninety of the five
    /// hundred and fifty rows read zero values from this.
    pub landing: Option<u32>,

    /// The image address a relocation resolved for this row.
    ///
    /// Wire-local like the immediates, and separate from the landing for the
    /// reason [`crate::place::Placement::Relocation`] states: the field a
    /// branch spends on a landing is spent here on an address of the linked
    /// image. The two are the same four bytes and two different numbers,
    /// and one field for both made `Xpcadd` a row with two statements — read
    /// as a landing it rebases into a perfectly plausible step ordinal, so
    /// the row's own address became a transfer to a step of its own body. Two
    /// fields keep the two numbers apart.
    ///
    /// A plain number rather than an `Option`, because zero steps resolve it
    /// here: the decoder read the bytes the linker wrote, the same way it
    /// read an immediate.
    pub address: u32,

    /// The indexed relocation target this row names.
    pub target_index: u32,

    /// The byte offset within the indexed relocation target.
    pub target_offset: u32,

    /// The landings a jump table holds, record-local.
    ///
    /// Borrowed from the program, for the reason this module's own
    /// documentation states: a slice of `u32` stays out of reach of wire
    /// bytes.
    pub arms: &'a [Option<u32>],

    /// The counter this row sits at.
    pub site: u32,
}

/// Reads one operand out of the field the signature says it came from.
///
/// The source column of [`crate::signature`], read the other way round. The
/// rules are in source order rather than row order, so this is ten rules for
/// five hundred and fifty rows.
#[rustc_macro_transparency = "semiopaque"]
pub(crate) macro read {
    ($fields:ident, $kind:ty, (register $slot:literal)) => {
        <$kind>::holding(
            $fields.registers[$slot]
                .ok_or(Error::module(ErrorKind::InvalidSection))?,
        )
    },
    ($fields:ident, $kind:ty, (signed)) => {
        <$kind>::try_from($fields.immediate)
            .map_err(|_| Error::module(ErrorKind::InvalidSection))?
    },
    ($fields:ident, $kind:ty, (unsigned)) => {
        <$kind>::try_from($fields.auxiliary)
            .map_err(|_| Error::module(ErrorKind::InvalidSection))?
    },
    ($fields:ident, $kind:ty, (spill_slot)) => {
        $crate::spill::Slot {
            index: u16::try_from($fields.auxiliary)
                .map_err(|_| Error::module(ErrorKind::InvalidSection))?,
        }
    },
    ($fields:ident, $kind:ty, (step)) => {
        $fields.step
    },
    ($fields:ident, $kind:ty, (extent)) => {
        ::core::num::NonZeroU32::new(
            u32::try_from($fields.immediate)
                .map_err(|_| Error::module(ErrorKind::InvalidSection))?,
        )
    },
    ($fields:ident, $kind:ty, (wide)) => {
        $fields.mask
    },
    ($fields:ident, $kind:ty, (target)) => {
        $fields
            .landing
            .ok_or(Error::module(ErrorKind::InvalidSection))?
    },
    ($fields:ident, $kind:ty, (record)) => {
        $fields
            .landing
            .ok_or(Error::module(ErrorKind::InvalidSection))?
    },
    ($fields:ident, $kind:ty, (address)) => {
        $fields.address
    },
    ($fields:ident, $kind:ty, (target_index)) => {
        $fields.target_index
    },
    ($fields:ident, $kind:ty, (target_offset)) => {
        $fields.target_offset
    },
    ($fields:ident, $kind:ty, (arms)) => {
        $fields.arms
    },
    ($fields:ident, $kind:ty, (pc)) => {
        $fields.site
    },
}

/// Assembles one row's operands into its own struct.
///
/// One function per row, in item position, because that is where a macro
/// stands. The dispatch below calls them.
#[rustc_macro_transparency = "semiopaque"]
pub(crate) macro row_reader {
    ([$($carried:tt)*] $name:ident [$($banks:tt)*] [$($attributes:tt)*]
        [$($parameter:ident: $kind:ty = $source:tt),* $(,)?]) => {
        #[expect(
            non_snake_case,
            reason = "a reader is named for the registry row it builds, and \
                      a row's name is the wire's own spelling"
        )]
        #[allow(
            unused_variables,
            reason = "a row that carries no operands reads no field, and the \
                      one rule writes every row's reader"
        )]
        #[inline]
        pub(super) fn $name<'a>(
            fields: &Fields<'a>,
        ) -> Result<OpCode<'a>> {
            Ok(OpCode::$name(carried::$name {
                $($parameter: read!(fields, $kind, $source),)*
            }))
        }
    },
}

/// The per-row readers the dispatch below calls.
mod row {
    use super::{
        Error, ErrorKind, Fields, OpCode, Result, carried, read, row_reader,
    };

    /// Hands the whole registry to [`row_reader`].
    #[rustc_macro_transparency = "semiopaque"]
    pub(crate) macro every_reader {
        ($($tail:tt)*) => {
            $crate::operand_signatures!([row_reader] $($tail)*);
        },
    }

    crate::opcode_registry!(every_reader);
}

/// Builds the dispatch from a row to its own reader.
#[rustc_macro_transparency = "semiopaque"]
pub(crate) macro dispatch {
    ($($name:ident = $tag:literal => $layout:ident $(($named:tt))?
        => $banks:tt => $immediate:expr
        $(, $packed:expr)? $(=> $family:ident ($($declared:tt)*))?;)+) => {
        /// Answers the whole instruction one decoder's fields spell.
        ///
        /// **The producer the tree lacked.** Every arm is written by
        /// this macro out of the one row list, so a row added to the registry
        /// is assembled here with zero additions by hand, and a row
        /// whose operands change changes its assembly in the same edit.
        ///
        /// Stops where an operand exceeds the width its row declares
        /// for it. That is a step the decoder built wrong rather than a row
        /// this leaves unspelled, and it is the only way this answers
        /// something other than the instruction.
        #[inline]
        pub fn decoded<'a>(fields: &Fields<'a>) -> Result<OpCode<'a>> {
            match fields.opcode {
                $(Opcode::$name => self::row::$name(fields),)+
            }
        }
    },
}

crate::opcode_registry!(dispatch);
