//! Building one [`OpCode`] out of what a decoder read.
//!
//! [`crate::operands`] gave the tree a type that carries a row and its
//! operands together, and nothing in the tree could make one: **zero
//! constructions and zero functions answering it**, outside this crate's own
//! tests. A trait method that answers `Option<OpCode<'_>>` was therefore
//! unanswerable, and a consumer that wrote the five-hundred-and-twenty-eight
//! arm construction by hand would be writing the second road this whole crate
//! exists to remove.
//!
//! So the construction is derived here, from the same statement the
//! parameters come from. [`crate::signature`] says, for every operand of
//! every row, **which field of a decoded step it was read into** — and that
//! table read the other way round *is* the assembly. Nothing is written per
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
//! type for it. A frame extent of no bytes is a row that reserves nothing,
//! and a machine handed the number zero writes an adjustment of the stack
//! pointer by zero: three thousand one hundred and fourteen such adjustments
//! stood in one shipped image, and no machine could drop them without a
//! branch in an `emit_*` body, which this crate's owner forbids. Absence is
//! an [`Option`] here for the same reason it is one everywhere else, and the
//! machine that reads it writes an adjustment for a `Some` and nothing at all
//! for a `None` with nothing to test.
//!
//! Two are not, and they are the whole of what the caller supplies:
//!
//! * **`(target)` and `(record)`** are ordinals, and the wire holds a
//!   displacement. Turning one into the other is the program's arithmetic and
//!   not the row's.
//! * **`(arms)`** is a borrow, and it is the reason [`OpCode`] has a lifetime
//!   at all.
//!
//! # Why the arms are borrowed and not decoded
//!
//! **The wire spells a landing as four little-endian bytes and a caller wants
//! `&[Option<u32>]`.** No slice of `u32` can be borrowed out of a byte buffer:
//! the alignment is not guaranteed and the byte order is the wire's, not the
//! host's. A decoder that answered a borrowed slice from bytes would be
//! reinterpreting memory it does not own the layout of.
//!
//! So the landings live in a column the program keeps, decoded once, and this
//! borrows from there. **That is the answer to what a program stores**: every
//! other row of [`OpCode`] is owned and `Copy`, so the only thing a program
//! must keep addressable is its jump-table landings.
//!
//! # The arms are record-local, like every other landing
//!
//! [`crate::ir::Program::commit`] repairs *"every target"* when steps move,
//! and a target is an index **within** the record — that is the contract the
//! whole rewrite path rests on. An arm is a landing of the same kind, so it
//! is numbered the same way. Numbering it program-wide would carry two
//! numbering systems in one row, and the half `commit` does not know about
//! would point at the wrong step the first time anything was inserted.
//!
//! The column a program keeps therefore holds **record-local** landings
//! already. It has to: a borrow cannot be rebased on the way out, because
//! `&self` has nowhere to put the rebased value.
//!
//! # Why an arm carries its absence
//!
//! An arm that reaches nothing — a switch slot no case claimed and no default
//! covers, or one whose destination left the record — has to be told apart
//! from an arm that reaches step zero. A reserved number in a plain `u32`
//! cannot do that, and zero is a step every record has.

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
/// positional call would let any two of the same width change places without
/// a word said.
///
/// A field a row does not name is not read. `Nop` names none of them, and
/// what says which are live is the row's own operand schema — never this
/// struct's shape.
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
    /// A slot the row's schema does not name holds nothing, and a slot whose
    /// wire byte names no register of the file holds nothing either — the two
    /// are the same statement to a reader, which is that there is no register
    /// here. A fill register stood here before and it was a name a rewrite
    /// downstream could not tell from one the wire spelled.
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

    /// The ordinal this row's transfer reaches, record-local, and nothing
    /// where the caller resolved none.
    ///
    /// One field for `(target)` and `(record)` both, because a row names at
    /// most one landing and the two sources are two readings of one number in
    /// the wire's own spelling.
    ///
    /// **The one field here the caller computes rather than reads.** Every
    /// other one is what the decoder walked out of the bytes; a landing is a
    /// displacement rebased against a record, or a call's destination looked
    /// up in a record table, and either resolution can fail. A plain `u32`
    /// left a caller with nothing to put there and no way to say so, so it
    /// put a number, and the number nothing chooses is step zero — a step
    /// every record has. An `Option` is the absence, and a row that names a
    /// landing and is handed none is refused here rather than being sent
    /// somewhere.
    ///
    /// A row that names no landing is handed `None` and never looks. That is
    /// the ordinary case: four hundred and ninety of the five hundred and
    /// fifty rows read nothing from this, and the test below counts both
    /// sides against the registry's own size.
    pub landing: Option<u32>,

    /// The image address a relocation resolved for this row.
    ///
    /// Wire-local like the immediates, and separate from the landing for the
    /// reason [`crate::place::Placement::Relocation`] states: the field a
    /// branch spends on a landing is spent here on an address of the linked
    /// image. The two are the same four bytes and are not the same number,
    /// and one field for both made `Xpcadd` a row with two statements — read
    /// as a landing it rebases into a perfectly plausible step ordinal, so
    /// the row's own address became a transfer to a step of its own body and
    /// nothing below it refused.
    ///
    /// Not an `Option`, because nothing resolves it here: the decoder read
    /// the bytes the linker wrote, the same way it read an immediate.
    pub address: u32,

    /// The indexed relocation target this row names.
    pub target_index: u32,

    /// The byte offset within the indexed relocation target.
    pub target_offset: u32,

    /// The landings a jump table holds, record-local.
    ///
    /// Borrowed from the program, for the reason this module's own
    /// documentation states: a slice of `u32` cannot come out of wire bytes.
    pub arms: &'a [Option<u32>],

    /// The counter this row sits at.
    pub site: u32,
}

/// Reads one operand out of the field the signature says it came from.
///
/// The source column of [`crate::signature`], read the other way round. The
/// rules are in source order and not row order, so this is ten rules for
/// five hundred and fifty rows.
macro_rules! read {
    ($fields:ident, $kind:ty, (register $slot:literal)) => {
        <$kind>::holding(
            $fields.registers[$slot]
                .ok_or(Error::module(ErrorKind::InvalidSection))?,
        )
    };
    ($fields:ident, $kind:ty, (signed)) => {
        <$kind>::try_from($fields.immediate)
            .map_err(|_| Error::module(ErrorKind::InvalidSection))?
    };
    ($fields:ident, $kind:ty, (unsigned)) => {
        <$kind>::try_from($fields.auxiliary)
            .map_err(|_| Error::module(ErrorKind::InvalidSection))?
    };
    ($fields:ident, $kind:ty, (spill_slot)) => {
        $crate::spill::Slot {
            index: u16::try_from($fields.auxiliary)
                .map_err(|_| Error::module(ErrorKind::InvalidSection))?,
        }
    };
    ($fields:ident, $kind:ty, (step)) => {
        $fields.step
    };
    ($fields:ident, $kind:ty, (extent)) => {
        ::core::num::NonZeroU32::new(
            u32::try_from($fields.immediate)
                .map_err(|_| Error::module(ErrorKind::InvalidSection))?,
        )
    };
    ($fields:ident, $kind:ty, (wide)) => {
        $fields.mask
    };
    ($fields:ident, $kind:ty, (target)) => {
        $fields
            .landing
            .ok_or(Error::module(ErrorKind::InvalidSection))?
    };
    ($fields:ident, $kind:ty, (record)) => {
        $fields
            .landing
            .ok_or(Error::module(ErrorKind::InvalidSection))?
    };
    ($fields:ident, $kind:ty, (address)) => {
        $fields.address
    };
    ($fields:ident, $kind:ty, (target_index)) => {
        $fields.target_index
    };
    ($fields:ident, $kind:ty, (target_offset)) => {
        $fields.target_offset
    };
    ($fields:ident, $kind:ty, (arms)) => {
        $fields.arms
    };
    ($fields:ident, $kind:ty, (pc)) => {
        $fields.site
    };
}

/// Assembles one row's operands into its own struct.
///
/// One function per row, in item position, because that is where a macro may
/// stand. The dispatch below calls them.
macro_rules! row_reader {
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
    };
}

/// The per-row readers the dispatch below calls.
mod row {
    use super::{Error, ErrorKind, Fields, OpCode, Result, carried};

    /// Hands the whole registry to [`row_reader`].
    macro_rules! every_reader {
        ($($tail:tt)*) => {
            $crate::operand_signatures!([row_reader] $($tail)*);
        };
    }

    crate::opcode_registry!(every_reader);
}

/// Builds the dispatch from a row to its own reader.
macro_rules! dispatch {
    ($($name:ident = $tag:literal => $layout:ident $(($named:tt))?
        => $banks:tt => $immediate:expr
        $(, $packed:expr)? $(=> $family:ident ($($declared:tt)*))?;)+) => {
        /// Answers the whole instruction one decoder's fields spell.
        ///
        /// **The producer the tree had none of.** Every arm is written by
        /// this macro out of the one row list, so a row added to the registry
        /// is assembled here without anything being added by hand, and a row
        /// whose operands change changes its assembly in the same edit.
        ///
        /// Refuses where an operand does not fit the width its row declares
        /// for it. That is a step the decoder built wrong rather than a row
        /// this cannot spell, and it is the only way this answers anything
        /// but the instruction.
        #[inline]
        pub fn decoded<'a>(fields: &Fields<'a>) -> Result<OpCode<'a>> {
            match fields.opcode {
                $(Opcode::$name => self::row::$name(fields),)+
            }
        }
    };
}

crate::opcode_registry!(dispatch);

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use super::*;
    use crate::operands::Emitter;

    /// Fields a row that names nothing would be handed.
    ///
    /// The landing is resolved, because a row that names one and is handed
    /// none is refused and this is what every walk below that is not about
    /// the refusal starts from.
    fn nothing<'a>(opcode: Opcode, arms: &'a [Option<u32>]) -> Fields<'a> {
        Fields {
            opcode,
            registers: [Some(Register::R0); SCHEMA_SLOTS],
            immediate: 0,
            auxiliary: 0,
            step: 0,
            mask: 0,
            landing: Some(0),
            address: 0,
            target_index: 0,
            target_offset: 0,
            arms,
            site: 0,
        }
    }

    /// A machine that answers which row it was handed.
    struct Naming;

    macro_rules! row_body {
        ([$($carried:tt)*] $name:ident [$($banks:tt)*] [#[inline]]
            [$($parameter:ident: $kind:ty = $source:tt),* $(,)?]) => {
            #[allow(
                unused_variables,
                reason = "this machine answers the row's name and reads none \
                          of what the row carries"
            )]
            #[inline]
            fn $name(
                &mut self,
                operands: &crate::operands::carried::$name<'_>,
            ) -> Self::Answer {
                Opcode::$name
            }
        };
    }

    macro_rules! every_body {
        ($($tail:tt)*) => {
            $crate::operand_signatures!([row_body] $($tail)*);
        };
    }

    impl Emitter for Naming {
        type Answer = Opcode;

        crate::opcode_registry!(every_body);
    }

    /// Every row of the registry can be built and reaches its own method.
    ///
    /// The whole claim, walked rather than sampled. A row the producer could
    /// not assemble, or one it assembled into the wrong variant, is named
    /// here — and the tag space is the walk, so a row added to the registry
    /// is covered without this test changing.
    ///
    /// The round trip is the check: build from fields, hand the result to the
    /// single entry, and see which method it arrived at. That closes the two
    /// halves against each other, since the assembly and the distribution are
    /// generated from the same list and would have to be wrong together to
    /// agree.
    #[test]
    fn every_row_is_built_and_reaches_its_own_method() {
        let arms = [Some(0_u32)];
        let mut machine = Naming;
        let mut walked = 0;
        for opcode in (0..=u16::MAX).filter_map(Opcode::from_tag) {
            let fields = nothing(opcode, &arms);
            let built = decoded(&fields)
                .unwrap_or_else(|_| panic!("{opcode:?} cannot be assembled"));

            walked += 1;
            assert_eq!(
                built.opcode(),
                opcode,
                "{opcode:?} assembles into another row",
            );
            assert_eq!(
                machine.emit(&built),
                opcode,
                "{opcode:?} reaches another row's method",
            );
        }

        assert_eq!(walked, 607, "the walk did not reach every row");
    }

    #[test]
    fn fixed_copy_wire_slots_reach_their_named_operands() {
        let arms = [];
        for opcode in [Opcode::MemoryCopy8, Opcode::MemoryCopy64] {
            let mut fields = nothing(opcode, &arms);
            fields.registers = [None; SCHEMA_SLOTS];
            fields.registers[0] = Some(Register::R3);
            fields.registers[1] = Some(Register::R7);

            let built = decoded(&fields).expect("a fixed copy assembles");
            let (destination, source) = match built {
                OpCode::MemoryCopy8(operands) => {
                    (operands.destination, operands.source)
                }
                OpCode::MemoryCopy64(operands) => {
                    (operands.destination, operands.source)
                }
                _ => panic!("a fixed copy assembled as another row"),
            };
            assert_eq!(destination.register, Register::R3);
            assert_eq!(source.register, Register::R7);
        }
    }

    /// The rows that read a register are exactly the rows the registry says
    /// name one.
    ///
    /// Two statements of one fact, neither of which knows the other. The
    /// registry declares, per row and per slot, which register file the slot
    /// indexes; [`crate::signature`] declares, per row, which slots the row's
    /// operands are read out of. A row whose bank column names three files
    /// and whose signature reads two operands out of the slots is a row where
    /// one register reaches no machine — and while a slot held a fill
    /// register, nothing could tell that apart from a slot the wire spelled.
    ///
    /// The walk hands every slot as absent and parts the registry in two: the
    /// rows that refuse are the rows that read at least one slot, and
    /// [`crate::bank::banks`] says which rows those should be. Both sides are
    /// counted, so a walk that refused nothing (or everything) is red rather
    /// than quietly vacuous.
    #[test]
    fn a_row_that_reads_a_register_is_refused_without_one() {
        let arms = [Some(0_u32)];
        let mut refused = Vec::new();
        let mut built = Vec::new();
        for opcode in (0..=u16::MAX).filter_map(Opcode::from_tag) {
            let mut fields = nothing(opcode, &arms);
            fields.registers = [None; SCHEMA_SLOTS];
            match decoded(&fields) {
                Ok(_) => built.push(opcode),
                Err(error) => {
                    assert_eq!(
                        error.kind(),
                        ErrorKind::InvalidSection,
                        "{opcode:?} refuses an absent register some other way",
                    );
                    refused.push(opcode);
                }
            }
        }

        for opcode in &refused {
            assert!(
                crate::bank::banks(*opcode).named() > 0,
                "{opcode:?} reads a register slot the registry says it does \
                 not name",
            );
        }
        for opcode in &built {
            assert_eq!(
                crate::bank::banks(*opcode).named(),
                0,
                "{opcode:?} names a register slot its signature never reads",
            );
        }

        assert_eq!(
            (refused.is_empty(), built.is_empty()),
            (false, false),
            "the walk parted the registry into one side and nothing",
        );
        assert_eq!(
            refused.len() + built.len(),
            607,
            "the walk did not reach every row of the registry",
        );
    }

    /// The word a frame row carries comes back as the two operands it packs.
    ///
    /// **The round trip nothing judged.** The extent and the bank leave a
    /// producer as two numbers, are packed into one word by
    /// [`crate::saved::carried`], are taken apart again into the two fields a
    /// decoder fills, and arrive here as the row's own operands. Four
    /// statements, and until this walked them together the only thing that
    /// read them end to end was a guest whose frame moved by a register mask.
    ///
    /// Absence is walked beside the counts, because the extent is an
    /// [`Option`] and the word is not: a frame reserving nothing packs the
    /// same zero a frame of one byte does not, and what has to hold is that
    /// the zero comes back as `None` and never as a reservation of no bytes.
    /// The bank travels the whole way beside it, so a halving that moved
    /// would be read here as an extent carrying the mask rather than in the
    /// machine that subtracted it from a stack pointer.
    #[test]
    fn a_frame_word_comes_back_as_the_extent_and_the_bank_it_packs() {
        let arms = [];
        let mut walked = 0;
        for opcode in [Opcode::PushFrameSave, Opcode::PopFrameRestore] {
            for reserved in [
                None,
                ::core::num::NonZeroU32::new(1),
                ::core::num::NonZeroU32::new(128),
                ::core::num::NonZeroU32::new(0xffff),
            ] {
                for mask in [0_u32, 1, crate::saved::every()] {
                    walked += 1;
                    let word = crate::saved::carried(crate::saved::FrameSave {
                        extent_bytes: reserved
                            .map_or(0, ::core::num::NonZeroU32::get),
                        preserved_mask: mask,
                    })
                    .expect("a frame the format packs");

                    let mut fields = nothing(opcode, &arms);
                    fields.immediate = i64::from(crate::saved::extent(word));
                    fields.auxiliary = crate::saved::preserved(word);

                    let built =
                        decoded(&fields).expect("a frame row assembles");
                    let (extent, preserved) = match built {
                        OpCode::PushFrameSave(operands) => {
                            (operands.extent, operands.preserved)
                        }
                        OpCode::PopFrameRestore(operands) => {
                            (operands.extent, operands.preserved)
                        }
                        _ => panic!("{opcode:?} assembled as another row"),
                    };

                    assert_eq!(
                        extent, reserved,
                        "{opcode:?} carried {reserved:?} bytes of frame in \
                         {word:#x} and answered {extent:?}",
                    );
                    assert_eq!(
                        preserved, mask,
                        "{opcode:?} carried the bank {mask:#x} in {word:#x} \
                         and answered {preserved:#x}",
                    );
                }
            }
        }

        assert_eq!(
            walked, 24,
            "the walk did not reach both rows at every \
                                extent and every bank"
        );
    }

    /// The one row that borrows keeps the slice it was handed.
    ///
    /// The lifetime is the reason this module exists, so it is held: the
    /// arms in the built instruction are the caller's, not a copy, and their
    /// absences survive.
    #[test]
    fn the_borrowed_row_keeps_the_landings_it_was_handed() {
        let arms = [Some(4_u32), None, Some(9)];
        let built = decoded(&nothing(Opcode::BrTable32, &arms))
            .expect("a jump table assembles");

        let OpCode::BrTable32(table) = built else {
            panic!("`BrTable32` assembles into another row")
        };
        assert_eq!(table.arms, &arms);
        assert_eq!(table.arms[1], None, "an arm's absence did not survive");
    }

    /// The rows that read a landing are exactly the rows an absent one
    /// refuses.
    ///
    /// The whole registry walked twice: once with a landing resolved and once
    /// with none. The first walk is the denominator — every row builds, so
    /// nothing here is refusing for some other reason — and the second parts
    /// the rows into the ones that read the field and the ones that never
    /// look at it.
    ///
    /// What the parting is held against is not a number and not a list. Two
    /// readings this crate already carries say the same thing between them:
    /// [`crate::transfer::trailing_landing_bytes`] names every schema that
    /// spends its trailing four bytes on a landing, and
    /// [`crate::place::placement`] names the one row whose trailing four
    /// bytes a relocation filled with an address instead. Neither knows this
    /// module's source table, so a row added to the registry lands in all
    /// three or turns this red naming itself.
    ///
    /// A row that names a landing and is handed none used to be built with
    /// the number nothing chose — step zero, which every record has. A
    /// consumer downstream kept its own reading of which rows those are in
    /// order to refuse first, and that reading was short by eight rows.
    #[test]
    fn a_row_that_names_a_landing_is_refused_without_one() {
        let arms = [Some(0_u32)];
        let mut refused = Vec::new();
        let mut built = Vec::new();
        for opcode in (0..=u16::MAX).filter_map(Opcode::from_tag) {
            assert!(
                decoded(&nothing(opcode, &arms)).is_ok(),
                "{opcode:?} refuses a landing it was handed",
            );

            let mut fields = nothing(opcode, &arms);
            fields.landing = None;
            match decoded(&fields) {
                Ok(_) => built.push(opcode),
                Err(error) => {
                    assert_eq!(
                        error.kind(),
                        ErrorKind::InvalidSection,
                        "{opcode:?} refuses an absent landing some other way",
                    );
                    refused.push(opcode);
                }
            }
        }

        let tails: Vec<Opcode> = refused
            .iter()
            .chain(&built)
            .copied()
            .filter(|opcode| {
                crate::transfer::trailing_landing_bytes(*opcode).is_some()
                    && crate::place::placement(*opcode)
                        != Some(crate::place::Placement::Relocation)
            })
            .collect();
        let mut expected = tails;
        expected.sort_by_key(|opcode| opcode.tag());
        let mut walked = refused.clone();
        walked.sort_by_key(|opcode| opcode.tag());
        assert_eq!(
            walked, expected,
            "the rows this refuses without a landing are not the rows the \
             two readings beside it name",
        );
        assert_eq!(
            (refused.len(), built.len(), refused.len() + built.len()),
            (70, 537, 607),
            "the walk did not reach every row of the registry",
        );
    }

    /// The relocated row keeps its address and names no landing.
    ///
    /// `Xpcadd` is the one row whose four trailing bytes hold an address a
    /// linker resolved rather than a step a transfer reaches. Read as a
    /// landing it was a transfer, and a consumer that resolves landings
    /// record-local would rebase it into a step of its own body — which is
    /// why this asks for both halves at once: the row builds while no landing
    /// exists at all, and what it carries is the address it was handed and
    /// not the number in the landing field.
    #[test]
    fn the_relocated_row_reads_an_address_and_not_a_landing() {
        let arms = [];
        let mut fields = nothing(Opcode::Xpcadd, &arms);
        fields.landing = None;
        fields.address = 0x0020_1194;

        let built = decoded(&fields).expect("a relocated row assembles");
        let OpCode::Xpcadd(row) = built else {
            panic!("`Xpcadd` assembles into another row")
        };
        assert_eq!(row.address, 0x0020_1194);

        fields.landing = Some(7);
        let again = decoded(&fields).expect("a resolved landing changes it");
        assert_eq!(
            again, built,
            "`Xpcadd` still reads the field a landing is resolved into",
        );
    }

    #[test]
    fn the_two_address_rows_keep_their_target_coordinates() {
        let arms = [];
        let mut fields = nothing(Opcode::DataAddress, &arms);
        fields.target_index = 17;
        fields.target_offset = 29;

        let data = decoded(&fields).expect("a data address assembles");
        let OpCode::DataAddress(data) = data else {
            panic!("`DataAddress` assembles into another row")
        };
        assert_eq!(data.target_index, 17);
        assert_eq!(data.target_offset, 29);

        fields.opcode = Opcode::FunctionAddress;
        fields.target_index = 31;
        fields.target_offset = 43;
        let function = decoded(&fields).expect("a function address assembles");
        let OpCode::FunctionAddress(function) = function else {
            panic!("`FunctionAddress` assembles into another row")
        };
        assert_eq!(function.target_index, 31);
        assert_eq!(function.target_offset, 43);
    }

    /// An operand too wide for the width its row declares is refused.
    ///
    /// The only thing this answers besides an instruction. `Xconst8` names a
    /// one-byte signed immediate, so a decoder that put a larger number in
    /// the signed field built a step the registry does not describe, and
    /// saying so here is cheaper than a machine truncating it silently.
    #[test]
    fn an_operand_that_does_not_fit_its_row_is_refused() {
        let arms = [];
        let mut fields = nothing(Opcode::Xconst8, &arms);
        fields.immediate = i64::from(i8::MAX);
        assert!(decoded(&fields).is_ok());

        fields.immediate = i64::from(i8::MAX) + 1;
        assert_eq!(
            decoded(&fields).unwrap_err().kind(),
            ErrorKind::InvalidSection,
        );
    }
}
