//! The guest cell one step addresses, read off that step's own operands.
//!
//! # The question this answers
//!
//! Three rows carry sixty per cent of the allocator's four bodies —
//! `XLoad32LeO32`, `XStore32LeO32` and `Xadd64U32` — against thirty-five per
//! cent of the image they sit in. That is a density, and a density is a claim
//! about **which cells** those steps reach, not about how often a mnemonic is
//! spelled. A mnemonic count cannot tell a load that re-reads the cell the
//! step before it already read from a load that reaches a cell nothing has
//! touched, and those two are the whole difference between a body that can be
//! forwarded and one that cannot.
//!
//! So the discriminator is the operands. This module is the operands read,
//! once, in the words the schema declares.
//!
//! # Why the slots are not spelled by the caller
//!
//! [`crate::signature`] states that `AddressOffsetLoad` and
//! `AddressOffsetStore` name the value at slot zero and the base at slot one,
//! and `TwoRegistersU32` names the written register at slot zero and the read
//! one at slot one. Every consumer that wanted a base wrote `registers[1]`
//! itself, which is a second statement of the signature and is wrong for
//! every schema somebody later gives a different order. Held here, a schema
//! that moves its base moves it in one place.
//!
//! # What this refuses, and why the refusal is the point
//!
//! Only the two offset schemas answer [`touching`]. A guarded access forms
//! its address out of a word this module would have to unpack, an indexed
//! access has a second register in the sum, and a counted copy reaches a run
//! and not a cell. Answering a [`Cell`] for any of them would hand a reader a
//! base and a displacement that do not name the bytes the step reaches, and a
//! reader comparing two such cells for equality would call two different
//! cells one. [`None`] is that refusal, and the judges below hold the set
//! that answers against a walk of the whole tag space.

use crate::{
    access::{AddressFamily, Direction, access},
    decode::Fields,
    executable::OperandLayout,
    register::Register,
};

/// One guest cell, named by the base register and the displacement that
/// reach it.
///
/// Equality is the whole reason this is a value: two steps reach one cell
/// when they name one base and one displacement, and a reader holding two
/// [`Cell`]s asks `==` rather than comparing two fields and forgetting the
/// second. `PartialOrd` and `Ord` so a reader can group by cell without
/// spelling a key of its own.
///
/// **A cell is not an address.** Whether the base register holds the same
/// number at two steps is a fact about the program between them, and this
/// crate holds no program. What a reader gets here is the *spelling*, and the
/// spelling is what a forwarding decision is made against once the reader has
/// checked that nothing between wrote the base.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cell {
    /// The register the address is formed from.
    pub base: Register,

    /// The signed displacement added to it.
    pub displacement: i32,
}

/// What one step does to the cell it addresses, and which register the value
/// crosses in.
///
/// Two variants and not a [`Direction`] beside a [`Cell`], because a reader
/// walking a body asks *did anything write this cell between the two reads*,
/// and that question is answered by matching a variant. A struct carrying a
/// direction lets a reader compare the cells and forget the direction, which
/// is the way a dead-store count becomes a live one.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Touching {
    /// The step reads the cell into the register named.
    Read {
        /// The cell the bytes come from.
        cell: Cell,

        /// The register the bytes land in.
        value: Register,
    },

    /// The step writes the register named into the cell.
    Written {
        /// The cell the bytes go to.
        cell: Cell,

        /// The register the bytes come from.
        value: Register,
    },
}

/// What one cell's base register reaches.
///
/// **The distinction nothing in this crate handed out.** A load and a store
/// of the guest's own data and a load and a store that spill a value to the
/// frame are one row here — `XLoad32LeO32` names both — and the only thing
/// that tells them apart is the base register. `Register::R30` is the stack
/// pointer, this crate has always known it, and it kept it to itself: the
/// constant is private and no reading was offered, so every consumer walking
/// accesses counted an eviction as a read of guest data.
///
/// It matters because the two are different work. A read of guest data is
/// the program; a read off the frame is a value the machine put there and
/// could have kept in a register, and a walk that could name it can decide
/// to.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reaching {
    /// The base is the guest's own data pointer, so the bytes are the
    /// program's.
    Data,

    /// The base is the stack pointer, so the bytes are this run's frame.
    Frame,
}

impl Cell {
    /// Answers what this cell's base reaches.
    ///
    /// Read against [`crate::consts::STACK_POINTER`] and never against a
    /// number written here, so a specification that moves the stack pointer
    /// moves this with it.
    #[inline]
    #[must_use]
    pub const fn reaching(&self) -> Reaching {
        match self.base as u8 == crate::consts::STACK_POINTER as u8 {
            true => Reaching::Frame,
            false => Reaching::Data,
        }
    }
}

impl Touching {
    /// Answers the cell either variant names.
    ///
    /// The reading a reader grouping by cell takes, so grouping does not have
    /// to match a variant it is about to ignore.
    #[inline]
    #[must_use]
    pub const fn cell(&self) -> Cell {
        match self {
            Self::Read { cell, .. } | Self::Written { cell, .. } => *cell,
        }
    }
}

/// The two registers and the constant a `TwoRegistersU32` row carries.
///
/// The schema's own order, read once. `into` is the register the row writes
/// and `from` the one it reads, which is what a caller asking *did this step
/// compute the base the next one addresses through* needs and is exactly what
/// it would otherwise spell as `registers[0]`.
///
/// Nothing here says what the row computes. The schema is carried by
/// additions and by bit operations alike, and a word that claimed *address*
/// would be claiming a thing the registry never said.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Carried {
    /// The constant the row carries in its unsigned field.
    pub constant: u32,

    /// The register the row reads.
    pub from: Register,

    /// The register the row writes.
    pub into: Register,
}

/// Answers the cell one step addresses, and nothing for every step that
/// addresses none.
///
/// The direction is [`crate::access`]'s own and never the schema's: the two
/// offset schemas are one shape and a load and a store are told apart by what
/// the registry declares the access does, not by the name of the row.
#[inline]
#[must_use]
pub fn touching(step: &Fields<'_>) -> Option<Touching> {
    let addressed = matches!(
        step.opcode.operand_layout(),
        OperandLayout::AddressOffsetLoad | OperandLayout::AddressOffsetStore
    );
    addressed.then_some(())?;
    let carried = access(step.opcode)?;
    let AddressFamily::Offset = carried.family else {
        return None;
    };
    let [Some(value), Some(base), ..] = step.registers else {
        return None;
    };
    let cell = Cell {
        base,
        displacement: i32::try_from(step.immediate).ok()?,
    };
    match carried.direction {
        Direction::Read => Some(Touching::Read {
            cell,
            value,
        }),
        Direction::Write => Some(Touching::Written {
            cell,
            value,
        }),
        Direction::ReadModifyWrite => None,
    }
}

/// Answers the two registers and the constant one `TwoRegistersU32` step
/// carries, and nothing for every other schema.
#[inline]
#[must_use]
pub fn carried(step: &Fields<'_>) -> Option<Carried> {
    let OperandLayout::TwoRegistersU32 = step.opcode.operand_layout() else {
        return None;
    };
    let [Some(into), Some(from), ..] = step.registers else {
        return None;
    };
    Some(Carried {
        constant: step.auxiliary,
        from,
        into,
    })
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use super::*;
    use crate::executable::Opcode;

    /// Every opcode the registry names, walked over the whole tag space.
    fn registry() -> Vec<Opcode> {
        (u16::MIN..=u16::MAX).filter_map(Opcode::from_tag).collect()
    }

    /// One step, spelled from a row, two registers and the two immediate
    /// fields.
    fn step(
        opcode: Opcode,
        registers: [Option<Register>; 2],
        immediate: i64,
        auxiliary: u32,
    ) -> Fields<'static> {
        let [lhs, rhs] = registers;
        Fields {
            opcode,
            registers: [lhs, rhs, None, None, None, None],
            immediate,
            auxiliary,
            step: 0,
            mask: 0,
            landing: None,
            address: 0,
            target_index: 0,
            target_offset: 0,
            arms: &[],
            site: 0,
        }
    }

    /// A load answers the base at the slot the signature names it at, and a
    /// store answers the other variant at the same slot.
    ///
    /// The positive. A reading that took the base from slot zero passes
    /// nothing here, because the two registers are different on purpose.
    #[test]
    fn an_offset_access_answers_the_base_the_signature_names() {
        let value = Register::R3;
        let base = Register::R7;
        assert_eq!(
            touching(&step(
                Opcode::XLoad32LeO32,
                [Some(value), Some(base)],
                -16,
                0
            )),
            Some(Touching::Read {
                cell: Cell {
                    base,
                    displacement: -16,
                },
                value,
            }),
        );
        assert_eq!(
            touching(&step(
                Opcode::XStore32LeO32,
                [Some(value), Some(base)],
                -16,
                0
            )),
            Some(Touching::Written {
                cell: Cell {
                    base,
                    displacement: -16,
                },
                value,
            }),
        );
    }

    /// An access whose address is not a base and a displacement answers
    /// nothing.
    ///
    /// The negative of the same claim. A guarded access carries four
    /// registers and packs its displacement into a word, so a [`Cell`]
    /// answered for it would name bytes the step does not reach — and two
    /// such cells comparing equal is exactly how a forwarding count goes
    /// wrong in the direction that miscompiles.
    #[test]
    fn an_access_that_is_not_a_base_and_a_displacement_answers_nothing() {
        let value = Register::R3;
        let base = Register::R7;
        assert_eq!(
            touching(&step(
                Opcode::XLoad32LeG32,
                [Some(value), Some(base)],
                -16,
                0
            )),
            None,
        );
        assert_eq!(
            touching(&step(Opcode::Xmov, [Some(value), Some(base)], 0, 0)),
            None,
        );
    }

    /// A cell is equal to a cell of one base and one displacement, and to no
    /// other.
    ///
    /// The property every count in this module rests on, held in both
    /// directions: a base apart and a displacement apart are each enough to
    /// part two cells.
    #[test]
    fn two_cells_are_one_only_where_both_halves_agree() {
        let read = |base, displacement| {
            touching(&step(
                Opcode::XLoad32LeO32,
                [Some(Register::R3), Some(base)],
                displacement,
                0,
            ))
        };
        assert_eq!(read(Register::R7, 8), read(Register::R7, 8));
        assert_ne!(read(Register::R7, 8), read(Register::R7, 12));
        assert_ne!(read(Register::R7, 8), read(Register::R6, 8));
    }

    /// The carried reading names the written register at the slot the schema
    /// names it at, and refuses every other schema.
    ///
    /// The positive and the negative of one claim, with the two registers
    /// different so a reading that swapped them fails.
    #[test]
    fn a_two_register_constant_row_answers_the_register_it_writes() {
        let into = Register::R2;
        let from = Register::R9;
        assert_eq!(
            carried(&step(Opcode::Xadd64U32, [Some(into), Some(from)], 0, 24)),
            Some(Carried {
                constant: 24,
                from,
                into,
            }),
        );
        assert_eq!(
            carried(&step(Opcode::Xmov, [Some(into), Some(from)], 0, 24)),
            None,
        );
    }

    /// A cell reaches the frame where and only where its base is the stack
    /// pointer.
    ///
    /// The positive and the negative of the one distinction this crate kept
    /// to itself. Both sides are the same row and the same displacement, so
    /// a reading that answered off anything but the base fails one of them.
    #[test]
    fn a_cell_reaches_the_frame_only_through_the_stack_pointer() {
        let framed = Cell {
            base: crate::consts::STACK_POINTER,
            displacement: 240,
        };
        let data = Cell {
            base: Register::R7,
            displacement: 240,
        };
        assert_eq!(framed.reaching(), Reaching::Frame);
        assert_eq!(
            data.reaching(),
            Reaching::Data,
            "a base that is not the stack pointer reaches the frame, so \
             every read of guest data is counted as an eviction",
        );
        assert_ne!(
            crate::consts::STACK_POINTER,
            Register::R7,
            "the two registers this holds apart are one register",
        );
    }

    /// The rows each reading answers for, counted against the whole registry.
    ///
    /// The denominator. Every row of the two offset schemas has an access and
    /// that access is an offset one, so the schema reading and the registry's
    /// own reading cannot part — a row given an offset schema and a guarded
    /// family would be answered here with a base it does not address through.
    #[test]
    fn the_rows_each_reading_answers_for_are_counted() {
        let mut faulting = 0_usize;
        let mut offset = 0_usize;
        let mut two = 0_usize;
        let mut walked = 0_usize;
        for opcode in registry() {
            walked += 1;
            let addressed = matches!(
                opcode.operand_layout(),
                OperandLayout::AddressOffsetLoad
                    | OperandLayout::AddressOffsetStore
            );
            if addressed {
                let carried = access(opcode)
                    .unwrap_or_else(|| unreachable!("{opcode:?} has no access"));
                assert_ne!(
                    carried.direction,
                    Direction::ReadModifyWrite,
                    "{opcode:?} carries an offset schema and is indivisible",
                );
                let named =
                    matches!(carried.family, AddressFamily::Offset);
                offset += usize::from(named);
                faulting += usize::from(!named);
                assert_eq!(
                    touching(&step(
                        opcode,
                        [Some(Register::R3), Some(Register::R7)],
                        8,
                        0
                    ))
                    .is_some(),
                    named,
                    "{opcode:?} answers a cell away from its own family",
                );
            }
            two += usize::from(matches!(
                opcode.operand_layout(),
                OperandLayout::TwoRegistersU32
            ));
        }
        assert!(walked > 500, "the walk covered only {walked} rows");
        assert_eq!(
            offset + faulting,
            69,
            "the rows of the two offset schemas are not sixty-nine",
        );
        assert_eq!(
            offset, 46,
            "the rows this answers a cell for are not forty-six",
        );
        assert_eq!(
            faulting, 23,
            "the offset-schema rows that fault on a null base are not \
             twenty-three",
        );
        assert_eq!(
            two, 12,
            "the two-register constant rows are not twelve",
        );
    }

    /// Every row outside the two offset schemas answers nothing.
    ///
    /// The negative canary over the whole registry, which is what catches a
    /// reading that widened by a family nobody looked at.
    #[test]
    fn every_row_of_another_schema_answers_no_cell() {
        let one = Register::R3;
        let other = Register::R7;
        let mut walked = 0_usize;
        for opcode in registry() {
            if matches!(
                opcode.operand_layout(),
                OperandLayout::AddressOffsetLoad
                    | OperandLayout::AddressOffsetStore
            ) {
                continue;
            }
            walked += 1;
            assert_eq!(
                touching(&step(opcode, [Some(one), Some(other)], 8, 0)),
                None,
                "{opcode:?} answers a cell and carries no offset schema",
            );
        }
        assert!(walked > 500, "the walk covered only {walked} rows");
    }
}
