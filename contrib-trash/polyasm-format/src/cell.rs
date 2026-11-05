//! The guest cell one step addresses, read off that step's own operands.
//!
//! # The question this answers
//!
//! Three rows carry sixty per cent of the allocator's four bodies —
//! `XLoad32LeO32`, `XStore32LeO32` and `Xadd64U32` — against thirty-five per
//! cent of the image they sit in. That is a density, and a density is a claim
//! about **which cells** those steps reach, rather than about how often a
//! mnemonic is spelled. A mnemonic count leaves a load that re-reads the cell
//! the step before it already read alike with a load that reaches a cell
//! every step left untouched, and those two are the whole difference between a
//! body a forwarding pass shortens and one it leaves as it is.
//!
//! So the discriminator is the operands. This module is the operands read,
//! once, in the words the schema declares.
//!
//! # Why the slots are spelled here rather than by the caller
//!
//! [`crate::signature`] states that `AddressOffsetLoad` and
//! `AddressOffsetStore` name the value at slot zero and the base at slot one,
//! and `TwoRegistersU32` names the written register at slot zero and the read
//! one at slot one. Every consumer that wanted a base wrote `registers[1]`
//! itself, which is a second statement of the signature and is wrong for
//! every schema somebody later gives a different order. Held here, a schema
//! that moves its base moves it in one place.
//!
//! # Which schemas answer
//!
//! Only the two offset schemas answer [`touching`]. A guarded access forms
//! its address out of a word this module leaves packed, an indexed access
//! has a second register in the sum, and a counted copy reaches a run instead
//! of a cell. Each of those answers [`None`], so every [`Cell`] a reader holds
//! names a base and a displacement that reach exactly the bytes the step
//! reaches, and two equal cells are one cell.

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
/// second. `PartialOrd` and `Ord` so a reader groups by cell while
/// spelling zero keys of its own.
///
/// **A cell differs from an address.** Whether the base register holds the same
/// number at two steps is a fact about the program between them, and this
/// crate holds zero programs. What a reader gets here is the *spelling*, and
/// the spelling is what a forwarding decision is made against once the reader
/// has checked that every step between left the base unwritten.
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
/// Two variants rather than a [`Direction`] beside a [`Cell`], because a reader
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
/// **The distinction this crate kept to itself.** A load and a store
/// of the guest's own data and a load and a store that spill a value to the
/// frame are one row here — `XLoad32LeO32` names both — and the only thing
/// that tells them apart is the base register. `Register::R30` is the stack
/// pointer, this crate has always known it, and it kept it to itself: the
/// constant is private and zero readings were offered, so every consumer
/// walking accesses counted an eviction as a read of guest data.
///
/// It matters because the two are different work. A read of guest data is
/// the program; a read off the frame is a value the machine put there and
/// had the choice of keeping in a register, and a walk that names it decides
/// so.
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
    /// Read against [`crate::consts::STACK_POINTER`] rather than against a
    /// number written here, so a specification that moves the stack pointer
    /// moves this with it.
    #[inline]
    #[must_use]
    pub const fn reaching(&self) -> Reaching {
        if self.base.number() == crate::consts::STACK_POINTER.number() {
            Reaching::Frame
        } else {
            Reaching::Data
        }
    }
}

impl Touching {
    /// Answers the cell either variant names.
    ///
    /// The reading a reader grouping by cell takes, so grouping skips matching
    /// a variant it is about to ignore.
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
/// Every reading here stays silent about what the row computes. The schema is
/// carried by additions and by bit operations alike, and a word that claimed
/// *address* would be claiming a thing the registry left unsaid.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Carried {
    /// The constant the row carries in its unsigned field.
    pub constant: u32,

    /// The register the row reads.
    pub from: Register,

    /// The register the row writes.
    pub into: Register,
}

/// Answers the cell one step addresses, and an absent cell for every step that
/// addresses zero cells.
///
/// The direction is [`crate::access`]'s own rather than the schema's: the two
/// offset schemas are one shape and a load and a store are told apart by what
/// the registry declares the access does, rather than by the name of the row.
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
        Direction::Read => Some(Touching::Read { cell, value }),
        Direction::Write => Some(Touching::Written { cell, value }),
        Direction::ReadModifyWrite => None,
    }
}

/// Answers the two registers and the constant one `TwoRegistersU32` step
/// carries, and an absent answer for every other schema.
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
