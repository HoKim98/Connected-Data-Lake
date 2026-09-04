//! What one record's emission is, in terms no processor supplies.
//!
//! [`crate::arch`] is the alphabet, and everything under it is a fact about
//! silicon: an opcode byte, an operand byte, a register's number, the order a
//! store leaves bytes in. What is written here is the other half — the things
//! a record's emission means whatever chip writes it.
//!
//! A landing is a *step of a record*, and a step is `polyasm-format`'s count
//! and not a processor's. Which registers a record was entered with is a
//! choice this machine made about a body, and the same choice on a second
//! architecture is the same choice spelled in that architecture's names.
//! Neither of those is a byte, so neither belongs in the file that writes
//! bytes: an architecture added beside [`crate::arch::x86_64`] inherits every
//! one of them rather than restating it, and the restatement is what would
//! have drifted.
//!
//! # Why a jump's displacement is here and not there
//!
//! A jump is written before the step it reaches has been, so the bytes of its
//! displacement are left empty and filled once the landing is a byte offset.
//! *That* the field is filled later is true of every architecture with a
//! relative branch; *how wide* the field is and *what it is measured from*
//! are the processor's, and those two stay in the alphabet. [`Transfer`] is
//! the hole itself — where in the bytes it sits and where the instruction
//! carrying it ended — and [`Waiting`] is that hole beside the step it is
//! waiting for, which is the pair a record closes over.

use crate::arch::x86_64::Register;

/// The hole one transfer left where its displacement belongs.
///
/// Two bytes of the record's own spelling and nothing about what the jump was
/// for. That is deliberate: a jump reaching a *step* of the record and a jump
/// reaching a byte of its own row's spelling leave the identical hole, and
/// they are filled by the identical arithmetic. What they differ in is what
/// is waited for, and that is carried beside this by whoever waits —
/// [`Waiting`] for the first and nobody at all for the second, because a row
/// that jumps inside its own bytes knows the landing before it closes and
/// fills the hole itself.
///
/// It carried the step it waited on and no longer does. A row spelling an
/// interior jump had to name some step to build one, and every number it
/// could have named was a lie the reader had no way to see: `0` is a step the
/// record really has.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Transfer {
    /// Where in the bytes written the displacement begins.
    pub patch: usize,
    /// Where the instruction carrying that displacement ends, which is what
    /// the displacement is measured from.
    pub after: usize,
}

/// One jump waiting on a step of the record it stands in.
///
/// A jump is written before the step it reaches has been written, so the
/// bytes of its displacement are left empty and this says where they sit and
/// which step they are waiting for.
/// [`::polytime_core::machine::Emitter::close`] reads it once every step of the
/// record is a byte, and [`crate::arch::x86_64::Assembler::resolve`] fills it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Waiting {
    /// The step of the record this jump lands on.
    pub landing: u32,
    /// The hole the jump left, and where it is measured from.
    pub transfer: Transfer,
}

/// One transfer, given the byte its landing turned out to sit at.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    /// The jump whose displacement is being written.
    pub transfer: Transfer,
    /// Where in the bytes written the landing sits.
    pub landing: usize,
}

/// Which shape a record's entry was written in.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Entered by a call from another record of the same program, which
    /// leaves the standing registers as it found them.
    Internal,
    /// Entered from outside the program, which has to be handed the
    /// standing registers before the body may run.
    External,
}

/// The host registers a record's body reads without loading them.
///
/// Named apart from the roles [`crate::arch::x86_64`] states because a record
/// is free to be entered with a different arrangement than the one the roles
/// state: the roles are what this machine chooses, and this is what one
/// record was actually written against.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Standing {
    /// The register the guest register file is entered through.
    pub file: Register,
    /// The register the base of the guest's linear memory sits in.
    pub memory: Register,
    /// The register the guest's frame pointer sits in.
    pub frame: Register,
}

/// What one record's entry point is, as the assembler wrote it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The host registers the entry leaves standing for the body.
    pub names: Standing,
    /// Which shape the entry was written in.
    pub kind: Kind,
}
