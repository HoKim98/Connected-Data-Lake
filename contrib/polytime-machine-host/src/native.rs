//! What the compiling machine leaves behind besides the bytes.
//!
//! The bytes alone say nothing about themselves. A linker handed a text
//! section cannot tell which stretch of it is which record, and a call whose
//! callee is not in the same image is a displacement field the emitter had
//! nothing to write into. Both answers are recorded as the record is written,
//! because that is the only point at which they are known, and both are read
//! back after every record is written, because that is the first point at
//! which they can be acted on.
//!
//! [`Placed`] is the first answer and [`Pending`] the second. [`Entered`] is
//! what a [`Pending`] names, and it is an enum rather than a number because
//! the two things a call can enter are bound by different roads: a record
//! becomes a symbol this image defines, and a host operation becomes a symbol
//! the process outside it does.
//!
//! # Why the slices carry [`Option`]
//!
//! A machine allocates nothing, so the room for both of these is lent by the
//! caller, and lent room exists before anything is recorded into it. What a
//! cell holds before its record is written is *absence*, and absence is
//! [`None`]. A filler value would have to be some [`Placed`] with a zero in
//! every field, and a record genuinely placed at offset zero with no map
//! entries is indistinguishable from it — the reader would be deciding, out
//! of a number, a question the number cannot answer.

use crate::record::Transfer;

/// What one entry a body writes reaches.
///
/// A body calls two kinds of thing it cannot see the address of while it is
/// being written: another record of the same image, and an operation the host
/// process serves. Both leave the same hole in the same instruction, and the
/// hole is filled by different means, so what fills it is decided by which
/// variant this is rather than by a range check on a number. A single number
/// carrying both would need a rule saying which half of its range meant
/// which, and that rule would be stated once where the number is written and
/// again where it is read.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Entered {
    /// The host operation of this number, as the closed table registers it.
    Host(u32),

    /// The record of this number, as the program numbers its bodies.
    Record(u32),
}

/// One entry whose target this machine had no address to write.
///
/// Recorded where the entry is emitted, because the instruction's own
/// displacement field is what the binder has to reach and only the emitter
/// knows where it put it. The two bytes are the emitter's own answer and not
/// a second reading of the encoding: the hole is where the emitter left it,
/// and the byte the instruction ended at is what a relative displacement is
/// measured from, which is the one thing about this encoding a reader gets
/// wrong.
///
/// It carries bytes and not a map entry. A map entry names an instruction and
/// leaves the binder to ask a second statement of the encoding how wide that
/// instruction is and where inside it the field sits; the emitter knew both
/// without asking, because it had just written them.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Pending {
    /// The hole the entry left, and where it is measured from.
    pub transfer: Transfer,

    /// What that instruction enters.
    pub entered: Entered,
}

/// Where one record ended up, in both of the things this machine writes.
///
/// A record occupies a stretch of the code and a stretch of the map, and the
/// two stretches are not the same length or in the same units: the first is
/// bytes and the second is instructions. Both are recorded, because a reader
/// that had only the first could not walk the record's instructions and a
/// reader that had only the second could not name its symbol's size.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Placed {
    /// The record this placement is of, as the program numbers its bodies.
    pub record: u32,

    /// The byte this record's code begins at.
    pub code: u32,

    /// How many bytes of code this record occupies.
    pub code_len: u32,

    /// The map entry this record's instructions begin at.
    pub map: u32,

    /// How many map entries this record's instructions occupy.
    pub map_len: u32,
}
