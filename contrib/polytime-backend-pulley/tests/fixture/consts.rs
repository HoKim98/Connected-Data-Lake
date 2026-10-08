//! Every constant the stepping image and the runs over it read.
//!
//! Isolated here so that a value has one declaration and one place to read why
//! it holds.

use ::polyasm_format::{register::Register, syscall::Id};

/// How many bytes one whole-word access carries.
pub const WORD: usize = 8;

/// Where a copying record reads its source words.
pub const SOURCE: u32 = 0;

/// Where a copying record writes them.
///
/// Far enough above [`SOURCE`] that a page copied out of the filled head of
/// memory lands whole, so a record naming the wrong address meets the memory
/// comparison instead of overwriting what it reads.
pub const DESTINATION: u32 = 1 << 16;

/// How much linear memory the stepping image is given.
pub const LINEAR_BYTES: usize = 1 << 17;

/// How many turns a record whose name ends in `-in-loop` takes.
pub const TURNS: u32 = 1000;

/// How many bytes the counting record reads.
pub const SCANNED: u32 = 4096;

/// How far apart the set bytes the counting record is given stand.
///
/// The count it answers is [`SCANNED`] divided by this, and the run asserting
/// on that count derives it from these two constants alone.
pub const SET_BYTE_STRIDE: usize = 4;

/// How much slack a record that opens a frame reserves inside it.
pub const FRAME_BYTES: u32 = 16;

/// The byte of that slack the call chain writes its answer at.
///
/// The frame pointer stands where the slack begins, so this is a distance from
/// that pointer: a run reads the answer back at the stack top less
/// [`FRAME_BYTES`] plus this.
pub const FRAME_SLOT: u32 = 0;

/// What the record at the bottom of the call chain answers.
pub const ANSWER: u64 = 64;

/// The register the call chain leaves its answer in.
pub const ANSWER_REGISTER: Register = Register::R2;

/// The register a loop counts its turns in.
pub const COUNTER_REGISTER: Register = Register::R5;

/// The register the counting record leaves its total in.
pub const TOTAL_REGISTER: Register = Register::R7;

/// The unrelated generic host operation its own record names.
pub const GENERIC_HOST_CALL: Id = Id::ClockWallClockNowRaw;

/// How wide a register file every stepping run holds.
pub const FILE: usize = 32;

/// The deepest call every stepping run reaches.
pub const DEEP: usize = 16;

/// The deepest call the recursive record reaches, and the count of runs it
/// takes, one per depth below this.
pub const RECURSION: usize = 32;

/// The byte a frame's operands begin at, counted from the frame's own start.
///
/// Two, which is the tag the frame opens with. A frame's advance is this plus
/// the operands it carries, and that sum is the distance a transfer's
/// displacement is measured in.
pub const OPERAND_OFFSET: u16 = 2;

/// How many bytes a transfer's displacement occupies.
pub const DISPLACEMENT_BYTES: usize = size_of::<i32>();

/// How many source records the envelope the stepping image travels in
/// carries.
///
/// Zero. A source-language artifact writes its domain records ahead of the
/// section table and this image carries zero of them, so the payload is the
/// table itself and the header states that count, which keeps both readings of
/// the payload in agreement.
pub const NO_SOURCES: u32 = 0;
