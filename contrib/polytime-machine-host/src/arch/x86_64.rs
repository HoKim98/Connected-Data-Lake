//! The host instructions a compiling machine writes, and the map of them.
//!
//! Handed over from `contrib/polytime-backend-jit`, where it is written as
//! that backend's `src/encode.rs` before emission is ruled to be the
//! machine's work. What changed in the move is that
//! it writes into slices the caller lends instead of onto a heap, so it
//! matches the rest of this crate: a machine can be hardware, and hardware
//! has no heap.
//!
//! Every emitter records one entry naming what it wrote, where, how long it
//! is and which directed step it belongs to. The map is what makes an
//! assertion about emitted code an assertion, with no search for a byte
//! that could be an operand of something else: a caller reads the instruction
//! this crate says it wrote, at the offset it says it wrote it at.

use ::polytime_core::Result;
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::{Primitive, ShortPrimitive},
};

pub use crate::consts::{
    DISPLACEMENT_BYTES, FILE, FLOAT_MASK,
    FLOAT_OPERAND, FLOAT_SCRATCH,
    FLOATING_BANK_OFFSET, FRAME, GUEST_STACK_POINTER, HELD, HELD_PRESERVED,
    HELD_VOLATILE, HOST_CALL_ORDINAL, INDIRECT_ARGUMENT, MEMORY, NO_OPERATION,
    RUN_ADDRESS, RUN_COUNT, RUN_DESTINATION, RUN_ORIGIN, RUN_SOURCE,
    RUN_STRIDE, RUN_VALUE,
    SCRATCH, STACK, VECTOR_BANK_OFFSET, VECTOR_BYTES, WORD_BYTES,
};

/// One packed operation this host performs over a whole vector.
///
/// An enum and never a loose byte, because the bytes that spell one of these
/// are not all the same length: three of them are two bytes after the prefix
/// and the byte swizzle is three. A caller handed a single `u8` tail could
/// not have spelled the swizzle at all, and a caller handed two loose bytes
/// could have spelled a pair no instruction names.
///
/// Every one of them **requires** the `0x66` prefix. Without it the same
/// opcode bytes name the MMX form, which moves eight bytes and leaves the
/// other eight of the vector as it found them: the same silent half-move a
/// scalar prefix makes of `movups`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Packed {
    /// Each byte lane answers all ones where the two agree and zero where
    /// they do not.
    CompareEqualBytes,
    /// Each byte lane answers all ones where the first read as a signed byte
    /// is above the second, and zero elsewhere.
    ///
    /// The only lane-wise order comparison this silicon spells at byte width,
    /// and it spells one direction. The other three the ISA carries are this
    /// step with its operands the other way round, its answer complemented,
    /// or both.
    CompareGreaterSignedBytes,
    /// Each byte lane answers the smaller of the two read as unsigned bytes.
    ///
    /// What stands in for the unsigned order comparison that does not exist
    /// at this width: a lane holds the smaller of the two, so holding the
    /// answer against either operand with [`Packed::CompareEqualBytes`]
    /// answers which one it came from, and that is the comparison.
    MinimumUnsignedBytes,
    /// The bitwise and of the two whole vectors.
    And,
    /// The bitwise or of the two whole vectors.
    Or,
    /// The bitwise exclusive or of the two whole vectors.
    ///
    /// What complements a lane mask: every lane of a comparison's answer is
    /// all ones or all zeroes, so an exclusive or against a vector of all
    /// ones turns one into the other. A comparison this silicon spells in the
    /// opposite direction from the one the ISA asks for is written that way.
    Xor,
    /// Each byte lane is taken from the lane the second vector's matching
    /// lane names, and zeroed where that lane has its high bit set.
    SwizzleBytes,
    /// The bitwise and of the second whole vector with the complement of the
    /// first, written over the first.
    ///
    /// The operand order is the instruction's own and is the opposite of
    /// every other member here: the register the answer lands in is the one
    /// that is complemented.
    AndNot,
    /// One whole vector copied over another.
    CopyWhole,
    /// Each sixteen-bit lane shifted left by the count in the low quadword of
    /// the second vector, zeroes filling behind it.
    ShiftLeftWords,
    /// Each sixteen-bit lane shifted right by that count, zeroes filling in.
    ShiftRightWords,
    /// Each sixteen-bit lane shifted right by that count, the sign filling in.
    ///
    /// A count above fifteen fills every lane with its sign, which is the
    /// instruction's own rule and what makes an eight-bit arithmetic shift by
    /// eight or more answer the sign rather than zero.
    ShiftRightSignedWords,
    /// Every sixteen-bit lane of the two vectors narrowed to a byte, clamped
    /// to what an unsigned byte holds.
    PackUnsignedBytes,
    /// The same narrowing, clamped to what a signed byte holds.
    PackSignedBytes,
    /// The low eight byte lanes of the two vectors interleaved into sixteen.
    InterleaveLowBytes,
    /// The high eight byte lanes of the two vectors interleaved into sixteen.
    InterleaveHighBytes,
}

impl Packed {
    /// Answers the opcode bytes this operation is spelled with, after the
    /// prefix and any REX.
    ///
    /// A slice and not a byte, so the three-byte form sits beside the
    /// two-byte ones instead of needing a second emitter of its own.
    #[inline]
    const fn tail(self) -> &'static [u8] {
        match self {
            Self::CompareEqualBytes => &[0x0f, 0x74],
            Self::CompareGreaterSignedBytes => &[0x0f, 0x64],
            Self::MinimumUnsignedBytes => &[0x0f, 0xda],
            Self::And => &[0x0f, 0xdb],
            Self::Or => &[0x0f, 0xeb],
            Self::Xor => &[0x0f, 0xef],
            Self::SwizzleBytes => &[0x0f, 0x38, 0x00],
            Self::AndNot => &[0x0f, 0xdf],
            Self::CopyWhole => &[0x0f, 0x6f],
            Self::ShiftLeftWords => &[0x0f, 0xf1],
            Self::ShiftRightWords => &[0x0f, 0xd1],
            Self::ShiftRightSignedWords => &[0x0f, 0xe1],
            Self::PackUnsignedBytes => &[0x0f, 0x67],
            Self::PackSignedBytes => &[0x0f, 0x63],
            Self::InterleaveLowBytes => &[0x0f, 0x60],
            Self::InterleaveHighBytes => &[0x0f, 0x68],
        }
    }
}

/// What one emitted host instruction is.
///
/// `#[repr(u8)]` because a kind is written into the map beside every
/// instruction, and the two ways across come from `num_enum` rather than from
/// a `match` written here: [`Into`] leaves the enum and [`TryFrom`] enters it,
/// answering the byte that names no kind. The pair of hand-written tables that
/// stood here said the same thing three times, and a kind added to one of them
/// would be missing from the others without a word.
#[derive(
    Copy,
    Clone,
    Debug,
    PartialEq,
    Eq,
    ::num_enum::IntoPrimitive,
    ::num_enum::TryFromPrimitive,
)]
#[repr(u8)]
pub enum Kind {
    /// The frame a body is entered with is pushed.
    Prologue = 0,
    /// The frame a body is entered with is popped.
    Epilogue = 1,
    /// One guest register is fetched out of the file.
    FileLoad = 2,
    /// One guest register is written back to the file.
    FileStore = 3,
    /// The guest linear memory is read.
    MemoryLoad = 4,
    /// The guest linear memory is written.
    MemoryStore = 5,
    /// A constant is placed in a register.
    Constant = 6,
    /// A register is copied.
    Move = 7,
    /// Two registers are combined.
    Arithmetic = 8,
    /// Two registers are compared.
    Compare = 9,
    /// A condition decided where the next fetch is.
    Branch = 10,
    /// The next fetch is named unconditionally.
    Jump = 11,
    /// Another body is entered at an address written into the instruction.
    DirectCall = 12,
    /// Another body is entered through a register.
    IndirectCall = 13,
    /// The body answered its caller.
    Return = 14,
    /// The body refused to go on.
    Trap = 15,
    /// The guest linear memory is read and written indivisibly.
    ///
    /// Apart from [`Self::MemoryLoad`] and [`Self::MemoryStore`] because it is
    /// neither: one instruction reads and writes the same location with no
    /// other thread able to observe it half done. A reader counting stores
    /// would count one of these as a store and lose the read, and a reader
    /// asking which instructions this machine ordered against a concurrent
    /// thread has no other way to find them.
    MemoryAtomic = 16,
    /// One host register is put on this host's own stack across an entry that
    /// does not answer for it.
    ///
    /// Apart from [`Self::Prologue`], which is the guest frame: a frame is
    /// pushed once for a whole body and popped at each of its exits, and this
    /// is pushed and popped around a single entry. A reader counting frames
    /// would count one of these as a body that keeps a frame.
    Preserved = 17,
    /// One host register is taken back off this host's own stack after the
    /// entry that did not answer for it.
    Recovered = 18,
    /// One host register a record holds for its whole length is put on this
    /// host's own stack at the record's opening.
    ///
    /// Apart from [`Self::Preserved`], which surrounds a single entry this
    /// body makes: this surrounds the whole body and answers this body's own
    /// caller. It is apart for a second reason, which is that a transfer
    /// naming the record's first step must not reach it: the saving is the
    /// record's and not the step's, and a loop that closed on the first step
    /// would push a second time on every turn.
    Saved = 19,
    /// One host register a record holds for its whole length is taken back
    /// off this host's own stack at each of the record's exits.
    Restored = 20,
    /// The gap written ahead of a landing so the landing begins at the head of
    /// an aligned window of instruction bytes.
    ///
    /// Apart from every kind above because it is the one entry that carries no
    /// work at all: a reader counting what a record does has to be able to
    /// leave it out, and a reader asking what a seated landing cost has to be
    /// able to find it. It belongs to the step *before* the landing, so a
    /// transfer aiming at the landing passes over it and the bytes are
    /// decoded only by the edge that falls in.
    Seated = 21,
    /// The guest linear memory is copied or filled, a whole range at a time.
    ///
    /// Apart from [`Self::MemoryLoad`] and [`Self::MemoryStore`] because it is
    /// both and neither: one instruction reads and writes a range whose length
    /// is in a register, so a reader counting loads would count one of these
    /// as a single load of a single byte and lose the rest of the range. It is
    /// what a reader asking whether a body copies memory without a loop looks
    /// for, and there is no other way to find it.
    MemoryRun = 22,
    /// The direction a counted run of memory walks its range in is set.
    ///
    /// Apart from [`Self::Arithmetic`], which writes the flags a comparison is
    /// read through: this writes the one flag no comparison sets and no branch
    /// reads, and it is the only instruction here whose whole effect is on the
    /// instruction after it rather than on a register.
    Direction = 23,
}

/// One indivisible read-modify-write this host performs in one instruction.
///
/// An enum and never loose opcode bytes, because the three differ in more
/// than a byte: the exchange is one opcode byte where the other two are two,
/// and the exchange needs no `lock` prefix where the other two are ordinary
/// read-modify-writes without it. A caller handed the bytes alone could spell
/// a pair no instruction names, and a caller deciding the prefix could leave
/// an addition that two threads observe half done.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Indivisible {
    /// The register is added into memory, and the value memory held before
    /// the addition is answered in that register.
    ExchangeAdd,
    /// Memory is compared against [`SCRATCH`] and written with the register
    /// where the two agree. [`SCRATCH`] is answered the value memory held
    /// either way, and the zero flag says whether the write happened.
    CompareExchange,
    /// The register and the memory trade values.
    Exchange,
}

impl Indivisible {
    /// Answers the opcode bytes this operation is spelled with, after any
    /// prefix.
    ///
    /// `narrow` selects the one-byte form, which is a different opcode and
    /// not the same one under a prefix, which is why the width cannot be left
    /// to the caller's prefixes the way an operand size can.
    #[inline]
    const fn tail(self, narrow: bool) -> &'static [u8] {
        match (self, narrow) {
            (Self::ExchangeAdd, true) => &[0x0f, 0xc0],
            (Self::ExchangeAdd, false) => &[0x0f, 0xc1],
            (Self::CompareExchange, true) => &[0x0f, 0xb0],
            (Self::CompareExchange, false) => &[0x0f, 0xb1],
            (Self::Exchange, true) => &[0x86],
            (Self::Exchange, false) => &[0x87],
        }
    }

    /// Answers whether the prefix that holds the bus has to be written.
    ///
    /// The exchange answers false, and it is still indivisible: the
    /// architecture asserts the lock for an exchange whose operand is memory
    /// whether or not the prefix is written, which is what makes it the
    /// sequentially consistent store this machine spells. The other two are
    /// ordinary read-modify-writes without the prefix and two threads would
    /// observe them half done.
    #[inline]
    const fn locks(self) -> bool {
        !matches!(self, Self::Exchange)
    }
}

/// What the operand of one transfer instruction names.
///
/// A branch is written before the record has given every step an address, so
/// the operand holds the step it means to reach first and the distance to that
/// step only after the record closes. Spelling both as one `i32` left a step
/// ordinal and a byte distance indistinguishable to every reader, and left zero
/// standing for a third thing (an instruction that carries no transfer at all),
/// which is what the absent variant now says.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Transfer {
    /// The directed step ordinal the transfer means to reach, before the
    /// addresses of the record's steps are all known.
    Aimed(u32),
    /// The byte distance from the end of the instruction to that step, as it
    /// is written into the instruction.
    Resolved(i32),
}

impl Transfer {
    /// Answers the step ordinal this transfer aims at, and nothing once the
    /// distance has replaced it.
    ///
    /// A reader that resolves transfers wants exactly the unresolved ones, so
    /// the answer is the filter as well as the value.
    #[inline]
    pub const fn aim(self) -> Option<u32> {
        match self {
            Self::Aimed(step) => Some(step),
            Self::Resolved(_) => None,
        }
    }

    /// Answers the byte distance this transfer carries, and nothing while it
    /// still names a step ordinal.
    ///
    /// The two are different numbers in the same width, so a reader that adds
    /// the answer to an address has to be told which one it holds.
    #[inline]
    pub const fn distance(self) -> Option<i32> {
        match self {
            Self::Aimed(_) => None,
            Self::Resolved(distance) => Some(distance),
        }
    }
}

/// One emitted host instruction, as the map names it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Where in the code this instruction begins.
    pub offset: u32,
    /// The directed step this instruction is emitted for.
    ///
    /// One step may take several instructions, so this is what lets a
    /// transfer naming a step ordinal find the byte that step begins at.
    pub step: u32,
    /// What this instruction transfers to, and nothing when it transfers
    /// nowhere.
    ///
    /// Most instructions carry no transfer, so absence is the common answer
    /// and the type says it, with no number that also means a distance
    /// of zero.
    pub transfer: Option<Transfer>,
    /// How many bytes the instruction occupies.
    pub length: u16,
    /// What the instruction is.
    pub kind: Kind,
    /// The guest register or host ordinal the instruction names, absent where
    /// it names neither.
    ///
    /// An `Option` and not a number, because a comparison and a constant
    /// placed in the scratch register belong to no register of the file at
    /// all. Spelling that as zero made those instructions claim register
    /// zero, which is a register they never touch, and a reader asking which
    /// instructions a register cost is answered with them.
    pub names: Option<u8>,
}

impl Entry {
    /// The entry a map slot holds before anything is written into it.
    pub const EMPTY: Self = Self {
        offset: 0,
        step: 0,
        transfer: None,
        length: 0,
        kind: Kind::Return,
        names: None,
    };

    /// Answers the byte distance this instruction is written with.
    ///
    /// Nothing when the instruction transfers nowhere, and nothing while its
    /// aim is still a step ordinal, so a reader adding this to an address
    /// cannot add an ordinal by mistake.
    #[inline]
    pub const fn distance(&self) -> Option<i32> {
        match self.transfer {
            Some(transfer) => transfer.distance(),
            None => None,
        }
    }
}

/// The condition one branch is taken on.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Condition {
    /// Taken when the compared operands are equal, or the tested one zero.
    Zero,
    /// Taken when they are not.
    NotZero,
    /// Taken when the left is below the right, unsigned.
    Below,
    /// Taken when the left is below or equal to the right, unsigned.
    BelowOrEqual,
    /// Taken when the left is less than the right, signed.
    Less,
    /// Taken when the left is less than or equal to the right, signed.
    LessOrEqual,
    /// Taken when the left is above the right, unsigned.
    Above,
    /// Taken when the left is above or equal to the right, unsigned.
    AboveOrEqual,
    /// Taken when the left is greater than the right, signed.
    Greater,
    /// Taken when the left is greater than or equal to the right, signed.
    GreaterOrEqual,
    /// Taken when the last result had its high bit set.
    Sign,
    /// Taken when a comparison found neither operand ordered against the
    /// other.
    Parity,
    /// Taken when it found them ordered.
    NoParity,
}

impl Condition {
    /// The second opcode byte of the near-form conditional jump for this
    /// condition.
    ///
    /// These are the architecture's own encodings, not a numbering chosen here,
    /// so the table is a transcription and the only way to check it is
    /// against the instruction-set reference. `const` so the branch emitter
    /// costs one constant, with no call.
    pub const fn tail(self) -> u8 {
        match self {
            Self::Zero => 0x84,
            Self::NotZero => 0x85,
            Self::Below => 0x82,
            Self::BelowOrEqual => 0x86,
            Self::Less => 0x8c,
            Self::LessOrEqual => 0x8e,
            Self::Above => 0x87,
            Self::AboveOrEqual => 0x83,
            Self::Greater => 0x8f,
            Self::GreaterOrEqual => 0x8d,
            Self::Sign => 0x88,
            Self::Parity => 0x8a,
            Self::NoParity => 0x8b,
        }
    }
}

/// How wide one access to the guest linear memory is.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Width {
    /// How many bytes the access touches.
    pub bytes: u8,
    /// Whether a load fills the register with the sign it read.
    pub signed: bool,
}

/// The one register an accumulator-pair instruction names, and the guest
/// register its answer is written down under.
///
/// The pair itself is the encoding's own and is named nowhere: a multiply
/// reads the accumulator and writes the accumulator and the register above
/// it, and a divide reads both and writes both. What is left to say is the
/// other operand, and beside it the guest register the map attributes the
/// answer to. Both are a register number, so a call passing them in the
/// wrong order would be the same program — which is the whole reason they
/// arrive named rather than in a row.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AccumulatorPair {
    /// The host register holding the operand the encoding does not imply.
    pub source: u8,
    /// The guest register the answer is written down under.
    pub guest: u8,
}

/// Host instructions written into a caller's slice, and the map of them.
#[derive(Debug)]
pub struct Assembler<'a> {
    code: &'a mut [u8],
    map: &'a mut [Entry],
    written: u32,
    entries: u32,
    step: u32,
}

impl<'a> Assembler<'a> {
    /// Lends this assembler the room it writes into.
    ///
    /// Named for the room and not for the making. `new` says nothing about
    /// which slice is the code and which is the map, and the two are told
    /// apart here only because their element types differ; a name that says
    /// what the value is standing on carries that where the types would not.
    pub fn writing_into(code: &'a mut [u8], map: &'a mut [Entry]) -> Self {
        Self {
            code,
            map,
            written: 0,
            entries: 0,
            step: 0,
        }
    }

    /// Answers the code written to this point.
    #[inline]
    pub fn code(&self) -> &[u8] {
        self.code.get(..self.written.to_usize()).unwrap_or_default()
    }

    /// Answers the map of what is written to this point.
    #[inline]
    pub fn map(&self) -> &[Entry] {
        self.map.get(..self.entries.to_usize()).unwrap_or_default()
    }

    /// Answers where the next instruction will begin.
    ///
    /// The count is held at the width an [`Entry::offset`] is written at, so
    /// this answer is the field itself and no narrowing stands between the
    /// two numbers that have to agree.
    #[inline]
    pub const fn here(&self) -> u32 {
        self.written
    }

    /// Answers how many instructions are written down.
    ///
    /// Held at the width a caller names an entry with, for the same reason
    /// [`Self::here`] is.
    #[inline]
    pub const fn entries(&self) -> u32 {
        self.entries
    }

    /// Names which directed step the instructions that follow belong to.
    #[inline]
    pub const fn stepping(&mut self, step: u32) {
        self.step = step;
    }

    /// Answers where one directed step's first instruction begins.
    ///
    /// The first instruction at or after the step named, and not the one that
    /// names it exactly. A directive is allowed to write nothing: a copy
    /// whose source stands in the destination's host register is the
    /// common one, and it takes a step ordinal without leaving an entry that
    /// carries it. Control reaching such a step falls into whatever follows,
    /// so that is what a transfer aiming at it has to be given. Demanding an
    /// exact match refuses every body that branches to a copy which costs
    /// nothing.
    ///
    /// The scan is linear and answers the earliest such entry, which is the
    /// right one because a record's entries are written in order and a step
    /// ordinal never decreases across them.
    ///
    /// A record's own saving is passed over. Those pushes stand at the head
    /// of the record and carry its first step ordinal because they are
    /// written before anything else is, but they belong to the record and not
    /// to that step: a transfer that reached them would push a second copy of
    /// every register the record holds throughout, once per turn of whatever
    /// loop closed on the first step, and the pops at the exit would answer
    /// with the wrong words.
    #[inline]
    pub fn step_at(&self, first: u32, step: u32) -> Option<u32> {
        self.map
            .get(first.to_usize()..self.entries.to_usize())?
            .iter()
            .find(|entry| {
                entry.step >= step && !matches!(entry.kind, Kind::Saved)
            })
            .map(|entry| entry.offset)
    }

    /// Records which directed step one transfer means to reach.
    ///
    /// The distance is not known until every step of the record has an
    /// address, so the ordinal sits in the entry until the record closes and
    /// the distance replaces it.
    pub fn aim(&mut self, entry: u32, target: u32) -> Result<()> {
        let slot = self
            .map
            .get_mut(entry.to_usize())
            .ok_or_else(|| error!(InvalidInput, "no such instruction"))?;
        slot.transfer = Some(Transfer::Aimed(target));
        Ok(())
    }

    /// Writes one distance into a written transfer.
    pub fn resolve(&mut self, entry: u32, distance: i32) -> Result<()> {
        let slot = self
            .map
            .get_mut(entry.to_usize())
            .ok_or_else(|| error!(InvalidInput, "no such instruction"))?;
        slot.transfer = Some(Transfer::Resolved(distance));
        let end = slot
            .offset
            .to_usize()
            .checked_add(usize::from(slot.length))
            .ok_or_else(|| error!(InvalidData, "a transfer with no room"))?;
        let at = end
            .checked_sub(DISPLACEMENT_BYTES)
            .ok_or_else(|| error!(InvalidData, "a transfer with no room"))?;
        let cell = self
            .code
            .get_mut(at..end)
            .ok_or_else(|| error!(InvalidData, "a transfer with no room"))?;
        cell.copy_from_slice(&distance.to_le_bytes());
        Ok(())
    }

    /// Appends raw bytes to the code buffer, or fails when it is full.
    ///
    /// Every instruction in this file goes through here, so there is one bounds
    /// check for the whole encoder rather than one per emitter. The buffer is
    /// lent and never grown, which is what lets this crate run with no
    /// allocator.
    fn put(&mut self, bytes: &[u8]) -> Result<()> {
        let start = self.written.to_usize();
        let end = start.checked_add(bytes.len()).ok_or_else(|| {
            error!(StorageFull, "the code buffer holds no further instruction")
        })?;
        let cell = self.code.get_mut(start..end).ok_or_else(|| {
            error!(StorageFull, "the code buffer holds no further instruction")
        })?;
        cell.copy_from_slice(bytes);
        self.written = u32::try_from_usize(end).ok_or_else(|| {
            error!(
                StorageFull,
                "the code buffer runs past what an offset names"
            )
        })?;
        Ok(())
    }

    /// Records one finished instruction in the map and answers its entry index.
    ///
    /// The length is measured from `at` rather than counted as bytes are
    /// written, because an instruction here is several `put` calls whose sizes
    /// depend on which prefixes are needed. The step ordinal comes from the
    /// assembler's current step, so the map says which directive produced this
    /// instruction, which is what a jump to a directed step ordinal is later
    /// resolved through.
    ///
    /// The returned index is how a caller later comes back to patch a distance
    /// that is not known when the instruction is written.
    fn close(&mut self, at: u32, kind: Kind, names: Option<u8>) -> Result<u32> {
        let index = self.entries;
        let slot = self.map.get_mut(index.to_usize()).ok_or_else(|| {
            error!(StorageFull, "the map holds no further instruction")
        })?;
        let length = self
            .written
            .checked_sub(at)
            .and_then(Primitive::try_to_u16)
            .ok_or_else(|| {
                error!(InvalidData, "an instruction longer than a length names")
            })?;
        *slot = Entry {
            offset: at,
            step: self.step,
            transfer: None,
            length,
            kind,
            names,
        };
        self.entries = index.checked_add(1).ok_or_else(|| {
            error!(StorageFull, "the map holds no further instruction")
        })?;
        Ok(index)
    }

    /// Writes the REX prefix, and writes nothing when it would carry no bits.
    ///
    /// A bare `0x40` is a legal but redundant prefix; skipping it shortens
    /// every instruction on the low eight registers, which is most of them.
    /// The three register operands contribute only their fourth bit, since
    /// the low three sit in ModRM and SIB.
    fn rex(&mut self, wide: bool, reg: u8, index: u8, rm: u8) -> Result<()> {
        let byte = 0x40
            | (u8::from(wide) << 3)
            | ((reg >> 3) << 2)
            | ((index >> 3) << 1)
            | (rm >> 3);
        if byte == 0x40 {
            return Ok(());
        }
        self.put(&[byte])
    }

    /// Writes the ModRM byte, masking each register to its low three bits.
    ///
    /// The masking is not defensive: the fourth bit belongs in the REX prefix,
    /// and letting it through here would land it in the neighbouring field.
    #[inline]
    fn modrm(&mut self, mode: u8, reg: u8, rm: u8) -> Result<()> {
        self.put(&[(mode << 6) | ((reg & 7) << 3) | (rm & 7)])
    }

    /// Writes the SIB byte, masking for the same reason ModRM does.
    #[inline]
    fn sib(&mut self, scale: u8, index: u8, base: u8) -> Result<()> {
        self.put(&[(scale << 6) | ((index & 7) << 3) | (base & 7)])
    }

    /// Writes a four-byte immediate little-endian, which is the only order the
    /// instruction encoding admits regardless of the host.
    #[inline]
    fn immediate32(&mut self, value: i32) -> Result<()> {
        self.put(&value.to_le_bytes())
    }

    /// Writes a base-plus-displacement operand, always in the four-byte
    /// displacement form.
    ///
    /// Mode `0b10` is used even for a displacement that would fit in one byte,
    /// and even for zero. The cost is three bytes; what it buys is that every
    /// access encodes to a fixed length, so an instruction's size does not
    /// change when a displacement does, which is what keeps the map's lengths
    /// stable while a body is still being built.
    #[inline]
    fn based(&mut self, reg: u8, base: u8, displacement: i32) -> Result<()> {
        self.modrm(0b10, reg, base)?;
        self.immediate32(displacement)
    }

    /// Writes a base-plus-index-plus-displacement operand.
    ///
    /// `rm` is forced to `0b100`, which is the encoding's escape meaning "a SIB
    /// byte follows", and no register name. Scale is fixed at zero
    /// because PolyASM's addressing has no scaled index to express.
    #[inline]
    fn indexed(
        &mut self,
        reg: u8,
        base: u8,
        index: u8,
        displacement: i32,
    ) -> Result<()> {
        self.modrm(0b10, reg, 0b100)?;
        self.sib(0, index, base)?;
        self.immediate32(displacement)
    }

    /// Writes the gap that puts the next instruction at the head of a window
    /// of `window` bytes.
    ///
    /// Nothing is written where the next instruction already begins at a
    /// window head, which is every instruction when the window is
    /// [`crate::consts::UNSEATED_WINDOW`]: a caller that asks for that width
    /// gets the emission it would have got had it never asked.
    ///
    /// What was written is read back off the map, as one entry of
    /// [`Kind::Seated`], rather than answered here. A caller that wrote no gap
    /// and a caller that wrote one both go on to emit the landing, so an
    /// answer neither of them reads would be an answer that only a
    /// `#[must_use]` obliges them to spell away.
    ///
    /// The offsets this counts are the ones inside the buffer the caller lent,
    /// so the seating holds at the addresses the code eventually stands at
    /// only where whoever places the buffer places it at a multiple of the
    /// same window. That is the caller's half of the bargain and it cannot be
    /// checked from here, because nothing in this buffer knows where it will
    /// be laid down.
    ///
    /// A window that is not a power of two is refused rather than rounded: the
    /// remainder is taken with a mask, and a mask is what a width that is not
    /// a power of two has no answer for.
    pub fn seat(&mut self, window: usize) -> Result<()> {
        if !window.is_power_of_two() {
            bail!(
                InvalidInput,
                "a window of {window} bytes seats no address, because the \
                 head of a window is found by masking and a width that is \
                 not a power of two has no mask"
            )
        }
        let Some(mask) = window.checked_sub(1) else {
            bail!(InvalidInput, "a window of no bytes has no head to seat at")
        };
        let at = self.here();
        let over = at.to_usize() & mask;
        if over == 0 {
            return Ok(());
        }
        let Some(mut left) = window.checked_sub(over) else {
            bail!(InvalidData, "a window narrower than the offset inside it")
        };
        let Some(widest) = NO_OPERATION.len().checked_sub(1) else {
            bail!(InvalidData, "no instruction that occupies bytes and waits")
        };
        while left > 0 {
            let taken = left.min(widest);
            let Some(bytes) = NO_OPERATION.get(taken) else {
                bail!(InvalidData, "no instruction of {taken} bytes that waits")
            };
            self.put(bytes)?;
            let Some(rest) = left.checked_sub(taken) else {
                bail!(InvalidData, "a gap shorter than what fills it")
            };
            left = rest;
        }
        self.close(at, Kind::Seated, None)?;
        Ok(())
    }

    /// Pushes the frame a body is entered with.
    pub fn prologue(&mut self) -> Result<u32> {
        let at = self.here();
        self.put(&[0x50 | (FRAME & 7)])?;
        self.close(at, Kind::Prologue, None)
    }

    /// Pops the frame a body stands in.
    pub fn epilogue(&mut self) -> Result<u32> {
        let at = self.here();
        self.put(&[0x58 | (FRAME & 7)])?;
        self.close(at, Kind::Epilogue, None)
    }

    /// Puts one host register on this host's own stack.
    ///
    /// The fourth bit of the register name rides in a REX prefix, exactly as
    /// it does for every other instruction here, so the whole file is
    /// reachable and not only the eight the one-byte form names.
    #[inline]
    pub fn preserve(&mut self, host: u8) -> Result<u32> {
        let at = self.here();
        self.rex(false, 0, 0, host)?;
        self.put(&[0x50 | (host & 7)])?;
        self.close(at, Kind::Preserved, None)
    }

    /// Takes one host register back off this host's own stack.
    #[inline]
    pub fn recover(&mut self, host: u8) -> Result<u32> {
        let at = self.here();
        self.rex(false, 0, 0, host)?;
        self.put(&[0x58 | (host & 7)])?;
        self.close(at, Kind::Recovered, None)
    }

    /// Adds two host registers into a third without touching either.
    ///
    /// The guest's addition names three registers and this host's `add` names
    /// two, one of which it overwrites, so a destination that is neither
    /// operand is reached by copying one operand into it and adding the
    /// other, and a destination that is the *right* operand needs a third
    /// instruction to hold that operand out of the way first. The address
    /// arithmetic this host does for addressing is the missing form: it reads
    /// a base and an index and writes somewhere else, in one instruction and
    /// with no copy.
    ///
    /// It is not the same instruction in one respect: it leaves the flags
    /// exactly as it found them, where `add` writes them. Every directive
    /// this machine emits that reads a flag writes the comparison that sets
    /// it first, so nothing here reads an addition's flags, and the caller
    /// that hands a step whose flags are read has to say so by not asking for
    /// this.
    ///
    /// A base whose low three bits name this host's frame register cannot be
    /// spelled with no displacement at all: that encoding means an absolute
    /// address and no base. Such a base is given a one-byte displacement of
    /// zero, which is one byte longer and the same address.
    #[inline]
    pub fn add_indexed(
        &mut self,
        into: u8,
        base: u8,
        index: u8,
        wide: bool,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(wide, into, index, base)?;
        self.put(&[0x8d])?;
        match base & 7 == FRAME & 7 {
            true => {
                self.modrm(0b01, into, 0b100)?;
                self.sib(0, index, base)?;
                self.put(&[0])?;
            }
            false => {
                self.modrm(0b00, into, 0b100)?;
                self.sib(0, index, base)?;
            }
        }
        self.close(at, Kind::Arithmetic, Some(guest))
    }

    /// Puts one host register a record holds throughout on this host's stack.
    ///
    /// The same bytes [`Self::preserve`] writes under a different name, so
    /// that a reader of the map can tell a record's own saving from the two
    /// registers an entry is surrounded by, and so that [`Self::step_at`]
    /// can refuse to answer with one.
    #[inline]
    pub fn save(&mut self, host: u8) -> Result<u32> {
        let at = self.here();
        self.rex(false, 0, 0, host)?;
        self.put(&[0x50 | (host & 7)])?;
        self.close(at, Kind::Saved, None)
    }

    /// Takes one host register a record holds throughout back off the stack.
    #[inline]
    pub fn restore(&mut self, host: u8) -> Result<u32> {
        let at = self.here();
        self.rex(false, 0, 0, host)?;
        self.put(&[0x58 | (host & 7)])?;
        self.close(at, Kind::Restored, None)
    }

    /// Fetches one guest register out of the file.
    #[inline]
    pub fn file_load(&mut self, host: u8, guest: u8) -> Result<u32> {
        let at = self.here();
        self.rex(true, host, 0, FILE)?;
        self.put(&[0x8b])?;
        self.based(host, FILE, i32::from(guest) * i32::from(WORD_BYTES))?;
        self.close(at, Kind::FileLoad, Some(guest))
    }

    /// Writes one guest register back into the file.
    #[inline]
    pub fn file_store(&mut self, host: u8, guest: u8) -> Result<u32> {
        let at = self.here();
        self.rex(true, host, 0, FILE)?;
        self.put(&[0x89])?;
        self.based(host, FILE, i32::from(guest) * i32::from(WORD_BYTES))?;
        self.close(at, Kind::FileStore, Some(guest))
    }

    /// Fetches one slot of the file into the scratch register.
    #[inline]
    pub fn scratch_load(&mut self, slot: u32) -> Result<u32> {
        let Some(displacement) = slot
            .try_to_i32()
            .and_then(|slot| slot.checked_mul(i32::from(WORD_BYTES)))
        else {
            bail!(InvalidInput, "a file slot no displacement reaches")
        };
        let Some(names) = slot.try_to_u8() else {
            bail!(InvalidInput, "a file slot no entry can name")
        };
        let at = self.here();
        self.rex(true, SCRATCH, 0, FILE)?;
        self.put(&[0x8b])?;
        self.based(SCRATCH, FILE, displacement)?;
        self.close(at, Kind::FileLoad, Some(names))
    }

    /// Reads the guest linear memory at one register plus one offset.
    pub fn memory_load(
        &mut self,
        host: u8,
        base: u8,
        displacement: i32,
        width: Width,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        match (width.bytes, width.signed) {
            (8, _) => {
                self.rex(true, host, base, MEMORY)?;
                self.put(&[0x8b])?;
            }
            (4, false) => {
                self.rex(false, host, base, MEMORY)?;
                self.put(&[0x8b])?;
            }
            (4, true) => {
                self.rex(true, host, base, MEMORY)?;
                self.put(&[0x63])?;
            }
            (2, signed) => {
                self.rex(true, host, base, MEMORY)?;
                self.put(&[0x0f, if signed { 0xbf } else { 0xb7 }])?;
            }
            (_, signed) => {
                self.rex(true, host, base, MEMORY)?;
                self.put(&[0x0f, if signed { 0xbe } else { 0xb6 }])?;
            }
        }
        self.indexed(host, MEMORY, base, displacement)?;
        self.close(at, Kind::MemoryLoad, Some(guest))
    }

    /// Writes the guest linear memory at one register plus one offset.
    pub fn memory_store(
        &mut self,
        host: u8,
        base: u8,
        displacement: i32,
        width: Width,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        match width.bytes {
            8 => {
                self.rex(true, host, base, MEMORY)?;
                self.put(&[0x89])?;
            }
            4 => {
                self.rex(false, host, base, MEMORY)?;
                self.put(&[0x89])?;
            }
            2 => {
                self.put(&[0x66])?;
                self.rex(false, host, base, MEMORY)?;
                self.put(&[0x89])?;
            }
            _ => {
                self.rex(false, host, base, MEMORY)?;
                self.put(&[0x88])?;
            }
        }
        self.indexed(host, MEMORY, base, displacement)?;
        self.close(at, Kind::MemoryStore, Some(guest))
    }

    /// Places one constant in a register.
    pub fn constant(&mut self, host: u8, value: i64, guest: u8) -> Result<u32> {
        let at = self.here();
        self.place_constant(host, value)?;
        self.close(at, Kind::Constant, Some(guest))
    }

    /// Writes the bytes one constant becomes, and names no instruction.
    ///
    /// The encoding alone, so the two callers differ in what the map entry
    /// says and in nothing else. A constant that lands in a guest register
    /// names it; one that lands in the scratch register names nothing.
    fn place_constant(&mut self, host: u8, value: i64) -> Result<()> {
        if let Ok(narrow) = i32::try_from(value) {
            self.rex(true, 0, 0, host)?;
            self.put(&[0xc7])?;
            self.modrm(0b11, 0, host)?;
            self.immediate32(narrow)
        } else {
            self.rex(true, 0, 0, host)?;
            self.put(&[0xb8 | (host & 7)])?;
            self.put(&value.to_le_bytes())
        }
    }

    /// Places one constant in the scratch register.
    ///
    /// The scratch register sits outside [`HELD`], so it holds nothing a
    /// guest named and taking it costs the cache nothing. That is also why
    /// the entry names no guest register: what this writes belongs to the
    /// instruction that reads it next and to no register of the file.
    ///
    /// What reaches for it is a comparison against a constant no immediate
    /// field holds. A `cmp` carries a signed word, and an unsigned branch
    /// against a value above two thousand million has no such word, so the
    /// value is placed here and the comparison reads two registers.
    #[inline]
    pub fn scratch_constant(&mut self, value: i64) -> Result<u32> {
        let at = self.here();
        self.place_constant(SCRATCH, value)?;
        self.close(at, Kind::Constant, None)
    }

    /// Places one status in the register a body answers through.
    #[inline]
    pub fn status(&mut self, value: u32) -> Result<u32> {
        let at = self.here();
        self.put(&[0xb8 | (SCRATCH & 7)])?;
        self.put(&value.to_le_bytes())?;
        self.close(at, Kind::Constant, None)
    }

    /// Copies one register into another.
    #[inline]
    pub fn copy(
        &mut self,
        destination: u8,
        source: u8,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(true, source, 0, destination)?;
        self.put(&[0x89])?;
        self.modrm(0b11, source, destination)?;
        self.close(at, Kind::Move, Some(guest))
    }

    /// Copies the frame pointer into one register.
    #[inline]
    pub fn read_frame(&mut self, destination: u8, guest: u8) -> Result<u32> {
        self.copy(destination, FRAME, guest)
    }

    /// Stands the guest frame pointer up out of the guest stack pointer.
    ///
    /// The frame register holds a **guest** address, not a host one. PolyASM's
    /// frame is a window in the guest's own linear memory and its stack
    /// pointer is a register of the guest file, so what a body reads back
    /// through `XmovFp` has to be an address the guest can store through. The
    /// host frame register is only where that value is kept while the body
    /// runs, which is why the prologue merely preserves it for the caller.
    #[inline]
    pub fn stand_frame(&mut self, stack: u8) -> Result<u32> {
        self.copy(FRAME, stack, GUEST_STACK_POINTER)
    }

    /// Copies the low half of one register into another, zero-extending.
    #[inline]
    pub fn extend(
        &mut self,
        destination: u8,
        source: u8,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(false, source, 0, destination)?;
        self.put(&[0x89])?;
        self.modrm(0b11, source, destination)?;
        self.close(at, Kind::Move, Some(guest))
    }

    /// Copies a narrow half of one register into another, widening it.
    ///
    /// `bytes` names how many low bytes of the source carry the value and
    /// `signed` whether the bits above them are the sign repeated or zero. The
    /// wide prefix is always written, which is what makes a byte operand name
    /// the low byte of every register rather than the high byte of one of the
    /// first four, the legacy encoding a missing prefix would select.
    pub fn widen(
        &mut self,
        destination: u8,
        source: u8,
        bytes: u8,
        signed: bool,
        guest: u8,
    ) -> Result<u32> {
        let tail: &[u8] = match (bytes, signed) {
            (1, false) => &[0x0f, 0xb6],
            (2, false) => &[0x0f, 0xb7],
            (1, true) => &[0x0f, 0xbe],
            (2, true) => &[0x0f, 0xbf],
            (4, true) => &[0x63],
            _ => bail!(Unsupported, "this machine widens no such half"),
        };
        let at = self.here();
        self.rex(true, destination, 0, source)?;
        self.put(tail)?;
        self.modrm(0b11, destination, source)?;
        self.close(at, Kind::Move, Some(guest))
    }

    /// Rewrites one register in place, by a group-three extension digit.
    ///
    /// The digit is the `/digit` of the one-operand encoding: two complements
    /// every bit, three negates. `wide` selects the sixty-four-bit form; the
    /// thirty-two-bit one clears the upper half, which is the narrower
    /// opcode's own definition and what a thirty-two-bit guest step means.
    pub fn rewrite(
        &mut self,
        extension: u8,
        host: u8,
        wide: bool,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(wide, 0, 0, host)?;
        self.put(&[0xf7])?;
        self.modrm(0b11, extension, host)?;
        self.close(at, Kind::Arithmetic, Some(guest))
    }

    /// Reverses the byte order of one register in place.
    pub fn reverse_bytes(
        &mut self,
        host: u8,
        wide: bool,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(wide, 0, 0, host)?;
        self.put(&[0x0f, 0xc8 | (host & 7)])?;
        self.close(at, Kind::Arithmetic, Some(guest))
    }

    /// Multiplies one register into another, keeping the low half.
    ///
    /// The destination is the register field and the source the register-or-
    /// memory field, which is the opposite of every group-one form above: the
    /// two-operand multiply has no `/digit`, so its destination rides where a
    /// digit would otherwise sit.
    pub fn multiply(
        &mut self,
        destination: u8,
        source: u8,
        wide: bool,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(wide, destination, 0, source)?;
        self.put(&[0x0f, 0xaf])?;
        self.modrm(0b11, destination, source)?;
        self.close(at, Kind::Arithmetic, Some(guest))
    }

    /// Multiplies one register by a constant into another.
    ///
    /// Three operands in one instruction, so the source is never copied first
    /// and a destination that names the source's own register is harmless.
    pub fn multiply_constant(
        &mut self,
        destination: u8,
        source: u8,
        value: i32,
        wide: bool,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(wide, destination, 0, source)?;
        self.put(&[0x69])?;
        self.modrm(0b11, destination, source)?;
        self.immediate32(value)?;
        self.close(at, Kind::Arithmetic, Some(guest))
    }

    /// Shifts one register in place by a constant, by a group-two extension
    /// digit.
    ///
    /// The count is one byte in the instruction and the silicon masks it to the
    /// width it shifts (thirty-one narrow, sixty-three wide), so a count the
    /// guest wrote wider than its own width means what it means on the guest's
    /// own machine and is not corrected here.
    pub fn shift_constant(
        &mut self,
        extension: u8,
        host: u8,
        amount: u8,
        wide: bool,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(wide, 0, 0, host)?;
        self.put(&[0xc1])?;
        self.modrm(0b11, extension, host)?;
        self.put(&[amount])?;
        self.close(at, Kind::Arithmetic, Some(guest))
    }

    /// Adds one register into another.
    #[inline]
    pub fn add(
        &mut self,
        destination: u8,
        source: u8,
        wide: bool,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(wide, source, 0, destination)?;
        self.put(&[0x01])?;
        self.modrm(0b11, source, destination)?;
        self.close(at, Kind::Arithmetic, Some(guest))
    }

    /// Subtracts one register from another.
    #[inline]
    pub fn subtract(
        &mut self,
        destination: u8,
        source: u8,
        wide: bool,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(wide, source, 0, destination)?;
        self.put(&[0x29])?;
        self.modrm(0b11, source, destination)?;
        self.close(at, Kind::Arithmetic, Some(guest))
    }

    /// Combines one register into another bitwise.
    #[inline]
    pub fn bitwise(
        &mut self,
        opcode: u8,
        destination: u8,
        source: u8,
        wide: bool,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(wide, source, 0, destination)?;
        self.put(&[opcode])?;
        self.modrm(0b11, source, destination)?;
        self.close(at, Kind::Arithmetic, Some(guest))
    }

    /// Combines one constant into a register, by its opcode extension.
    ///
    /// The extension is the `/digit` of the group-one encoding: zero adds,
    /// one ors, four ands, five subtracts, six exclusive-ors.
    pub fn combine_constant(
        &mut self,
        extension: u8,
        host: u8,
        value: i32,
        wide: bool,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(wide, 0, 0, host)?;
        self.put(&[0x81])?;
        self.modrm(0b11, extension, host)?;
        self.immediate32(value)?;
        self.close(at, Kind::Arithmetic, Some(guest))
    }

    /// Adds one constant into a register.
    pub fn add_constant(
        &mut self,
        host: u8,
        value: i32,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(true, 0, 0, host)?;
        self.put(&[0x81])?;
        self.modrm(0b11, 0, host)?;
        self.immediate32(value)?;
        self.close(at, Kind::Arithmetic, Some(guest))
    }

    /// Writes the mandatory prefix a scalar floating instruction carries.
    ///
    /// `0xf3` names single precision and `0xf2` double, and both sit ahead of
    /// any REX prefix, and never after it, an order the encoding fixes and a
    /// reader cannot infer from the operand widths.
    #[inline]
    fn scalar(&mut self, wide: bool) -> Result<()> {
        self.put(&[if wide { 0xf2 } else { 0xf3 }])
    }

    /// Writes the mandatory prefix a packed integer instruction carries.
    ///
    /// `0x66`, and it is not optional the way an operand-size prefix usually
    /// is: the same opcode bytes without it name the MMX form, which touches
    /// eight bytes of a sixteen-byte vector.
    #[inline]
    fn packed(&mut self) -> Result<()> {
        self.put(&[0x66])
    }

    /// Writes the prefix that holds the bus for the instruction after it.
    ///
    /// `0xf0`, and it sits ahead of the operand-size prefix and the REX
    /// prefix both, which is the order the encoding fixes.
    #[inline]
    fn locked(&mut self) -> Result<()> {
        self.put(&[0xf0])
    }

    /// Reads and writes the guest linear memory at one register plus one
    /// offset, indivisibly.
    ///
    /// The address is formed exactly as [`Self::memory_load`] forms one, so an
    /// atomic and a plain access of the same base and displacement reach the
    /// same byte. `bytes` names the width, and it selects an opcode rather
    /// than a prefix at one byte: the narrow form is its own opcode and no
    /// prefix turns the wide one into it.
    ///
    /// No REX prefix is forced for the one-byte form. It would be needed to
    /// name the low byte of a register the legacy encoding numbers as the high
    /// byte of another, which is registers four through seven, and the only
    /// host registers reaching here are [`SCRATCH`] and [`HELD`], none of
    /// which is one of those four.
    pub fn indivisible(
        &mut self,
        operation: Indivisible,
        host: u8,
        base: u8,
        displacement: i32,
        bytes: u8,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        if operation.locks() {
            self.locked()?;
        }
        match bytes {
            1 | 4 => {}
            2 => self.packed()?,
            8 => {}
            _ => bail!(
                Unsupported,
                "this machine spells no indivisible access {bytes} bytes wide"
            ),
        }
        self.rex(bytes == 8, host, base, MEMORY)?;
        self.put(operation.tail(bytes == 1))?;
        self.indexed(host, MEMORY, base, displacement)?;
        self.close(at, Kind::MemoryAtomic, Some(guest))
    }

    /// Adds one register into another with the carry the last sum left.
    ///
    /// The pair of this and [`Self::add`] is how a sum twice as wide as a
    /// register is spelled, and nothing that writes a flag may stand between
    /// them. Every move this assembler writes leaves the flags alone, which is
    /// what lets the two halves be fetched before the low sum and stored after
    /// the high one.
    #[inline]
    pub fn add_carrying(
        &mut self,
        destination: u8,
        source: u8,
        wide: bool,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(wide, source, 0, destination)?;
        self.put(&[0x11])?;
        self.modrm(0b11, source, destination)?;
        self.close(at, Kind::Arithmetic, Some(guest))
    }

    /// Subtracts one register from another with the borrow the last
    /// difference left, which is [`Self::add_carrying`]'s opposite and
    /// carries the same rule about what may stand between the two halves.
    #[inline]
    pub fn subtract_borrowing(
        &mut self,
        destination: u8,
        source: u8,
        wide: bool,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(wide, source, 0, destination)?;
        self.put(&[0x19])?;
        self.modrm(0b11, source, destination)?;
        self.close(at, Kind::Arithmetic, Some(guest))
    }

    /// Finishes every write this thread began before any it begins after.
    ///
    /// `mfence`, which is what the format's fence means on silicon whose
    /// loads and stores are ordered against each other: the one
    /// reordering this hardware performs is a store followed by a load, and
    /// this is the instruction that stops it.
    pub fn fence(&mut self) -> Result<u32> {
        let at = self.here();
        self.put(&[0x0f, 0xae, 0xf0])?;
        self.close(at, Kind::Arithmetic, None)
    }

    /// Copies a whole range of guest memory, in one instruction and no loop.
    ///
    /// `rep movsb`. It names none of its operands: the range's length is read
    /// out of [`RUN_COUNT`], the range is read through [`RUN_SOURCE`] and
    /// written through [`RUN_DESTINATION`], and all three are moved by the
    /// instruction itself. That is why this takes no arguments, and why the
    /// caller's whole job is to have put the three addresses where the
    /// encoding says they are.
    ///
    /// No operand-size prefix and no REX: the unit is the byte, and the count
    /// and the two pointers are already the full width of a register in this
    /// mode. A count of zero copies nothing, which is what a guest asking for
    /// an empty copy means, so nothing here tests for it.
    #[inline]
    pub fn copy_bytes(&mut self) -> Result<u32> {
        let at = self.here();
        self.put(&[0xf3, 0xa4])?;
        self.close(at, Kind::MemoryRun, None)
    }

    /// Fills a whole range of guest memory, in one instruction and no loop.
    ///
    /// `rep stosb`, the pair to [`Self::copy_bytes`] with the load replaced by
    /// the low byte of [`RUN_VALUE`]. It reads no source pointer at all,
    /// which is why a fill leaves [`RUN_SOURCE`] alone and pays nothing to
    /// carry the base of guest memory across itself.
    #[inline]
    pub fn fill_bytes(&mut self) -> Result<u32> {
        let at = self.here();
        self.put(&[0xf3, 0xaa])?;
        self.close(at, Kind::MemoryRun, None)
    }

    /// Compares two whole ranges of guest memory, in one instruction and no
    /// loop.
    ///
    /// `repe cmpsb`. It reads through [`RUN_SOURCE`] and [`RUN_DESTINATION`]
    /// and counts down [`RUN_COUNT`] exactly as [`Self::copy_bytes`] does,
    /// and stops early at the first pair that differs, which is the whole
    /// reason it exists: the flags it leaves are the comparison of that pair,
    /// in the direction `RUN_SOURCE` minus `RUN_DESTINATION`.
    ///
    /// It answers nothing by itself. A caller wanting the number the guest
    /// asked for reads those flags twice, once each way, which is what
    /// [`Self::set`] is for; leaving that here would fix the answer's width
    /// and its register in the encoder, and both belong to the caller.
    ///
    /// A count of zero compares nothing and leaves the equal flags standing,
    /// which is the answer a guest comparing two empty ranges asked for, so
    /// nothing here tests for it.
    #[inline]
    pub fn compare_bytes(&mut self) -> Result<u32> {
        let at = self.here();
        self.put(&[0xf3, 0xa6])?;
        self.close(at, Kind::MemoryRun, None)
    }

    /// Makes the counted run after this one walk its range from the top down.
    ///
    /// `std`. Overlapping ranges are the whole reason it exists: a move whose
    /// destination is above its source has to write the last byte first, or
    /// the bytes it has yet to read are the bytes it has already written.
    ///
    /// It must be paired with [`Self::ascending`] on every path that leaves
    /// the step, because this host's calling convention says the flag is clear
    /// at every call and every return, and a body that left it set would hand
    /// a backwards copy to code that never asked for one.
    #[inline]
    pub fn descending(&mut self) -> Result<u32> {
        let at = self.here();
        self.put(&[0xfd])?;
        self.close(at, Kind::Direction, None)
    }

    /// Makes the counted run after this one walk its range from the bottom up,
    /// which is also the state every entry and every exit is made in.
    ///
    /// `cld`.
    #[inline]
    pub fn ascending(&mut self) -> Result<u32> {
        let at = self.here();
        self.put(&[0xfc])?;
        self.close(at, Kind::Direction, None)
    }

    /// Gathers the high bit of every byte lane into a general register.
    ///
    /// The one step that reads the vector file and writes the integer one, so
    /// it takes a host register from each. The `0x66` prefix is required for
    /// the same reason every packed instruction needs it: without it the
    /// opcode names the MMX form and answers eight lanes.
    pub fn vector_bitmask(
        &mut self,
        destination: u8,
        source: u8,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.packed()?;
        self.rex(false, destination, 0, source)?;
        self.put(&[0x0f, 0xd7])?;
        self.modrm(0b11, destination, source)?;
        self.close(at, Kind::Arithmetic, Some(guest))
    }

    /// Moves the whole of one general register into the low half of a vector
    /// one, clearing the half above it.
    ///
    /// The first of the two steps a whole-vector constant is placed by. This
    /// silicon materialises an immediate into a general register and nowhere
    /// else, and a body reaches no constant pool, so a vector constant is two
    /// words moved across rather than one load.
    pub fn vector_from_bits(
        &mut self,
        vector: u8,
        host: u8,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.packed()?;
        self.rex(true, vector, 0, host)?;
        self.put(&[0x0f, 0x6e])?;
        self.modrm(0b11, vector, host)?;
        self.close(at, Kind::Move, Some(guest))
    }

    /// Writes the whole of one general register over the high half of a
    /// vector one, leaving the low half as it found it.
    ///
    /// The second of the two steps. The lane written is always the high one:
    /// the low half is what [`Self::vector_from_bits`] wrote, and writing it
    /// again here would undo that. It is [`Self::vector_lane_write`] at the
    /// word pair's own width and not a second spelling of it, because two
    /// spellings of one instruction are two things that can part.
    pub fn vector_high_from_bits(
        &mut self,
        vector: u8,
        host: u8,
        guest: u8,
    ) -> Result<u32> {
        self.vector_lane_write(vector, host, 1, WORD_BYTES, guest)
    }

    /// Reads one lane of a vector host register into a general one.
    ///
    /// `pextrb`, `pextrw`, `pextrd` and `pextrq`, told apart by how many
    /// bytes one lane carries and by nothing else. The four share one
    /// encoding shape, and which of them a row names is
    /// [`::polyasm_format::packed::Lane`]'s answer rather than anything read
    /// off the opcode's spelling.
    ///
    /// Every one of the four fills the register above the lane with zeroes,
    /// which is what the registry declares for all four rows that reach here:
    /// the narrow two say so outright and the wide two land a lane that fills
    /// the width the row is spelled at. A register destination is written as
    /// a whole doubleword or quadword, so a lane narrower than that arrives
    /// with nothing of the register's former contents above it.
    pub fn vector_lane_read(
        &mut self,
        destination: u8,
        vector: u8,
        lane: u8,
        bytes: u8,
        guest: u8,
    ) -> Result<u32> {
        let (wide, tail) = match bytes {
            1 => (false, [0x0f, 0x3a, 0x14]),
            2 => (false, [0x0f, 0x3a, 0x15]),
            4 => (false, [0x0f, 0x3a, 0x16]),
            8 => (true, [0x0f, 0x3a, 0x16]),
            other => bail!(
                Unsupported,
                "this machine reads no lane {other} bytes wide"
            ),
        };
        let at = self.here();
        self.packed()?;
        self.rex(wide, vector, 0, destination)?;
        self.put(&tail)?;
        self.modrm(0b11, vector, destination)?;
        self.put(&[lane])?;
        self.close(at, Kind::Move, Some(guest))
    }

    /// Writes one general register over one lane of a vector one.
    ///
    /// `pinsrb`, `pinsrw`, `pinsrd` and `pinsrq`, the writing half of
    /// [`Self::vector_lane_read`] and told apart the same way. The half-word
    /// form carries a two-byte opcode where the other three carry three, so
    /// the tail is a slice rather than a fixed array: it is one instruction
    /// of this silicon whose encoding predates the rest of the family, and
    /// padding it to the others' length would name a different instruction.
    ///
    /// Every lane of the register but the one named is left as it was found,
    /// which is the whole of what an insertion means and the reason this is
    /// one instruction rather than a read, a mask and a disjunction.
    pub fn vector_lane_write(
        &mut self,
        vector: u8,
        host: u8,
        lane: u8,
        bytes: u8,
        guest: u8,
    ) -> Result<u32> {
        let (wide, tail): (bool, &[u8]) = match bytes {
            1 => (false, &[0x0f, 0x3a, 0x20]),
            2 => (false, &[0x0f, 0xc4]),
            4 => (false, &[0x0f, 0x3a, 0x22]),
            8 => (true, &[0x0f, 0x3a, 0x22]),
            other => bail!(
                Unsupported,
                "this machine writes no lane {other} bytes wide"
            ),
        };
        let at = self.here();
        self.packed()?;
        self.rex(wide, vector, 0, host)?;
        self.put(tail)?;
        self.modrm(0b11, vector, host)?;
        self.put(&[lane])?;
        self.close(at, Kind::Move, Some(guest))
    }

    /// Combines two whole vectors, writing the answer over the first.
    pub fn vector_arithmetic(
        &mut self,
        operation: Packed,
        destination: u8,
        source: u8,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.packed()?;
        self.rex(false, destination, 0, source)?;
        self.put(operation.tail())?;
        self.modrm(0b11, destination, source)?;
        self.close(at, Kind::Arithmetic, Some(guest))
    }

    /// Fetches one floating guest register out of its bank.
    pub fn float_file_load(
        &mut self,
        float: u8,
        guest: u8,
        wide: bool,
    ) -> Result<u32> {
        let at = self.here();
        self.scalar(wide)?;
        self.rex(false, float, 0, FILE)?;
        self.put(&[0x0f, 0x10])?;
        self.based(
            float,
            FILE,
            FLOATING_BANK_OFFSET + i32::from(guest) * i32::from(WORD_BYTES),
        )?;
        self.close(at, Kind::FileLoad, Some(guest))
    }

    /// Writes one floating guest register back into its bank.
    ///
    /// A single-precision store instruction reaches the low half of the slot
    /// alone and leaves the half above it as it is found, so a narrow write is
    /// followed by [`Assembler::float_file_empty_above`] and the pair of them
    /// define the whole slot.
    /// [`::polyasm_format::width::Width::answered`] is what asks for that: a
    /// row defines every bit of the register it writes, in every bank, and an
    /// answer narrower than the register is filled with zeroes above itself.
    ///
    /// The fill stands here rather than at each caller because every caller
    /// wanted it. A judge running this machine and the interpreter over all
    /// fifty-five rows of the floating bank found thirteen of them leaving
    /// this file's own poison above a single-precision answer — every narrow
    /// row this machine spells but `FSelect32`, which had been corrected one
    /// row at a time. One row at a time is what put the other thirteen out of
    /// reach of the correction.
    ///
    /// The two instructions are two entries in the map and not one, so a
    /// reader walking the map still finds one instruction per entry.
    pub fn float_file_store(
        &mut self,
        float: u8,
        guest: u8,
        wide: bool,
    ) -> Result<u32> {
        let at = self.here();
        self.scalar(wide)?;
        self.rex(false, float, 0, FILE)?;
        self.put(&[0x0f, 0x11])?;
        self.based(
            float,
            FILE,
            FLOATING_BANK_OFFSET + i32::from(guest) * i32::from(WORD_BYTES),
        )?;
        let entry = self.close(at, Kind::FileStore, Some(guest))?;
        if !wide {
            self.float_file_empty_above(guest)?;
        }
        Ok(entry)
    }

    /// Empties the part of one floating guest register's slot that sits above
    /// a single-precision answer.
    ///
    /// A doubleword immediate straight to memory, so no host register is taken
    /// and the integer cache neither spills nor refreshes for it. The
    /// alternative was to hold the answer's own register empty above the value
    /// before every narrow instruction, which this silicon does not promise:
    /// a scalar single-precision arithmetic instruction writes the low
    /// doubleword of the register it names and leaves the rest of it as it
    /// found it, so what stands above the answer is whatever the last step to
    /// touch that register left, and no one place could say what that was.
    ///
    /// The displacement is the slot's own plus the bytes a narrow answer
    /// occupies, which is half a slot: the bank keeps one word per floating
    /// register and single precision fills half of one.
    pub fn float_file_empty_above(&mut self, guest: u8) -> Result<u32> {
        let word = i32::from(WORD_BYTES);
        let Some(kept) = word.checked_div(2) else {
            bail!(InvalidInput, "a floating slot of no bytes at all")
        };
        let Some(above) = word.checked_sub(kept) else {
            bail!(InvalidInput, "a narrow answer wider than the slot holding it")
        };
        let reached = i32::try_from(::core::mem::size_of::<i32>())
            .unwrap_or_default();
        if above != reached {
            bail!(
                Unsupported,
                "the half above a narrow floating answer is {above} bytes and \
                 an immediate move reaches {reached}"
            )
        }
        let at = self.here();
        self.rex(false, 0, 0, FILE)?;
        self.put(&[0xc7])?;
        self.based(
            0,
            FILE,
            FLOATING_BANK_OFFSET
                + i32::from(guest) * word
                + kept,
        )?;
        self.immediate32(0)?;
        self.close(at, Kind::FileStore, Some(guest))
    }

    /// Answers where one vector guest register sits in its bank.
    ///
    /// A vector slot is [`VECTOR_BYTES`] wide and a scalar slot is
    /// [`WORD_BYTES`] wide, so the stride here is the vector's own and not the
    /// word's. Reading the word stride would have laid the bank out at half
    /// its width and overlapped every register with the next.
    fn vector_slot(guest: u8) -> Result<i32> {
        let Some(offset) = i32::from(guest)
            .checked_mul(i32::from(VECTOR_BYTES))
            .and_then(|stride| VECTOR_BANK_OFFSET.checked_add(stride))
        else {
            bail!(InvalidInput, "a vector slot no displacement reaches")
        };
        Ok(offset)
    }

    /// Fetches one vector guest register out of its bank.
    ///
    /// `movups` and not `movaps`, because nothing aligns the bank to sixteen
    /// on the guest's behalf: the file is one allocation whose alignment is
    /// the caller's, and an aligned move faults where an unaligned one
    /// answers. The cost is a property of the silicon and not of the format.
    pub fn vector_file_load(&mut self, vector: u8, guest: u8) -> Result<u32> {
        let at = self.here();
        self.rex(false, vector, 0, FILE)?;
        self.put(&[0x0f, 0x10])?;
        let slot = Self::vector_slot(guest)?;
        self.based(vector, FILE, slot)?;
        self.close(at, Kind::FileLoad, Some(guest))
    }

    /// Writes one vector guest register back into its bank.
    pub fn vector_file_store(&mut self, vector: u8, guest: u8) -> Result<u32> {
        let at = self.here();
        self.rex(false, vector, 0, FILE)?;
        self.put(&[0x0f, 0x11])?;
        let slot = Self::vector_slot(guest)?;
        self.based(vector, FILE, slot)?;
        self.close(at, Kind::FileStore, Some(guest))
    }

    /// Reads the guest linear memory into a vector host register.
    pub fn vector_memory_load(
        &mut self,
        vector: u8,
        base: u8,
        displacement: i32,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(false, vector, base, MEMORY)?;
        self.put(&[0x0f, 0x10])?;
        self.indexed(vector, MEMORY, base, displacement)?;
        self.close(at, Kind::MemoryLoad, Some(guest))
    }

    /// Writes a vector host register into the guest linear memory.
    pub fn vector_memory_store(
        &mut self,
        vector: u8,
        base: u8,
        displacement: i32,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(false, vector, base, MEMORY)?;
        self.put(&[0x0f, 0x11])?;
        self.indexed(vector, MEMORY, base, displacement)?;
        self.close(at, Kind::MemoryStore, Some(guest))
    }

    /// Reads the guest linear memory into a floating host register.
    pub fn float_memory_load(
        &mut self,
        float: u8,
        base: u8,
        displacement: i32,
        wide: bool,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.scalar(wide)?;
        self.rex(false, float, base, MEMORY)?;
        self.put(&[0x0f, 0x10])?;
        self.indexed(float, MEMORY, base, displacement)?;
        self.close(at, Kind::MemoryLoad, Some(guest))
    }

    /// Writes a floating host register into the guest linear memory.
    pub fn float_memory_store(
        &mut self,
        float: u8,
        base: u8,
        displacement: i32,
        wide: bool,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.scalar(wide)?;
        self.rex(false, float, base, MEMORY)?;
        self.put(&[0x0f, 0x11])?;
        self.indexed(float, MEMORY, base, displacement)?;
        self.close(at, Kind::MemoryStore, Some(guest))
    }

    /// Combines two floating host registers, by the opcode's second byte.
    ///
    /// The byte is the architecture's: eighty-eight adds, ninety-two subtracts,
    /// eighty-nine multiplies, ninety-four divides, eighty-one takes a square
    /// root. Naming it here rather than one method per operation is what keeps
    /// the prefix rule (precision ahead of REX) written once.
    pub fn float_arithmetic(
        &mut self,
        tail: u8,
        destination: u8,
        source: u8,
        wide: bool,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.scalar(wide)?;
        self.rex(false, destination, 0, source)?;
        self.put(&[0x0f, tail])?;
        self.modrm(0b11, destination, source)?;
        self.close(at, Kind::Arithmetic, Some(guest))
    }

    /// Combines two floating host registers bitwise, by the opcode's second
    /// byte.
    ///
    /// Eighty-four ands, eighty-five ands the complement of the destination,
    /// eighty-six ors, eighty-seven exclusive-ors. These carry no precision
    /// prefix at single precision and a sixty-six at double, which is a
    /// different rule from the arithmetic above and why they are apart.
    pub fn float_bits(
        &mut self,
        tail: u8,
        destination: u8,
        source: u8,
        wide: bool,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        if wide {
            self.put(&[0x66])?;
        }
        self.rex(false, destination, 0, source)?;
        self.put(&[0x0f, tail])?;
        self.modrm(0b11, destination, source)?;
        self.close(at, Kind::Arithmetic, Some(guest))
    }

    /// Compares two floating host registers, setting the flags a set reads.
    ///
    /// The unordered form is used, so a comparison against a value that is not
    /// a number raises no exception and answers through the parity flag
    /// instead, which is what an equality has to read to tell "equal" from
    /// "neither".
    pub fn float_compare(
        &mut self,
        left: u8,
        right: u8,
        wide: bool,
    ) -> Result<u32> {
        let at = self.here();
        if wide {
            self.put(&[0x66])?;
        }
        self.rex(false, left, 0, right)?;
        self.put(&[0x0f, 0x2e])?;
        self.modrm(0b11, left, right)?;
        self.close(at, Kind::Compare, None)
    }

    /// Converts one floating host register between the two precisions.
    ///
    /// `wide` names the precision of the *source*, so a widening conversion
    /// carries the single-precision prefix and a narrowing one the double.
    pub fn float_reprecision(
        &mut self,
        destination: u8,
        source: u8,
        wide: bool,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.scalar(wide)?;
        self.rex(false, destination, 0, source)?;
        self.put(&[0x0f, 0x5a])?;
        self.modrm(0b11, destination, source)?;
        self.close(at, Kind::Move, Some(guest))
    }

    /// Rounds one floating host register by a rounding mode.
    ///
    /// The mode is the architecture's immediate: the low two bits name the
    /// direction and the third suppresses the inexact exception, which every
    /// caller here sets because PolyASM's rounding raises nothing.
    pub fn float_round(
        &mut self,
        destination: u8,
        source: u8,
        mode: u8,
        wide: bool,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.put(&[0x66])?;
        self.rex(false, destination, 0, source)?;
        self.put(&[0x0f, 0x3a, if wide { 0x0b } else { 0x0a }])?;
        self.modrm(0b11, destination, source)?;
        self.put(&[mode])?;
        self.close(at, Kind::Arithmetic, Some(guest))
    }

    /// Reads one integer host register into a floating one, as a number.
    ///
    /// `source_wide` names the integer's width and `wide` the precision the
    /// answer is written at, because the two are independent: a
    /// thirty-two-bit integer converts to either precision and so does a
    /// sixty-four-bit one.
    pub fn float_from_integer(
        &mut self,
        destination: u8,
        source: u8,
        source_wide: bool,
        wide: bool,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.scalar(wide)?;
        self.rex(source_wide, destination, 0, source)?;
        self.put(&[0x0f, 0x2a])?;
        self.modrm(0b11, destination, source)?;
        self.close(at, Kind::Move, Some(guest))
    }

    /// Reads one floating host register into an integer one, towards zero.
    ///
    /// The truncating form is the only one emitted, because PolyASM's
    /// integer-from-float conversions all round towards zero and the
    /// mode-following form would answer whatever the control word happened to
    /// hold.
    pub fn integer_from_float(
        &mut self,
        destination: u8,
        source: u8,
        destination_wide: bool,
        wide: bool,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.scalar(wide)?;
        self.rex(destination_wide, destination, 0, source)?;
        self.put(&[0x0f, 0x2c])?;
        self.modrm(0b11, destination, source)?;
        self.close(at, Kind::Move, Some(guest))
    }

    /// Moves the bits of one integer host register into a floating one.
    pub fn float_from_bits(
        &mut self,
        destination: u8,
        source: u8,
        wide: bool,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.put(&[0x66])?;
        self.rex(wide, destination, 0, source)?;
        self.put(&[0x0f, 0x6e])?;
        self.modrm(0b11, destination, source)?;
        self.close(at, Kind::Move, Some(guest))
    }

    /// Moves the bits of one floating host register into an integer one.
    pub fn bits_from_float(
        &mut self,
        destination: u8,
        source: u8,
        wide: bool,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.put(&[0x66])?;
        self.rex(wide, source, 0, destination)?;
        self.put(&[0x0f, 0x7e])?;
        self.modrm(0b11, source, destination)?;
        self.close(at, Kind::Move, Some(guest))
    }

    /// Compares two registers, at the width the step means.
    #[inline]
    pub fn compare(&mut self, left: u8, right: u8, wide: bool) -> Result<u32> {
        let at = self.here();
        self.rex(wide, right, 0, left)?;
        self.put(&[0x39])?;
        self.modrm(0b11, right, left)?;
        self.close(at, Kind::Compare, None)
    }

    /// Compares one register against one constant, at the width the step
    /// means.
    pub fn compare_constant(
        &mut self,
        left: u8,
        value: i32,
        wide: bool,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(wide, 0, 0, left)?;
        self.put(&[0x81])?;
        self.modrm(0b11, 7, left)?;
        self.immediate32(value)?;
        self.close(at, Kind::Compare, None)
    }

    /// Copies one register into another only when a condition holds.
    ///
    /// The conditional-move opcode sits sixty-four below the conditional jump
    /// of the same condition, which is why one table of tails serves both and
    /// neither is transcribed twice.
    pub fn conditional_move(
        &mut self,
        destination: u8,
        source: u8,
        condition: Condition,
        wide: bool,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(wide, destination, 0, source)?;
        self.put(&[0x0f, condition.tail() - 0x40])?;
        self.modrm(0b11, destination, source)?;
        self.close(at, Kind::Move, Some(guest))
    }

    /// Answers the position of one set bit of a register in another.
    ///
    /// `forward` scans from the low end and answers the lowest set bit;
    /// otherwise the scan runs from the high end. Neither writes the
    /// destination at all when the source is zero, which is the encoding's
    /// own rule and why every caller pairs this with a conditional move.
    pub fn scan(
        &mut self,
        destination: u8,
        source: u8,
        forward: bool,
        wide: bool,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(wide, destination, 0, source)?;
        self.put(&[0x0f, if forward { 0xbc } else { 0xbd }])?;
        self.modrm(0b11, destination, source)?;
        self.close(at, Kind::Arithmetic, Some(guest))
    }

    /// Counts the set bits of one register into another.
    pub fn count_ones(
        &mut self,
        destination: u8,
        source: u8,
        wide: bool,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.put(&[0xf3])?;
        self.rex(wide, destination, 0, source)?;
        self.put(&[0x0f, 0xb8])?;
        self.modrm(0b11, destination, source)?;
        self.close(at, Kind::Arithmetic, Some(guest))
    }

    /// Shifts one register in place by the count register, by a group-two
    /// extension digit.
    ///
    /// The count is read from the low byte of the first held register and
    /// nowhere else, which is the encoding's rule: every
    /// caller has to put the count there before this is reached.
    pub fn shift(
        &mut self,
        extension: u8,
        host: u8,
        wide: bool,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(wide, 0, 0, host)?;
        self.put(&[0xd3])?;
        self.modrm(0b11, extension, host)?;
        self.close(at, Kind::Arithmetic, Some(guest))
    }

    /// Fills the high half of the division pair with the sign of the low one.
    ///
    /// A signed division reads a doubled-width dividend, so the register above
    /// the accumulator has to carry the sign before the divide rather than
    /// whatever the previous step left there.
    pub fn widen_accumulator(&mut self, wide: bool) -> Result<u32> {
        let at = self.here();
        self.rex(wide, 0, 0, 0)?;
        self.put(&[0x99])?;
        self.close(at, Kind::Arithmetic, None)
    }

    /// Clears one register, which an unsigned division needs of the high half
    /// of its pair.
    pub fn zero(&mut self, host: u8, guest: u8) -> Result<u32> {
        let at = self.here();
        self.rex(false, host, 0, host)?;
        self.put(&[0x31])?;
        self.modrm(0b11, host, host)?;
        self.close(at, Kind::Constant, Some(guest))
    }

    /// Multiplies the accumulator by one four-byte register, unsigned, into
    /// the whole pair.
    ///
    /// Neither operand nor answer is named: the encoding reads the
    /// accumulator, writes the accumulator with the low half and the register
    /// above it with the high half, and the only thing this instruction says
    /// is which register the other operand is.
    #[inline]
    pub fn multiply_unsigned_doubleword(
        &mut self,
        pair: AccumulatorPair,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(false, 0, 0, pair.source)?;
        self.put(&[0xf7])?;
        self.modrm(0b11, 4, pair.source)?;
        self.close(at, Kind::Arithmetic, Some(pair.guest))
    }

    /// Multiplies the accumulator by one eight-byte register, unsigned, into
    /// the whole pair.
    #[inline]
    pub fn multiply_unsigned_quadword(
        &mut self,
        pair: AccumulatorPair,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(true, 0, 0, pair.source)?;
        self.put(&[0xf7])?;
        self.modrm(0b11, 4, pair.source)?;
        self.close(at, Kind::Arithmetic, Some(pair.guest))
    }

    /// Multiplies the accumulator by one four-byte register, signed, into the
    /// whole pair.
    #[inline]
    pub fn multiply_signed_doubleword(
        &mut self,
        pair: AccumulatorPair,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(false, 0, 0, pair.source)?;
        self.put(&[0xf7])?;
        self.modrm(0b11, 5, pair.source)?;
        self.close(at, Kind::Arithmetic, Some(pair.guest))
    }

    /// Multiplies the accumulator by one eight-byte register, signed, into the
    /// whole pair.
    #[inline]
    pub fn multiply_signed_quadword(
        &mut self,
        pair: AccumulatorPair,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(true, 0, 0, pair.source)?;
        self.put(&[0xf7])?;
        self.modrm(0b11, 5, pair.source)?;
        self.close(at, Kind::Arithmetic, Some(pair.guest))
    }

    /// Divides the accumulator pair by one four-byte register, unsigned.
    ///
    /// The quotient lands in the accumulator and the remainder in the register
    /// above it, both of which are the encoding's own and neither of which
    /// this names: the caller reads them back through the same two fixed
    /// registers it filled.
    #[inline]
    pub fn divide_unsigned_doubleword(
        &mut self,
        pair: AccumulatorPair,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(false, 0, 0, pair.source)?;
        self.put(&[0xf7])?;
        self.modrm(0b11, 6, pair.source)?;
        self.close(at, Kind::Arithmetic, Some(pair.guest))
    }

    /// Divides the accumulator pair by one eight-byte register, unsigned.
    #[inline]
    pub fn divide_unsigned_quadword(
        &mut self,
        pair: AccumulatorPair,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(true, 0, 0, pair.source)?;
        self.put(&[0xf7])?;
        self.modrm(0b11, 6, pair.source)?;
        self.close(at, Kind::Arithmetic, Some(pair.guest))
    }

    /// Divides the accumulator pair by one four-byte register, signed.
    #[inline]
    pub fn divide_signed_doubleword(
        &mut self,
        pair: AccumulatorPair,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(false, 0, 0, pair.source)?;
        self.put(&[0xf7])?;
        self.modrm(0b11, 7, pair.source)?;
        self.close(at, Kind::Arithmetic, Some(pair.guest))
    }

    /// Divides the accumulator pair by one eight-byte register, signed.
    #[inline]
    pub fn divide_signed_quadword(
        &mut self,
        pair: AccumulatorPair,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(true, 0, 0, pair.source)?;
        self.put(&[0xf7])?;
        self.modrm(0b11, 7, pair.source)?;
        self.close(at, Kind::Arithmetic, Some(pair.guest))
    }

    /// Compares one register against itself.
    #[inline]
    pub fn test(&mut self, host: u8) -> Result<u32> {
        let at = self.here();
        self.rex(true, host, 0, host)?;
        self.put(&[0x85])?;
        self.modrm(0b11, host, host)?;
        self.close(at, Kind::Compare, None)
    }

    /// Places one condition's answer in a register, as zero or one.
    pub fn set(
        &mut self,
        host: u8,
        condition: Condition,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(false, 0, 0, host)?;
        self.put(&[0x0f, condition.tail() + 0x10])?;
        self.modrm(0b11, 0, host)?;
        self.rex(true, host, 0, host)?;
        self.put(&[0x0f, 0xb6])?;
        self.modrm(0b11, host, host)?;
        self.close(at, Kind::Arithmetic, Some(guest))
    }

    /// Writes a branch with an unresolved distance.
    #[inline]
    pub fn branch(&mut self, condition: Condition) -> Result<u32> {
        let at = self.here();
        self.put(&[0x0f, condition.tail()])?;
        self.immediate32(0)?;
        self.close(at, Kind::Branch, None)
    }

    /// Writes an unconditional transfer with an unresolved distance.
    #[inline]
    pub fn jump(&mut self) -> Result<u32> {
        let at = self.here();
        self.put(&[0xe9])?;
        self.immediate32(0)?;
        self.close(at, Kind::Jump, None)
    }

    /// Writes an entry into another body with an unresolved distance.
    #[inline]
    pub fn call(&mut self) -> Result<u32> {
        let at = self.here();
        self.put(&[0xe8])?;
        self.immediate32(0)?;
        self.close(at, Kind::DirectCall, None)
    }

    /// Writes an entry through a register.
    #[inline]
    pub fn call_through(&mut self, host: u8, names: u8) -> Result<u32> {
        let at = self.here();
        self.rex(false, 0, 0, host)?;
        self.put(&[0xff])?;
        self.modrm(0b11, 2, host)?;
        self.close(at, Kind::IndirectCall, Some(names))
    }

    /// Writes the answer to a body's caller.
    #[inline]
    pub fn ret(&mut self) -> Result<u32> {
        let at = self.here();
        self.put(&[0xc3])?;
        self.close(at, Kind::Return, None)
    }

    /// Writes a refusal to go on.
    #[inline]
    pub fn trap(&mut self) -> Result<u32> {
        let at = self.here();
        self.put(&[0x0f, 0x0b])?;
        self.close(at, Kind::Trap, None)
    }
}
