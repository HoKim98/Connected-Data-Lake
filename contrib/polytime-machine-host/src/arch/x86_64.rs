//! How an instruction of this processor is spelled, and nothing that reads a
//! row.
//!
//! This module is the alphabet. Everything a body of [`crate::machine`] or
//! [`crate::native`] writes is written in the names below: a register is a
//! [`Register`] and never a number, an opcode is a [`Primary`] or an
//! [`Escaped`] and never a byte literal at the site, the operand byte is a
//! [`ModRm`] whose three fields are three named things, and the prefix that
//! carries the upper bit of each of them is a [`Rex`] whose four slots are
//! named for what they extend.
//!
//! # Why a number cannot be written down here apart from what it names
//!
//! [`Field`] is the three bits an operand byte carries a register in, and its
//! one slot is private to this module. Nothing outside can build one, so
//! nothing outside can name a register by writing a number; the only way to a
//! `Field` is [`Register::field`], [`Vector::field`] or one of the opcode
//! extensions, each of which was handed a name. That is what makes "no
//! hardcoded register numbers" a fact the compiler holds rather than a rule a
//! reader keeps.
//!
//! The numbering itself is stated exactly once, as the discriminants of
//! [`Register`], [`Vector`] and the extension enums, and both halves of a
//! register's name are read back out of that one statement rather than
//! written a second time.
//!
//! # Every function takes one named struct
//!
//! Two `Register` parameters side by side accept each other's value and the
//! compiler says nothing. So no function here has two parameters: each takes
//! one struct whose fields are the names, and a call that swapped two lines
//! is the same call. Nothing here carries a `bool` either — a flag is a
//! closed set of names, [`OperandSize`] or [`Extended`] or [`Presence`], so a
//! reader at the call knows which of the two it wrote.
//!
//! # What stays out
//!
//! Anything that reads a registry row. Which registers a row names, how wide
//! it reads its operands, where a body is placed: those mean the same thing
//! on every processor and belong above this module. A body that asks the
//! registry a question does not live here, and a body that writes a byte does
//! not live anywhere else.
//!
//! # The one emitter this module exposes
//!
//! [`emitter`] is where the second half of that sentence lands. The rows are
//! answered by bodies that write bytes, so they are written in this
//! architecture's own alphabet and nowhere else, and they stand under this
//! module for that reason alone. Everything they *read* — which step a jump
//! lands on, which registers a record was entered with, where a body was
//! placed — comes from [`crate::record`] and [`crate::native`], which a
//! second architecture inherits rather than restates.

mod emitter;
mod stub;

#[cfg(test)]
mod emission_tests;

pub(crate) type Emitter<'lent> = emitter::Emission<'lent>;
pub(crate) type Machine<'lent> = emitter::Emission<'lent>;

use ::core::{cmp::Ordering, mem};

use ::num_enum::{IntoPrimitive, TryFromPrimitive};
use ::polyasm_format::{
    bank::Bank, executable::REGISTER_SET_WIDTH,
    register::Register as GuestRegister,
};
use ::polytime_core::machine::{
    Asked, Forwarding, Home, Housing, Kept, Leaving, Overwritten, Owed,
    Reaching, Reader, Residence, Seated, Seating, Serving, Settled, Standing,
    Taking, Worth, kept, owed, taken,
};
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::{Primitive, SignedPrimitive},
    result::Result,
};

use crate::{
    file::Region,
    record::{Resolved, Transfer},
};

/// How many bits of a register's name one operand byte field carries.
///
/// Three, which is the operand byte's own field width. Both halves of a
/// register's name are read from this one number: the low three bits go in
/// the operand byte and everything above them goes in the prefix, so there is
/// no second number for the two to disagree about.
#[inline]
#[must_use]
pub(crate) const fn field_bits() -> u32 {
    3
}

/// The bits of a register's name one operand byte field carries.
///
/// Derived from [`field_bits`] and never written beside it, because a mask
/// written as its own number is the field width stated twice.
#[inline]
#[must_use]
pub(crate) const fn field_mask() -> u8 {
    (1 << field_bits()) - 1
}

/// How many registers of this processor's integer file a whole name reaches.
///
/// Derived from [`field_bits`] and the one bit the prefix carries above it,
/// and never written beside them, because a count written as its own number
/// is the numbering stated twice.
#[inline]
#[must_use]
pub(crate) const fn host_registers() -> usize {
    1usize << (field_bits() + 1)
}

/// How many bytes one machine word of this processor occupies.
///
/// Read off the type that is one, so the number is the language's own answer
/// and not a figure standing beside it.
#[inline]
#[must_use]
pub(crate) const fn word_bytes() -> usize {
    mem::size_of::<u64>()
}

/// How many bytes the narrow half of one machine word occupies.
///
/// The half a doubleword operand fills, named rather than written, because
/// the byte where a cell's upper half begins is that half's own width and a
/// site that wrote the figure would be stating the word's shape a second
/// time.
#[inline]
#[must_use]
pub(crate) const fn doubleword_bytes() -> usize {
    mem::size_of::<u32>()
}

/// How many bytes one vector register of this processor occupies.
#[inline]
#[must_use]
pub(crate) const fn vector_bytes() -> usize {
    mem::size_of::<u128>()
}

/// How many bytes of code this processor's front end fetches and keeps
/// decoded as one piece.
///
/// A record that begins part way into one of these shares that piece with the
/// tail of whatever was written before it, so what the front end can hold of
/// a record's opening becomes a fact about the record's neighbour rather than
/// about the record.
///
/// Four images say it, two spellings crossed with padding on and off, all
/// over one guest on a pinned core with three alternations each. Where the
/// two copying rows carry the base in a register the padded arm reads two
/// hundred ninety-five, two hundred ninety-four and two hundred eighty-one
/// nanoseconds against three hundred twenty-eight, three hundred twenty-nine
/// and three hundred thirty-one unpadded; where those rows fold it into a
/// scaled index byte the padded arm reads three hundred eighteen, three
/// hundred fifteen and three hundred twenty-two against three hundred
/// twenty-five, three hundred twenty-seven and three hundred twenty-seven.
/// The padding wins the first outright and the second by a hair, and loses
/// neither.
///
/// So a record is opened on one of these boundaries, and the number is stated
/// here once beside the processor's other widths rather than at the site that
/// pads to it.
#[inline]
#[must_use]
pub(crate) const fn fetch_window() -> usize {
    64
}

/// How many bytes a displacement inside an instruction occupies at its wide
/// spelling.
#[inline]
#[must_use]
pub(crate) const fn displacement_bytes() -> usize {
    mem::size_of::<i32>()
}

/// One general register of this processor's sixteen.
///
/// Named as the instruction set names them, because these are the
/// processor's and not this crate's: a reader holding a manual open reads
/// the same names here. What each one is *used for* is [`register_file`] and
/// its neighbours below, so a role that moves moves in one place and every
/// site that named the role follows.
///
/// The discriminant is the number the encoding gives the register, and it is
/// the only place that number appears. [`Self::field`] and [`Self::extended`]
/// are how a site reaches it, and neither hands back anything a site could
/// have written itself.
#[derive(
    Copy,
    Clone,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    IntoPrimitive,
    TryFromPrimitive,
)]
#[repr(u8)]
pub(crate) enum Register {
    /// The accumulator, which a division writes its quotient into.
    Rax = 0,
    /// The counter, which a variable shift reads its count out of.
    Rcx = 1,
    /// The data register, which a division writes its remainder into.
    Rdx = 2,
    /// Callee-saved.
    Rbx = 3,
    /// The stack pointer.
    Rsp = 4,
    /// The base pointer, callee-saved.
    Rbp = 5,
    /// The source index, which a repeated string operation reads through.
    Rsi = 6,
    /// The destination index, which a repeated string operation writes
    /// through.
    Rdi = 7,
    /// The eighth.
    R8 = 8,
    /// The ninth.
    R9 = 9,
    /// The tenth.
    R10 = 10,
    /// The eleventh.
    R11 = 11,
    /// The twelfth, callee-saved.
    R12 = 12,
    /// The thirteenth, callee-saved.
    R13 = 13,
    /// The fourteenth, callee-saved.
    R14 = 14,
    /// The fifteenth, callee-saved.
    R15 = 15,
}

impl Register {
    /// Every general register, in the order the encoding numbers them.
    ///
    /// No row spells it: a row names the one register it wants. What reads it
    /// is this alphabet's own canaries, which hold [`Self::field`] and
    /// [`Self::extended`] over the whole file at once, and a file that lost a
    /// register here would lose the canary rather than gain a warning.
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "the whole file is what the alphabet's canaries walk, \
                      and a row names one register rather than all of them"
        )
    )]
    pub(crate) const ALL: [Self; 16] = [
        Self::Rax,
        Self::Rcx,
        Self::Rdx,
        Self::Rbx,
        Self::Rsp,
        Self::Rbp,
        Self::Rsi,
        Self::Rdi,
        Self::R8,
        Self::R9,
        Self::R10,
        Self::R11,
        Self::R12,
        Self::R13,
        Self::R14,
        Self::R15,
    ];

    /// The three bits an operand byte names this register by.
    ///
    /// The number arrives through the derived conversion and never through a
    /// cast: a cast keeps answering the number a variant carried before it
    /// was renumbered, and the derive moves both directions together.
    #[inline]
    #[must_use]
    pub(crate) fn field(self) -> Field {
        Field {
            bits: u8::from(self) & field_mask(),
        }
    }

    /// Which half of the file this register sits in, which is the bit a
    /// prefix names it by.
    ///
    /// Written as a walk over the closed set rather than as a shift, so a
    /// register added to the set is named here by the compiler instead of
    /// falling into whichever half a shift happened to answer.
    #[inline]
    #[must_use]
    pub(crate) const fn extended(self) -> Extended {
        match self {
            Self::Rax
            | Self::Rcx
            | Self::Rdx
            | Self::Rbx
            | Self::Rsp
            | Self::Rbp
            | Self::Rsi
            | Self::Rdi => Extended::Low,
            Self::R8
            | Self::R9
            | Self::R10
            | Self::R11
            | Self::R12
            | Self::R13
            | Self::R14
            | Self::R15 => Extended::High,
        }
    }

    /// The register both halves of a name together name.
    ///
    /// An operand byte carries three of the four bits and the prefix carries
    /// the fourth, so neither half names a register on its own. Answered by
    /// walking the file rather than by putting the two together as a number,
    /// because the number is stated once as the discriminants and reading it
    /// back out through [`Self::field`] and [`Self::extended`] is what keeps
    /// that statement the only one.
    #[inline]
    #[must_use]
    pub(crate) fn named(named: Named) -> Option<Self> {
        Self::ALL.into_iter().find(|register| {
            register.field() == named.field
                && register.extended() == named.extended
        })
    }

    /// Whether a call this machine writes has to leave this register as it
    /// found it.
    ///
    /// Asked by the canary that holds [`HELD`]'s order against the platform's
    /// own convention, and by nothing that writes a byte: a row that saves a
    /// register saves it because the record's opening decided to, and the
    /// opening reads [`HELD`] rather than this.
    #[inline]
    #[must_use]
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "the convention this answers is held by a canary over \
                      HELD, and no row asks it before writing a byte"
        )
    )]
    pub(crate) const fn survival(self) -> Survival {
        match self {
            Self::Rax
            | Self::Rcx
            | Self::Rdx
            | Self::Rsi
            | Self::Rdi
            | Self::R8
            | Self::R9
            | Self::R10
            | Self::R11 => Survival::Volatile,
            Self::Rbx
            | Self::Rsp
            | Self::Rbp
            | Self::R12
            | Self::R13
            | Self::R14
            | Self::R15 => Survival::Preserved,
        }
    }
}

/// One vector register of this processor's sixteen.
///
/// A separate type from [`Register`] because the two are separate files: a
/// number naming one of these read against the other reaches a register the
/// guest never wrote, and that is precisely the mistake a shared `u8` cannot
/// be stopped from making.
#[derive(
    Copy,
    Clone,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    IntoPrimitive,
    TryFromPrimitive,
)]
#[repr(u8)]
pub(crate) enum Vector {
    /// The first.
    Xmm0 = 0,
    /// The second.
    Xmm1 = 1,
    /// The third.
    Xmm2 = 2,
    /// The fourth.
    Xmm3 = 3,
    /// The fifth.
    Xmm4 = 4,
    /// The sixth.
    Xmm5 = 5,
    /// The seventh.
    Xmm6 = 6,
    /// The eighth.
    Xmm7 = 7,
    /// The ninth.
    Xmm8 = 8,
    /// The tenth.
    Xmm9 = 9,
    /// The eleventh.
    Xmm10 = 10,
    /// The twelfth.
    Xmm11 = 11,
    /// The thirteenth.
    Xmm12 = 12,
    /// The fourteenth.
    Xmm13 = 13,
    /// The fifteenth.
    Xmm14 = 14,
    /// The sixteenth.
    Xmm15 = 15,
}

impl Vector {
    /// Every vector register, in the order the encoding numbers them.
    ///
    /// Read where [`Register::ALL`] is read and for the same reason: the
    /// canary that holds this file's numbering walks all sixteen, and a row
    /// that moves a vector names the one it moves.
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "the whole file is what the alphabet's canaries walk, \
                      and a row names one vector rather than all of them"
        )
    )]
    pub(crate) const ALL: [Self; 16] = [
        Self::Xmm0,
        Self::Xmm1,
        Self::Xmm2,
        Self::Xmm3,
        Self::Xmm4,
        Self::Xmm5,
        Self::Xmm6,
        Self::Xmm7,
        Self::Xmm8,
        Self::Xmm9,
        Self::Xmm10,
        Self::Xmm11,
        Self::Xmm12,
        Self::Xmm13,
        Self::Xmm14,
        Self::Xmm15,
    ];

    /// The three bits an operand byte names this register by.
    #[inline]
    #[must_use]
    pub(crate) fn field(self) -> Field {
        Field {
            bits: u8::from(self) & field_mask(),
        }
    }

    /// Which half of the file this register sits in.
    #[inline]
    #[must_use]
    pub(crate) const fn extended(self) -> Extended {
        match self {
            Self::Xmm0
            | Self::Xmm1
            | Self::Xmm2
            | Self::Xmm3
            | Self::Xmm4
            | Self::Xmm5
            | Self::Xmm6
            | Self::Xmm7 => Extended::Low,
            Self::Xmm8
            | Self::Xmm9
            | Self::Xmm10
            | Self::Xmm11
            | Self::Xmm12
            | Self::Xmm13
            | Self::Xmm14
            | Self::Xmm15 => Extended::High,
        }
    }
}

/// The three bits one field of an operand byte carries.
///
/// Its slot is private to this module, so a site elsewhere cannot build one
/// out of a number it wrote: the only ways in are [`Register::field`],
/// [`Vector::field`] and the extension enums, and each of those was handed a
/// name. That is the whole of why a register number cannot appear outside
/// this file.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Field {
    /// The three bits themselves.
    bits: u8,
}

/// Both halves of one register's name, as an instruction carries them.
///
/// Two named slots, because the two are written in two different bytes and a
/// positional pair would let a caller hand the prefix's half where the
/// operand byte's belongs — which answers a register in the wrong half of the
/// file and assembles.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Named {
    /// The three bits the operand byte carries.
    pub(crate) field: Field,
    /// The bit the prefix carries.
    pub(crate) extended: Extended,
}

/// Which half of a sixteen-register file a register sits in.
///
/// The bit a prefix carries, and the only thing telling the two halves apart
/// in an operand byte, which is why an instruction that dropped it names a
/// different register and still assembles.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, IntoPrimitive, TryFromPrimitive,
)]
#[repr(u8)]
pub(crate) enum Extended {
    /// The first eight, which a prefix does not have to name.
    Low = 0,
    /// The second eight, which only the prefix distinguishes.
    High = 1,
}

/// Whether a call leaves a register as it found it.
///
/// A closed pair and never a `bool`, and read only where [`Register::survival`]
/// is read: by the canary that holds the order of [`HELD`] against the
/// platform's convention.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "it is what Register::survival answers, and that is asked \
                  by a canary rather than by a row"
    )
)]
pub(crate) enum Survival {
    /// The callee may write it, so a caller holding a value there saves it.
    Volatile,
    /// The callee leaves it as it found it.
    Preserved,
}

/// How wide the operands of one instruction are.
///
/// A closed pair and never a `bool`, so a call site says `Quadword` rather
/// than `true` and a reader never has to remember which way round the flag
/// ran.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum OperandSize {
    /// Four bytes, which the encoding takes when the prefix says nothing.
    Doubleword,
    /// Eight bytes, which the prefix's own bit asks for.
    Quadword,
}

/// Whether a prefix has to be written at all.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Presence {
    /// The prefix carries something, so it is written.
    Written,
    /// The prefix carries nothing, so writing it would spend a byte on
    /// silence.
    Omitted,
}

impl Presence {
    /// How many bytes a prefix of this presence spends.
    ///
    /// Read by the one site that has to say where an instruction's opcode
    /// byte sits: the instruction begins at a known offset and the opcode
    /// follows the prefix, so the length of the prefix is the whole of the
    /// distance between the two.
    #[inline]
    #[must_use]
    pub(crate) fn bytes(self) -> usize {
        match self {
            Self::Omitted => usize::default(),
            Self::Written => mem::size_of::<u8>(),
        }
    }
}

/// The prefix that widens an instruction and names the upper half of each of
/// its registers.
///
/// Four named slots and no positional ones. The three register slots are
/// named for the field each extends: `register` for the operand byte's
/// register field, `index` for the scaled index, and `base` for the memory
/// field. Handing over three [`Extended`] values in a row would let any two
/// of them swap in silence, which is the whole reason this is a struct.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Rex {
    /// How wide the instruction's operands are.
    pub(crate) size: OperandSize,
    /// Which half the operand byte's register field names.
    pub(crate) register: Extended,
    /// Which half the scaled index names.
    pub(crate) index: Extended,
    /// Which half the memory field names.
    pub(crate) base: Extended,
}

/// The bit pattern every prefix of this kind begins with.
///
/// Stated once, as the name of what it is, because a site that wrote the
/// number would be stating the encoding a second time.
#[inline]
#[must_use]
const fn rex_marker() -> u8 {
    0x40
}

/// Which bit of the prefix says the operands are eight bytes wide.
#[inline]
#[must_use]
const fn rex_wide_bit() -> u32 {
    3
}

/// Which bit of the prefix names the operand byte's register field.
#[inline]
#[must_use]
const fn rex_register_bit() -> u32 {
    2
}

/// Which bit of the prefix names the scaled index.
#[inline]
#[must_use]
const fn rex_index_bit() -> u32 {
    1
}

/// Which bit of the prefix names the memory field.
#[inline]
#[must_use]
const fn rex_base_bit() -> u32 {
    0
}

impl Rex {
    /// The prefix a doubleword instruction over the low half of the file
    /// carries, which is nothing at all.
    pub(crate) const NARROW: Self = Self {
        size: OperandSize::Doubleword,
        register: Extended::Low,
        index: Extended::Low,
        base: Extended::Low,
    };

    /// The byte this prefix is.
    #[inline]
    #[must_use]
    pub(crate) fn byte(self) -> u8 {
        let wide = match self.size {
            OperandSize::Doubleword => Extended::Low,
            OperandSize::Quadword => Extended::High,
        };
        rex_marker()
            | (u8::from(wide) << rex_wide_bit())
            | (u8::from(self.register) << rex_register_bit())
            | (u8::from(self.index) << rex_index_bit())
            | (u8::from(self.base) << rex_base_bit())
    }

    /// Whether this prefix carries anything the instruction needs.
    ///
    /// A prefix naming the low half of every field on a doubleword
    /// instruction says exactly what its absence says, so writing it spends a
    /// byte on silence — and a byte spent per instruction is a byte spent per
    /// instruction of every program this tree compiles.
    #[inline]
    #[must_use]
    pub(crate) fn presence(self) -> Presence {
        match self == Self::NARROW {
            true => Presence::Omitted,
            false => Presence::Written,
        }
    }

    /// The prefix one byte spells, where the byte is a prefix of this kind at
    /// all.
    ///
    /// The reading that [`Self::byte`] is the writing of. Every slot is taken
    /// back out at the bit it was put in, named by the same function that put
    /// it there, so a slot that moves moves once and both directions follow
    /// it.
    #[inline]
    #[must_use]
    pub(crate) fn read(reading: Reading) -> Option<Self> {
        let carried = reading.byte & rex_carried_mask();
        (reading.byte.checked_sub(carried)? == rex_marker()).then(|| Self {
            size: match slot_of(PrefixSlot {
                byte: carried,
                at: rex_wide_bit(),
            }) {
                Extended::Low => OperandSize::Doubleword,
                Extended::High => OperandSize::Quadword,
            },
            register: slot_of(PrefixSlot {
                byte: carried,
                at: rex_register_bit(),
            }),
            index: slot_of(PrefixSlot {
                byte: carried,
                at: rex_index_bit(),
            }),
            base: slot_of(PrefixSlot {
                byte: carried,
                at: rex_base_bit(),
            }),
        })
    }
}

/// The bits of a prefix byte that are the prefix's four slots rather than the
/// pattern that says which prefix it is.
///
/// Read off the highest slot's own bit rather than written beside it, because
/// a mask written as its own number is the prefix's shape stated twice.
#[inline]
#[must_use]
const fn rex_carried_mask() -> u8 {
    (1 << (rex_wide_bit() + 1)) - 1
}

/// The bits one slot of a prefix carries.
///
/// Read off the higher of the two halves a slot tells apart, because that is
/// what one slot's whole range is.
#[inline]
#[must_use]
fn slot_mask() -> u8 {
    u8::from(Extended::High)
}

/// One prefix byte, and which of its slots is being read.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct PrefixSlot {
    /// The prefix byte.
    pub(crate) byte: u8,
    /// Which bit of it the slot begins at.
    pub(crate) at: u32,
}

/// Which half one slot of a prefix names.
#[inline]
#[must_use]
fn slot_of(slot: PrefixSlot) -> Extended {
    match Extended::try_from((slot.byte >> slot.at) & slot_mask()) {
        Ok(extended) => extended,
        Err(_) => Extended::Low,
    }
}

/// One byte being read back as something this processor spells.
///
/// A single named slot and not a bare `u8` at the call, for the reason every
/// other argument here is named: a reader at the site sees which byte it
/// handed over.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Reading {
    /// The byte itself.
    pub(crate) byte: u8,
}

/// How the memory field of an operand byte is read.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, IntoPrimitive, TryFromPrimitive,
)]
#[repr(u8)]
pub(crate) enum Mode {
    /// The field names a register holding the address, with no displacement.
    Indirect = 0,
    /// The field names a register holding the address, and one byte of
    /// displacement follows.
    DisplacementByte = 1,
    /// The field names a register holding the address, and four bytes of
    /// displacement follow.
    DisplacementDoubleword = 2,
    /// The field names a register holding the value itself.
    Direct = 3,
}

/// Which bit of the operand byte the mode begins at.
#[inline]
#[must_use]
const fn mode_bit() -> u32 {
    6
}

/// Which bit of the operand byte the register field begins at.
#[inline]
#[must_use]
const fn register_field_bit() -> u32 {
    3
}

/// The operand byte, whose three fields are three named things.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct ModRm {
    /// How the memory field is read.
    pub(crate) mode: Mode,
    /// The register field, which names a register or an opcode extension.
    pub(crate) register: Field,
    /// The memory field, which names the register an address is formed from
    /// or the register a value sits in.
    pub(crate) memory: Field,
}

impl ModRm {
    /// The byte this operand is.
    #[inline]
    #[must_use]
    pub(crate) fn byte(self) -> u8 {
        (u8::from(self.mode) << mode_bit())
            | (self.register.bits << register_field_bit())
            | self.memory.bits
    }

    /// The operand one byte spells.
    ///
    /// The reading [`Self::byte`] is the writing of, taken apart at the same
    /// named bits. The mode occupies the byte's top bits and nothing stands
    /// above it, so the shift alone is the whole of that field and no mask is
    /// written for it.
    #[inline]
    #[must_use]
    pub(crate) fn read(reading: Reading) -> Option<Self> {
        Some(Self {
            mode: Mode::try_from(reading.byte >> mode_bit()).ok()?,
            register: Field {
                bits: (reading.byte >> register_field_bit()) & field_mask(),
            },
            memory: Field {
                bits: reading.byte & field_mask(),
            },
        })
    }
}

/// How far apart the elements a scaled index steps over sit.
///
/// The discriminant is the shift and not the factor, which is what a registry
/// row states, so a row's scale arrives here through the derived conversion
/// and a scale this processor cannot spell is refused by that conversion
/// rather than folded into one it can.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, IntoPrimitive, TryFromPrimitive,
)]
#[repr(u8)]
pub(crate) enum Scale {
    /// One byte apart.
    Byte = 0,
    /// Two bytes apart.
    Word = 1,
    /// Four bytes apart.
    Doubleword = 2,
    /// Eight bytes apart.
    Quadword = 3,
}

/// Which bit of the scaled index byte the scale begins at.
#[inline]
#[must_use]
const fn scale_bit() -> u32 {
    6
}

/// Which bit of the scaled index byte the index begins at.
#[inline]
#[must_use]
const fn index_field_bit() -> u32 {
    3
}

/// The byte that names a base, an index and how far apart the index steps.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Sib {
    /// How far apart the elements the index steps over sit.
    pub(crate) scale: Scale,
    /// The register the index is read out of.
    pub(crate) index: Field,
    /// The register the base is read out of.
    pub(crate) base: Field,
}

impl Sib {
    /// The byte this scaled index is.
    #[inline]
    #[must_use]
    pub(crate) fn byte(self) -> u8 {
        (u8::from(self.scale) << scale_bit())
            | (self.index.bits << index_field_bit())
            | self.base.bits
    }

    /// The scaled index one byte spells.
    ///
    /// The reading [`Self::byte`] is the writing of, taken apart at the same
    /// named bits. The scale occupies the byte's top bits and nothing stands
    /// above it, so the shift alone is that field.
    #[inline]
    #[must_use]
    pub(crate) fn read(reading: Reading) -> Option<Self> {
        Some(Self {
            scale: Scale::try_from(reading.byte >> scale_bit()).ok()?,
            index: Field {
                bits: (reading.byte >> index_field_bit()) & field_mask(),
            },
            base: Field {
                bits: reading.byte & field_mask(),
            },
        })
    }
}

/// The memory field that says a scaled index byte follows the operand byte.
///
/// The stack pointer's own field, which this encoding spends on saying "not
/// this register, read the next byte instead". Stated here, beside the byte
/// it announces, so a site forming an indexed address says what it means and
/// no site anywhere writes the number.
#[inline]
#[must_use]
pub(crate) fn scaled_index_follows() -> Field {
    Register::Rsp.field()
}

/// The memory field that says the address is measured from the instruction.
///
/// The frame pointer's own field, which this encoding spends on saying "not
/// this register, the next instruction's own address instead". It is how a
/// body reaches a symbol it will be placed apart from without a table, and
/// what fills the displacement is the linker.
#[inline]
#[must_use]
pub(crate) fn instruction_relative() -> Field {
    Register::Rbp.field()
}


/// One instruction of the arithmetic and logic group, named by the field it
/// occupies where a register would.
///
/// These share an opcode and are told apart by the operand byte's register
/// field, so the field is what carries the operation. The discriminant is
/// that field's own number and appears nowhere else.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, IntoPrimitive, TryFromPrimitive,
)]
#[repr(u8)]
pub(crate) enum ArithmeticExtension {
    /// Addition.
    Add = 0,
    /// Inclusive disjunction.
    Or = 1,
    /// Addition carrying the flag in.
    AddWithCarry = 2,
    /// Subtraction carrying the flag in.
    SubtractWithBorrow = 3,
    /// Conjunction.
    And = 4,
    /// Subtraction.
    Subtract = 5,
    /// Exclusive disjunction.
    ExclusiveOr = 6,
    /// Subtraction that keeps only the flags.
    Compare = 7,
}

impl ArithmeticExtension {
    /// The operand byte field this operation is named by.
    #[inline]
    #[must_use]
    pub(crate) fn field(self) -> Field {
        Field {
            bits: u8::from(self) & field_mask(),
        }
    }
}

/// One instruction of the shift group, named by the field it occupies.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, IntoPrimitive, TryFromPrimitive,
)]
#[repr(u8)]
pub(crate) enum ShiftExtension {
    /// Rotation towards the high end.
    RotateLeft = 0,
    /// Rotation towards the low end.
    RotateRight = 1,
    /// Rotation towards the high end through the carry flag.
    RotateLeftThroughCarry = 2,
    /// Rotation towards the low end through the carry flag.
    RotateRightThroughCarry = 3,
    /// A shift towards the high end.
    ShiftLeft = 4,
    /// A shift towards the low end filling with zero.
    ShiftRightLogical = 5,
    /// A shift towards the low end filling with the sign, spelled at the
    /// field the manual gives it beside the logical one.
    ShiftRightArithmeticAlternate = 6,
    /// A shift towards the low end filling with the sign.
    ShiftRightArithmetic = 7,
}

impl ShiftExtension {
    /// The operand byte field this operation is named by.
    #[inline]
    #[must_use]
    pub(crate) fn field(self) -> Field {
        Field {
            bits: u8::from(self) & field_mask(),
        }
    }
}

/// One instruction of the packed shift group, named by the field it occupies.
///
/// A separate type from [`ShiftExtension`]: the two groups number their
/// members apart, so one enum spanning both would let a field meant for a
/// vector shift be written where a general one is read and answer a different
/// instruction without saying so.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, IntoPrimitive, TryFromPrimitive,
)]
#[repr(u8)]
pub(crate) enum PackedShiftExtension {
    /// A shift of each lane towards the low end filling with zero.
    ShiftRightLogical = 2,
    /// A shift of each lane towards the low end filling with the sign.
    ShiftRightArithmetic = 4,
    /// A shift of each lane towards the high end.
    ShiftLeft = 6,
}

impl PackedShiftExtension {
    /// The operand byte field this operation is named by.
    #[inline]
    #[must_use]
    pub(crate) fn field(self) -> Field {
        Field {
            bits: u8::from(self) & field_mask(),
        }
    }
}

/// One instruction of the single-operand group, named by the field it
/// occupies.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, IntoPrimitive, TryFromPrimitive,
)]
#[repr(u8)]
pub(crate) enum UnaryExtension {
    /// Conjunction that keeps only the flags.
    Test = 0,
    /// Conjunction that keeps only the flags, at the field the manual gives
    /// it beside the first.
    TestAlternate = 1,
    /// Bitwise complement.
    Not = 2,
    /// Arithmetic negation.
    Negate = 3,
    /// Multiplication reading the value as unsigned.
    MultiplyUnsigned = 4,
    /// Multiplication reading the value as signed.
    MultiplySigned = 5,
    /// Division reading the value as unsigned.
    DivideUnsigned = 6,
    /// Division reading the value as signed.
    DivideSigned = 7,
}

impl UnaryExtension {
    /// The operand byte field this operation is named by.
    #[inline]
    #[must_use]
    pub(crate) fn field(self) -> Field {
        Field {
            bits: u8::from(self) & field_mask(),
        }
    }
}

/// One instruction of the indirect transfer group, named by the field it
/// occupies.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, IntoPrimitive, TryFromPrimitive,
)]
#[repr(u8)]
pub(crate) enum TransferExtension {
    /// A call reaching the address the operand holds.
    CallNear = 2,
    /// A jump reaching the address the operand holds.
    JumpNear = 4,
    /// A push of the operand onto the stack.
    Push = 6,
}

impl TransferExtension {
    /// The operand byte field this operation is named by.
    #[inline]
    #[must_use]
    pub(crate) fn field(self) -> Field {
        Field {
            bits: u8::from(self) & field_mask(),
        }
    }
}

/// The field a one-operand move puts where a register would sit.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, IntoPrimitive, TryFromPrimitive,
)]
#[repr(u8)]
pub(crate) enum MoveExtension {
    /// The only field this group carries.
    Immediate = 0,
}

impl MoveExtension {
    /// The operand byte field this operation is named by.
    #[inline]
    #[must_use]
    pub(crate) fn field(self) -> Field {
        Field {
            bits: u8::from(self) & field_mask(),
        }
    }
}

/// The field a conditional set puts where a register would sit.
///
/// The encoding reads the operand byte's register field for nothing here —
/// the condition travels in the opcode's own low bits — so the field carries
/// one name and the set is closed at one. It is stated rather than borrowed
/// from [`MoveExtension`] because the two are different instructions, and a
/// site reaching a move's field to write a set would be naming the wrong
/// group to say the same number.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, IntoPrimitive, TryFromPrimitive,
)]
#[repr(u8)]
pub(crate) enum SetExtension {
    /// The only field this group carries.
    Unread = 0,
}

impl SetExtension {
    /// The operand byte field this operation is named by.
    #[inline]
    #[must_use]
    pub(crate) fn field(self) -> Field {
        Field {
            bits: u8::from(self) & field_mask(),
        }
    }
}

/// The field one ordering puts where a register would sit.
///
/// The group [`Escaped::Fence`] names holds the orderings and several
/// unrelated instructions besides, and what tells them apart is this field
/// together with the operand byte naming a register rather than memory. Only
/// the ordering a whole barrier is named here, because it is the only one of
/// the group any row of the registry reaches; a second one added beside it is
/// named where it is reached and not before.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, IntoPrimitive, TryFromPrimitive,
)]
#[repr(u8)]
pub(crate) enum FenceExtension {
    /// The ordering that lets no access cross it in either direction.
    Memory = 6,
}

impl FenceExtension {
    /// The operand byte field this ordering is named by.
    #[inline]
    #[must_use]
    pub(crate) fn field(self) -> Field {
        Field {
            bits: u8::from(self) & field_mask(),
        }
    }
}

/// The field an ordering puts where the operand it has none of would sit.
///
/// An ordering names no operand at all, and the operand byte still carries a
/// memory field. It is stated rather than borrowed from whichever register
/// happens to be numbered zero, because a site writing a register's field
/// there would be saying that the barrier reaches that register.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, IntoPrimitive, TryFromPrimitive,
)]
#[repr(u8)]
pub(crate) enum FenceOperand {
    /// The only field this group carries, which the encoding reads for
    /// nothing.
    Unread = 0,
}

impl FenceOperand {
    /// The operand byte field this stands in.
    #[inline]
    #[must_use]
    pub(crate) fn field(self) -> Field {
        Field {
            bits: u8::from(self) & field_mask(),
        }
    }
}

/// One opcode of this processor's one-byte space.
///
/// Named for what the instruction does and for which way its operands run,
/// because that direction is the thing a reader gets wrong: `Store` writes
/// the register into the memory the operand byte names, and `Load` writes the
/// memory into the register. The discriminant is the byte and appears
/// nowhere else.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, IntoPrimitive, TryFromPrimitive,
)]
#[repr(u8)]
pub(crate) enum Primary {
    /// Adds the register field into the memory field.
    AddIntoMemory = 0x01,
    /// Adds the memory field into the register field.
    AddIntoRegister = 0x03,
    /// Disjoins the register field into the memory field.
    OrIntoMemory = 0x09,
    /// Disjoins the memory field into the register field.
    OrIntoRegister = 0x0b,
    /// Disjoins one byte of the memory field into the register field's low
    /// byte.
    ///
    /// Stated apart from [`Self::OrIntoRegister`] for the reason
    /// [`Self::StoreByte`] stands apart from [`Self::Store`]: no prefix
    /// narrows this group to a single byte, so a row folding one byte writes
    /// this and a row that reached for the wide spelling would fold four.
    OrIntoRegisterByte = 0x0a,
    /// Adds the memory field and the carry flag into the register field.
    ///
    /// Stated apart from [`Self::AddIntoRegister`] because the two are
    /// different opcodes and not one opcode under a flag: a row adding a
    /// value wider than a register adds its low half with the first and its
    /// high half with this one, and the carry between the two halves is the
    /// whole difference.
    AddWithCarryIntoRegister = 0x13,
    /// Subtracts the memory field and the carry flag from the register field.
    ///
    /// The borrow's half of what [`Self::AddWithCarryIntoRegister`] is the
    /// carry's half of.
    SubtractWithBorrowFromRegister = 0x1b,
    /// Conjoins the register field into the memory field.
    AndIntoMemory = 0x21,
    /// Conjoins the memory field into the register field.
    AndIntoRegister = 0x23,
    /// Conjoins one byte of the memory field into the register field's low
    /// byte.
    ///
    /// The byte-wide spelling of [`Self::AndIntoRegister`], stated apart for
    /// the reason [`Self::OrIntoRegisterByte`] is.
    AndIntoRegisterByte = 0x22,
    /// Subtracts the register field from the memory field.
    SubtractFromMemory = 0x29,
    /// Subtracts the memory field from the register field.
    SubtractFromRegister = 0x2b,
    /// Exclusively disjoins the register field into the memory field.
    ExclusiveOrIntoMemory = 0x31,
    /// Exclusively disjoins the memory field into the register field.
    ExclusiveOrIntoRegister = 0x33,
    /// Exclusively disjoins one byte of the memory field into the register
    /// field's low byte.
    ///
    /// The byte-wide spelling of [`Self::ExclusiveOrIntoRegister`], stated
    /// apart for the reason [`Self::OrIntoRegisterByte`] is.
    ExclusiveOrIntoRegisterByte = 0x32,
    /// Subtracts the register field from the memory field keeping the flags.
    CompareWithMemory = 0x39,
    /// Subtracts the memory field from the register field keeping the flags.
    CompareWithRegister = 0x3b,
    /// Subtracts one byte of the memory field from the register field's low
    /// byte keeping the flags.
    ///
    /// The byte-wide spelling of [`Self::CompareWithRegister`], stated apart
    /// for the reason [`Self::OrIntoRegisterByte`] is. A row ordering one byte
    /// against another writes this, and a row that reached for the wide
    /// spelling would order four bytes of which three were never asked about.
    CompareWithRegisterByte = 0x3a,
    /// Widens the doubleword the memory field names into the register field,
    /// filling with its sign.
    ///
    /// The one widening this processor spells in the one-byte space, and the
    /// only way a thirty-two-bit value reaches sixty-four bits carrying its
    /// sign: every other widening of that width fills with zero, which a row
    /// asking for the sign would be answered wrongly by.
    SignExtendDoubleword = 0x63,
    /// Multiplies, reading the value as signed, by a doubleword that follows.
    MultiplySignedByImmediate = 0x69,
    /// The group of arithmetic and logic operations against a byte-wide
    /// immediate that follows, told apart by [`ArithmeticExtension`].
    ArithmeticByImmediateByte = 0x83,
    /// The group of arithmetic and logic operations against a
    /// doubleword-wide immediate that follows, told apart by
    /// [`ArithmeticExtension`].
    ArithmeticByImmediateDoubleword = 0x81,
    /// Conjoins the two fields keeping only the flags.
    TestRegisterAgainstMemory = 0x85,
    /// Exchanges the low byte of the register field with the memory field.
    ///
    /// Stated apart from [`Self::Exchange`] for the reason
    /// [`Self::StoreByte`] stands apart from [`Self::Store`]: no prefix
    /// narrows an exchange to a single byte, so a row exchanging one byte
    /// writes this and a row that reached for the wide spelling would
    /// exchange four.
    ExchangeByte = 0x86,
    /// Exchanges the register field with the memory field.
    ///
    /// An exchange whose operand byte names memory is indivisible without
    /// [`lock`] ahead of it, which is why a row spelling one writes no lock
    /// prefix and is atomic all the same.
    Exchange = 0x87,
    /// Writes the low byte of the register field into the memory field.
    ///
    /// Stated apart from [`Self::Store`] because the two are different
    /// opcodes and not one opcode at two widths: no prefix narrows a store to
    /// a single byte, so a row writing one byte writes this and a row that
    /// reached for the wide spelling would write four.
    StoreByte = 0x88,
    /// Writes the register field into the memory field.
    Store = 0x89,
    /// Writes the memory field into the register field.
    Load = 0x8b,
    /// Forms the address the operand byte names and writes it into the
    /// register field.
    LoadAddress = 0x8d,
    /// Widens the accumulator's sign into the data register.
    SignExtendAccumulator = 0x99,
    /// The group of shifts by a byte-wide count that follows, told apart by
    /// [`ShiftExtension`].
    ShiftByImmediate = 0xc1,
    /// The group of shifts by the count the counter register holds, told
    /// apart by [`ShiftExtension`].
    ShiftByCounter = 0xd3,
    /// Writes an immediate into the register the opcode's own low bits name.
    LoadImmediateIntoRegister = 0xb8,
    /// Writes a doubleword immediate into the memory field, told apart by
    /// [`MoveExtension`].
    StoreImmediate = 0xc7,
    /// Returns to the address the stack holds.
    Return = 0xc3,
    /// Does nothing, in one byte.
    NoOperation = 0x90,
    /// Calls the address a doubleword displacement that follows names.
    CallRelative = 0xe8,
    /// Jumps to the address a doubleword displacement that follows names.
    JumpRelative = 0xe9,
    /// Jumps to the address a byte displacement that follows names.
    JumpRelativeByte = 0xeb,
    /// The group of single-operand arithmetic operations, told apart by
    /// [`UnaryExtension`].
    Unary = 0xf7,
    /// The group of single-operand arithmetic operations over one byte, told
    /// apart by [`UnaryExtension`].
    ///
    /// The byte-wide spelling of [`Self::Unary`], stated apart for the reason
    /// [`Self::OrIntoRegisterByte`] is: a row complementing one byte writes
    /// this, and a row that reached for the wide spelling would complement
    /// four.
    UnaryByte = 0xf6,
    /// The group of indirect transfers and pushes, told apart by
    /// [`TransferExtension`].
    Transfer = 0xff,
    /// Pushes the register the opcode's own low bits name.
    PushRegister = 0x50,
    /// Pops into the register the opcode's own low bits name.
    PopRegister = 0x58,
    /// Copies one byte from the address the source index holds to the address
    /// the destination index holds, stepping both the way the direction flag
    /// says.
    MoveStringByte = 0xa4,
    /// Subtracts the byte the destination index holds from the byte the source
    /// index holds keeping the flags, stepping both.
    CompareStringByte = 0xa6,
    /// Writes the accumulator's low byte to the address the destination index
    /// holds, stepping it.
    StoreStringByte = 0xaa,
    /// Makes a string operation step towards the high end.
    ClearDirection = 0xfc,
    /// Makes a string operation step towards the low end.
    SetDirection = 0xfd,
}

impl Primary {
    /// The byte this opcode is.
    #[inline]
    #[must_use]
    pub(crate) fn byte(self) -> u8 {
        u8::from(self)
    }

    /// The byte this opcode is when the register it names is folded into its
    /// own low bits.
    ///
    /// Three of these carry a register in the opcode rather than in an
    /// operand byte, and the upper half of the file is still named by the
    /// prefix — so the fold takes the low three bits and the caller writes
    /// the prefix beside it.
    #[inline]
    #[must_use]
    pub(crate) fn folded(self, folded: Folded) -> u8 {
        u8::from(self) | folded.register.field().bits
    }
}

/// The register one opcode carries in its own low bits.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Folded {
    /// The register the opcode's low bits name.
    pub(crate) register: Register,
}

/// One instruction's opcode, and the register field it was spelled with.
///
/// Two of this processor's opcodes are groups: the operation is written in
/// the register field of the operand byte and not in the opcode byte at all,
/// so which operation such an instruction *is* cannot be read off the opcode
/// alone. Named together, neither half can be handed where the other belongs.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Spelled {
    /// The opcode byte the instruction spelled.
    pub(crate) opcode: Primary,
    /// The register field of the operand byte it spelled, which is a register
    /// for most opcodes and the operation itself for the two groups.
    pub(crate) extension: Field,
}

/// Whether an instruction spelled this way reads the cell its memory field
/// names and writes nothing back to it.
///
/// This is the whole of what a landing needs to know about an opcode. A value
/// that already sits in a host register may be named in the memory field of
/// any instruction that only *reads* that field, and of no other: an
/// instruction that writes its memory field, spelled against a register,
/// writes the register and leaves the cell holding what it held, which is a
/// guest that lost a store.
///
/// The two groups are told apart by their extension, because seven of the
/// eight operations each carries write the field and the eighth is a
/// comparison that keeps only the flags, so neither group answers on anything
/// but that one.
///
/// # Why the byte-wide spellings answer no
///
/// They read one byte of the cell and write nothing, so by the rule above
/// they would answer yes. What refuses them is the other half of the
/// spelling: four of this processor's sixteen registers name their own low
/// byte only where a prefix is written, and read the *high* byte of another
/// register where one is not. An instruction that carried no prefix, spelled
/// against one of those four, would compare a byte the guest never named.
///

/// Written as a walk over the closed set of this processor's opcodes rather
/// than as a list of the ones that answer, so an opcode added beside them is
/// named here by the compiler instead of falling to whichever answer a
/// wildcard happened to carry.
#[inline]
#[must_use]
pub(crate) fn reads_its_memory_field(spelled: Spelled) -> bool {
    match spelled.opcode {
        Primary::Load
        | Primary::SignExtendDoubleword
        | Primary::AddIntoRegister
        | Primary::OrIntoRegister
        | Primary::AddWithCarryIntoRegister
        | Primary::SubtractWithBorrowFromRegister
        | Primary::AndIntoRegister
        | Primary::SubtractFromRegister
        | Primary::ExclusiveOrIntoRegister
        | Primary::CompareWithRegister
        | Primary::CompareWithMemory
        | Primary::MultiplySignedByImmediate
        | Primary::TestRegisterAgainstMemory => true,
        Primary::ArithmeticByImmediateByte
        | Primary::ArithmeticByImmediateDoubleword => {
            spelled.extension == ArithmeticExtension::Compare.field()
        }
        Primary::OrIntoRegisterByte
        | Primary::AndIntoRegisterByte
        | Primary::ExclusiveOrIntoRegisterByte
        | Primary::CompareWithRegisterByte
        | Primary::AddIntoMemory
        | Primary::OrIntoMemory
        | Primary::AndIntoMemory
        | Primary::SubtractFromMemory
        | Primary::ExclusiveOrIntoMemory
        | Primary::ExchangeByte
        | Primary::Exchange
        | Primary::StoreByte
        | Primary::Store
        | Primary::LoadAddress
        | Primary::SignExtendAccumulator
        | Primary::ShiftByImmediate
        | Primary::ShiftByCounter
        | Primary::LoadImmediateIntoRegister
        | Primary::StoreImmediate
        | Primary::Return
        | Primary::NoOperation
        | Primary::CallRelative
        | Primary::JumpRelative
        | Primary::JumpRelativeByte
        | Primary::Unary
        | Primary::UnaryByte
        | Primary::Transfer
        | Primary::PushRegister
        | Primary::PopRegister
        | Primary::MoveStringByte
        | Primary::CompareStringByte
        | Primary::StoreStringByte
        | Primary::ClearDirection
        | Primary::SetDirection => false,
    }
}

/// The byte that says an opcode is read out of the two-byte space.
#[inline]
#[must_use]
pub(crate) const fn escape() -> u8 {
    0x0f
}

/// One opcode of this processor's two-byte space.
///
/// Every one of these is written with [`escape`] ahead of it.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, IntoPrimitive, TryFromPrimitive,
)]
#[repr(u8)]
pub(crate) enum Escaped {
    /// Moves a vector register aligned, reading the memory field.
    VectorLoadAligned = 0x28,
    /// Moves a vector register aligned, writing the memory field.
    VectorStoreAligned = 0x29,
    /// Reads a whole number out of the memory field and writes the nearest
    /// float of it into the register field.
    ///
    /// How wide the whole number is read is the prefix's, and which of the
    /// two precisions is written is the selector's, so one opcode spells all
    /// four of the conversions that go this way.
    ConvertIntegerToFloat = 0x2a,
    /// Reads a float out of the memory field and writes the whole number
    /// toward zero of it into the register field.
    ///
    /// Toward zero and never toward the nearest: the rounding is part of the
    /// opcode here and the neighbouring byte is the one that rounds, so a
    /// row asking for truncation writes this and never that.
    ///
    /// A value the destination does not hold answers the number whose only
    /// bit is the highest one, at whichever width the prefix asked for, and
    /// that answer is what a row checking its own range reads.
    ConvertFloatToIntegerTruncating = 0x2c,
    /// Compares two floats under the predicate a byte after the operands
    /// names, and writes a field of ones where it holds and nothing where it
    /// does not.
    ///
    /// The predicate travels as [`FloatPredicate`] and never as a number, and
    /// what makes this the spelling a comparison row wants is that it needs
    /// no flags and no branch: the answer is bits in a vector register, and
    /// the orderedness a comparison against a value that is not a number
    /// turns on is the predicate's own and not a second test.
    FloatCompareByPredicate = 0xc2,
    /// Says the opcode is read out of the three-byte space, one byte further
    /// on.
    ///
    /// Written after [`escape`] and followed by one [`Ternary`]. It is named
    /// here, among the two-byte opcodes, because that is where the byte sits
    /// in an instruction and not because it is one.
    ThreeByteSpace = 0x3a,
    /// Says the opcode is read out of the three-byte space whose instructions
    /// carry no byte after their operands, one byte further on.
    ///
    /// Written after [`escape`] and followed by one [`Binary`]. It stands
    /// apart from [`Self::ThreeByteSpace`] for the reason [`Binary`] stands
    /// apart from [`Ternary`]: the two spaces number their opcodes
    /// separately, so the byte that reaches one is not the byte that reaches
    /// the other and neither is spelled by naming the other. It is named
    /// here, among the two-byte opcodes, because that is where the byte sits
    /// in an instruction and not because it is one.
    BinaryThreeByteSpace = 0x38,
    /// Converts between the two floating precisions.
    ConvertFloatPrecision = 0x5a,
    /// Adds floating values.
    FloatAdd = 0x58,
    /// Multiplies floating values.
    FloatMultiply = 0x59,
    /// Subtracts floating values.
    FloatSubtract = 0x5c,
    /// Takes the smaller of two floating values.
    FloatMinimum = 0x5d,
    /// Divides floating values.
    FloatDivide = 0x5e,
    /// Takes the larger of two floating values.
    FloatMaximum = 0x5f,
    /// Takes the square root of a floating value.
    FloatSquareRoot = 0x51,
    /// Compares floating values and sets the flags without ordering.
    FloatCompareUnordered = 0x2e,
    /// Compares floating values and sets the flags.
    FloatCompare = 0x2f,
    /// Moves a doubleword between a general register and a vector register,
    /// reading the memory field.
    VectorLoadDoubleword = 0x6e,
    /// Moves a doubleword between a vector register and a general register,
    /// writing the memory field.
    VectorStoreDoubleword = 0x7e,
    /// Moves a vector register unaligned, reading the memory field.
    VectorLoadUnaligned = 0x10,
    /// Moves a vector register unaligned, writing the memory field.
    VectorStoreUnaligned = 0x11,
    /// Widens a byte into the register field, filling with zero.
    LoadZeroExtendedByte = 0xb6,
    /// Widens a word into the register field, filling with zero.
    LoadZeroExtendedWord = 0xb7,
    /// Widens a byte into the register field, filling with the sign.
    LoadSignExtendedByte = 0xbe,
    /// Widens a word into the register field, filling with the sign.
    LoadSignExtendedWord = 0xbf,
    /// Multiplies the two fields, reading them as signed.
    MultiplySigned = 0xaf,
    /// Counts the zero bits below the lowest set one.
    CountTrailingZeros = 0xbc,
    /// Counts the zero bits above the highest set one.
    CountLeadingZeros = 0xbd,
    /// Counts the set bits.
    CountSetBits = 0xb8,
    /// Reverses the bytes of the register the opcode's own low bits name.
    ReverseBytes = 0xc8,
    /// Writes one where a condition holds and zero where it does not.
    SetOnCondition = 0x90,
    /// Moves the memory field into the register field where a condition
    /// holds.
    MoveOnCondition = 0x40,
    /// Jumps where a condition holds, by a doubleword displacement.
    JumpOnCondition = 0x80,
    /// Exchanges and adds one byte under a lock.
    ///
    /// Stated apart from [`Self::ExchangeAndAdd`] for the reason
    /// [`Primary::StoreByte`] stands apart from [`Primary::Store`]: no prefix
    /// narrows this to a single byte, so a row that adds one byte writes this
    /// and a row that reached for the wide spelling would add four.
    ExchangeAndAddByte = 0xc0,
    /// Exchanges and adds under a lock.
    ExchangeAndAdd = 0xc1,
    /// The group of orderings, told apart by [`FenceExtension`].
    Fence = 0xae,
    /// Compares the accumulator with the memory field and exchanges where
    /// they agree.
    CompareAndExchange = 0xb1,
    /// Compares the accumulator's low byte with one byte of the memory field
    /// and exchanges where they agree.
    ///
    /// Stated apart from [`Self::CompareAndExchange`] for the reason
    /// [`Self::ExchangeAndAddByte`] stands apart from
    /// [`Self::ExchangeAndAdd`]: no prefix narrows this to a single byte, so a
    /// row exchanging one byte writes this and a row that reached for the wide
    /// spelling would compare and write four.
    CompareAndExchangeByte = 0xb0,
    /// Reads the word a lane index names out of a vector register.
    ///
    /// The one lane access this processor spells in two bytes; the byte and
    /// doubleword lanes are read out of a third opcode byte this alphabet
    /// does not yet name, and naming them here at the two-byte spelling
    /// would put a false fact in the one place a fact is stated.
    ExtractLaneWord = 0xc5,
    /// Writes a word into the lane a lane index names of a vector register.
    InsertLaneWord = 0xc4,
    /// Answers, byte by byte, where the two vectors hold the same byte.
    PackedCompareEqualByte = 0x74,
    /// Answers, byte by byte, where the register field's byte is the greater
    /// read as signed.
    PackedCompareGreaterByte = 0x64,
    /// Answers, word by word, where the register field's word is the greater
    /// read as signed.
    ///
    /// Stated apart from [`Self::PackedCompareGreaterByte`] and not reached
    /// by adding to it, because the lane width is the opcode here: a row that
    /// widened its lanes by arithmetic on a byte would name whichever
    /// instruction the sum landed on.
    PackedCompareGreaterWord = 0x65,
    /// Answers, doubleword by doubleword, where the register field's
    /// doubleword is the greater read as signed.
    PackedCompareGreaterDoubleword = 0x66,
    PackedPackUnsignedWordToByte = 0x67,
    PackedInterleaveHighByte = 0x68,
    /// Answers, byte by byte, the smaller of the two read as unsigned.
    PackedMinimumUnsignedByte = 0xda,
    /// Conjunction over the whole vector.
    PackedAnd = 0xdb,
    /// Inclusive disjunction over the whole vector.
    PackedOr = 0xeb,
    /// Exclusive disjunction over the whole vector.
    PackedExclusiveOr = 0xef,
    /// Gathers the highest bit of each byte of a vector into a general
    /// register.
    PackedMoveByteMask = 0xd7,
    PackedShiftRightLogicalWord = 0xd1,
    /// Shifts each word towards the low end by a count a second vector
    /// carries, filling with the sign.
    ///
    /// Stated apart from [`Self::PackedShiftRightLogicalWord`] because the
    /// fill is the opcode here: the two read their count the same way and
    /// answer differently for every word whose high bit is set, so a row
    /// that meant the sign and wrote the other byte would answer zero where
    /// it meant minus one.
    PackedShiftRightArithmeticWord = 0xe1,
    /// Shifts each word towards the high end by a count a second vector
    /// carries.
    PackedShiftLeftLogicalWord = 0xf1,
    /// Narrows each word of two vectors to a byte, holding at the ends of
    /// what a byte reads as signed.
    ///
    /// Stated apart from [`Self::PackedPackUnsignedWordToByte`] because what
    /// a word outside a byte's range answers is the opcode here: this one
    /// holds at minus one hundred and twenty-eight and at one hundred and
    /// twenty-seven, and that one holds at zero and at two hundred and
    /// fifty-five.
    PackedPackSignedWordToByte = 0x63,
    /// The group that shifts each word by a count the instruction carries,
    /// whose member is named by [`PackedShiftExtension`].
    ///
    /// Stated apart from the shifts above, which read their count out of a
    /// second vector: this one byte is the whole group and the operand
    /// byte's register field says which member of it, so the two spell
    /// different instructions and naming one at the other's byte would
    /// answer a shift nobody asked for.
    PackedShiftWordByImmediate = 0x71,
    /// Interleaves the low bytes of two vectors.
    PackedInterleaveLowByte = 0x60,
    /// Interleaves the low words of two vectors.
    PackedInterleaveLowWord = 0x61,
    /// Interleaves the low doublewords of two vectors.
    PackedInterleaveLowDoubleword = 0x62,
    /// Interleaves the low quadwords of two vectors.
    PackedInterleaveLowQuadword = 0x6c,
    /// Raises the invalid-opcode exception, and reaches nothing after it.
    ///
    /// The one instruction of this processor whose whole meaning is that
    /// control does not continue. A row that has to stop a guest writes this
    /// and not a return: a return hands the caller the next instruction after
    /// the call, and a caller that was never written to read a status carries
    /// on with whatever the call was supposed to have produced still
    /// unproduced. What follows this byte is never reached, so there is
    /// nothing for a caller to carry on with.
    ///
    /// It is two bytes and it is the shortest such instruction this processor
    /// has, which matters where every stopped site in an image writes one.
    Undefined = 0x0b,
}

impl Escaped {
    /// The byte this opcode is, which follows [`escape`].
    #[inline]
    #[must_use]
    pub(crate) fn byte(self) -> u8 {
        u8::from(self)
    }

    /// The byte this opcode is when a condition is folded into its own low
    /// bits.
    #[inline]
    #[must_use]
    pub(crate) fn conditioned(self, conditioned: Conditioned) -> u8 {
        u8::from(self) | u8::from(conditioned.condition)
    }

    /// The byte this opcode is when the register it names is folded into its
    /// own low bits.
    ///
    /// The two-byte space's own [`Primary::folded`]: one opcode here carries
    /// a register in its low bits rather than in an operand byte, the upper
    /// half of the file is still named by the prefix, and so the fold takes
    /// the low three bits and the caller writes the prefix beside it.
    #[inline]
    #[must_use]
    pub(crate) fn folded(self, folded: Folded) -> u8 {
        u8::from(self) | folded.register.field().bits
    }
}

/// The condition one opcode carries in its own low bits.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Conditioned {
    /// The condition the opcode's low bits name.
    pub(crate) condition: Condition,
}

/// One condition the flags may be read under.
///
/// The discriminant is the number the opcode folds into its own low bits, and
/// it appears nowhere else.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, IntoPrimitive, TryFromPrimitive,
)]
#[repr(u8)]
pub(crate) enum Condition {
    /// The last comparison overflowed.
    Overflow = 0x0,
    /// The last comparison did not overflow.
    NoOverflow = 0x1,
    /// Below, reading both as unsigned.
    Below = 0x2,
    /// Not below, reading both as unsigned.
    NotBelow = 0x3,
    /// The two were equal.
    Equal = 0x4,
    /// The two were not equal.
    NotEqual = 0x5,
    /// Not above, reading both as unsigned.
    NotAbove = 0x6,
    /// Above, reading both as unsigned.
    Above = 0x7,
    /// The answer's high bit was set.
    Sign = 0x8,
    /// The answer's high bit was clear.
    NoSign = 0x9,
    /// The answer had an even number of set bits in its low byte.
    ParityEven = 0xa,
    /// The answer had an odd number of set bits in its low byte.
    ParityOdd = 0xb,
    /// Less, reading both as signed.
    Less = 0xc,
    /// Not less, reading both as signed.
    NotLess = 0xd,
    /// Not greater, reading both as signed.
    NotGreater = 0xe,
    /// Greater, reading both as signed.
    Greater = 0xf,
}

/// One opcode of this processor's three-byte space.
///
/// Every one of these is written with [`escape`] and then
/// [`Escaped::ThreeByteSpace`] ahead of it. A separate type from [`Escaped`]
/// because the two spaces number their opcodes separately: the same byte
/// names one instruction after two bytes of prefix and another after three,
/// and a single type standing for both would let a site reach one by naming
/// the other.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, IntoPrimitive, TryFromPrimitive,
)]
#[repr(u8)]
pub(crate) enum Ternary {
    /// Rounds a single-precision float the way a byte after the operands
    /// names.
    RoundSingle = 0x0a,
    /// Rounds a double-precision float the way a byte after the operands
    /// names.
    RoundDouble = 0x0b,
}

impl Ternary {
    /// The byte this opcode is, which follows [`Escaped::ThreeByteSpace`].
    #[inline]
    #[must_use]
    pub(crate) fn byte(self) -> u8 {
        u8::from(self)
    }
}

/// One opcode of the three-byte space whose instructions carry no byte after
/// their operands.
///
/// Every one of these is written with [`escape`] and then
/// [`Escaped::BinaryThreeByteSpace`] ahead of it. A separate type from
/// [`Ternary`] for the reason [`Ternary`] is a separate type from
/// [`Escaped`]: the two three-byte spaces number their opcodes separately, so
/// the same byte names one instruction in each, and a single type standing
/// for both would let a site reach one by naming the other.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, IntoPrimitive, TryFromPrimitive,
)]
#[repr(u8)]
pub(crate) enum Binary {
    /// Rearranges the bytes of the register field's vector, taking for each
    /// byte of it the byte of itself that the memory field's byte in the same
    /// place names, and writing zero wherever that naming byte's highest bit
    /// stands.
    ///
    /// The naming byte's highest bit is what makes this spell a row whose
    /// bytes come from two vectors: a byte it must not take from this vector
    /// is named with that bit set, so the instruction writes nothing there
    /// and the other vector's answer is free to stand in its place.
    PackedShuffleByte = 0x00,
}

impl Binary {
    /// The byte this opcode is, which follows
    /// [`Escaped::BinaryThreeByteSpace`].
    #[inline]
    #[must_use]
    pub(crate) fn byte(self) -> u8 {
        u8::from(self)
    }
}

/// One reading a float comparison may be taken under.
///
/// The discriminant is the number the byte after the operands carries, and it
/// appears nowhere else. Each name says what the comparison answers *and*
/// what it answers where one side is not a number, because those are one
/// question here rather than two: the ordered readings answer nothing at such
/// a value and the unordered ones answer everything.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, IntoPrimitive, TryFromPrimitive,
)]
#[repr(u8)]
pub(crate) enum FloatPredicate {
    /// The two are equal, which nothing that is not a number is to anything.
    Equal = 0x0,
    /// The left is below the right, and neither is other than a number.
    Less = 0x1,
    /// The left is at or below the right, and neither is other than a number.
    LessOrEqual = 0x2,
    /// One of the two is not a number.
    Unordered = 0x3,
    /// The two differ, which everything does from a value that is not a
    /// number.
    NotEqual = 0x4,
    /// The left is not below the right, or one of them is not a number.
    NotLess = 0x5,
    /// The left is neither at nor below the right, or one of them is not a
    /// number.
    NotLessOrEqual = 0x6,
    /// Neither of the two is other than a number.
    Ordered = 0x7,
}

impl FloatPredicate {
    /// The byte this predicate is.
    #[inline]
    #[must_use]
    pub(crate) fn byte(self) -> u8 {
        u8::from(self)
    }
}

/// Which way a rounding instruction sends a value that lies between two whole
/// ones.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, IntoPrimitive, TryFromPrimitive,
)]
#[repr(u8)]
pub(crate) enum RoundingMode {
    /// To the nearer whole one, and to the even one where two are equally
    /// near.
    Nearest = 0x0,
    /// Down, toward the values below every number.
    Down = 0x1,
    /// Up, toward the values above every number.
    Up = 0x2,
    /// Toward nothing, which drops what lies past the point.
    Zero = 0x3,
}

/// Which bit of a rounding instruction's trailing byte keeps it from raising
/// the flag a rounded value would otherwise raise.
///
/// A rounding row is asked for a whole number and not for a report that the
/// value it was handed was not one, so the flag is silenced. Stated as the
/// bit it is rather than folded into each [`RoundingMode`], because the mode
/// and the silence are two facts and a mode added beside the four would have
/// to remember to carry it.
#[inline]
#[must_use]
const fn rounding_silent_bit() -> u32 {
    3
}

/// The byte a rounding instruction carries after its operands.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct RoundingImmediate {
    /// Which way a value between two whole ones is sent.
    pub(crate) mode: RoundingMode,
}

impl RoundingImmediate {
    /// The byte this rounding is.
    #[inline]
    #[must_use]
    pub(crate) fn byte(self) -> u8 {
        u8::from(self.mode) | (1 << rounding_silent_bit())
    }
}

/// One prefix an instruction of the two-byte space is told apart by.
///
/// These occupy the place a prefix does and mean an opcode rather than a
/// prefix, which is why they are named for the operation they select rather
/// than for what they once were.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, IntoPrimitive, TryFromPrimitive,
)]
#[repr(u8)]
pub(crate) enum Selector {
    /// Selects the packed double-precision spelling.
    PackedDouble = 0x66,
    /// Selects the scalar double-precision spelling.
    ScalarDouble = 0xf2,
    /// Selects the scalar single-precision spelling.
    ScalarSingle = 0xf3,
}

impl Selector {
    /// The byte this selector is.
    #[inline]
    #[must_use]
    pub(crate) fn byte(self) -> u8 {
        u8::from(self)
    }
}

/// The prefix that makes the instruction after it indivisible.
#[inline]
#[must_use]
pub(crate) const fn lock() -> u8 {
    0xf0
}

/// The prefix that makes a bit-scanning opcode count rather than scan.
///
/// Three opcodes of the two-byte space carry two instructions apiece, told
/// apart by this byte. Without it they scan for a set bit and say nothing at
/// all about a word that has none; with it they count, and a word of nothing
/// counts to the width. The counting spelling is the one a guest's rows
/// mean, because a guest asks what a word of nothing counts and the scanning
/// spelling has no answer to give.
///
/// [`Escaped::CountSetBits`] has no scanning spelling at all and is reached
/// only through this byte, which is why the byte is named here rather than
/// left for each row to write: an opcode that cannot be spelled without a
/// prefix is an opcode whose prefix is part of naming it.
///
/// Stated apart from [`repeat`] and from [`Selector`] though all three are
/// the same byte, for the reason those two are stated apart from each other.
/// A site reaching this one through the string prefix would be saying
/// "repeat" about an instruction that runs once, and a site reaching it
/// through the selector would be naming a floating-point precision to count
/// the set bits of an integer.
#[inline]
#[must_use]
pub(crate) const fn counting() -> u8 {
    0xf3
}

/// The prefix that makes the operands of the instruction after it two bytes
/// wide.
///
/// Stated apart from [`Selector`] even though the two are the same byte, for
/// the reason [`repeat`] is stated apart from it: before an opcode of the
/// two-byte space that byte selects a packed spelling, and before one of the
/// one-byte space it narrows the operands to a word. A row that reached the
/// narrowing through the selector would be naming a floating-point choice to
/// write two bytes of an integer.
#[inline]
#[must_use]
pub(crate) const fn operand_word() -> u8 {
    0x66
}

/// The prefix that runs a string operation until the counter reaches nothing.
///
/// It also stops early where the operation it carries compares — the
/// comparing spelling repeats only while the two bytes agree — so one prefix
/// serves the copy, the fill and the comparison, and which of the two rules
/// applies is the opcode's and not this byte's.
///
/// Stated apart from [`Selector`] even though the two are the same byte.
/// Before an opcode of the two-byte space that byte selects a scalar
/// spelling, and before one of these it repeats: a site that reached the
/// repetition through the selector would be naming a floating-point choice to
/// copy bytes.
#[inline]
#[must_use]
pub(crate) const fn repeat() -> u8 {
    0xf3
}

/// One byte written on its own.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Byte {
    /// The byte itself.
    pub(crate) value: u8,
}

/// One byte of displacement written after an operand byte.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct DisplacementByte {
    /// The displacement itself.
    pub(crate) value: i8,
}

/// Four bytes of displacement written after an operand byte.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct DisplacementDoubleword {
    /// The displacement itself.
    pub(crate) value: i32,
}

/// One byte of immediate written after an instruction.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct ImmediateByte {
    /// The immediate itself.
    pub(crate) value: i8,
}

/// Four bytes of immediate written after an instruction.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct ImmediateDoubleword {
    /// The immediate itself.
    pub(crate) value: i32,
}

/// Eight bytes of immediate written after an instruction.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct ImmediateQuadword {
    /// The immediate itself.
    pub(crate) value: i64,
}

/// One lane of a vector register, as an instruction names it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Lane {
    /// Which lane of the register.
    pub(crate) index: u8,
}

/// The address one instruction forms, as a base register and a displacement.
///
/// The mode the operand byte carries is read off the displacement rather than
/// chosen by a caller, so an instruction never announces four bytes of
/// displacement and writes one.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Memory {
    /// The register the address is formed from.
    pub(crate) base: Register,
    /// How far from that register the address sits.
    pub(crate) displacement: i32,
}

impl Memory {
    /// How the operand byte reads this address.
    ///
    /// A base whose low three bits name the stack pointer is read as a scaled
    /// index rather than as itself, so such an address always carries a
    /// scaled index byte; and a base whose low three bits name the base
    /// pointer has no displacement-free spelling, so such an address always
    /// carries at least one byte of displacement.
    #[inline]
    #[must_use]
    pub(crate) fn mode(self) -> Mode {
        let spelled = self.displacement == i32::default()
            && self.base.field() != Register::Rbp.field();
        match i8::try_from(self.displacement) {
            Ok(_) => match spelled {
                true => Mode::Indirect,
                false => Mode::DisplacementByte,
            },
            Err(_) => Mode::DisplacementDoubleword,
        }
    }

    /// Whether the address needs a scaled index byte to be spelled at all.
    #[inline]
    #[must_use]
    pub(crate) fn indexed(self) -> Presence {
        match self.base.field() == Register::Rsp.field() {
            true => Presence::Written,
            false => Presence::Omitted,
        }
    }
}

/// The host register the guest register file is entered through.
///
/// A role and not a number. Every site that wants the file calls this, so the
/// register the file lives in moves in one place, and a site that wanted some
/// other register cannot reach this one by writing a figure that happens to
/// match.
#[inline]
#[must_use]
pub(crate) const fn register_file() -> Register {
    Register::Rdi
}

/// One slot of the guest register file, named by the register that indexes it.
///
/// One named field and not a bare register, so a second thing added beside it
/// cannot be filled by this one's value.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Slot {
    /// The guest register whose cell of the file is wanted.
    pub(crate) guest: GuestRegister,
}

/// The address one slot of the guest register file sits at.
///
/// The file is one run of machine words reached through [`register_file`],
/// and where a slot sits in it is the register's own number times the width
/// of a word — both read from something that answers rather than written as a
/// figure, so a file that changes width or moves register moves here and
/// nowhere else.
///
/// # Why a guest register is named in the alphabet
///
/// It is not a registry row. What a *row* means — which of its operands is an
/// address, how wide it reads, where a body is placed — stays above this
/// module and always did. Where a guest register lives is the other kind of
/// fact: it is this machine's own layout for the file it was lent, it is
/// spelled in this processor's addressing and nothing else, and an
/// architecture added beside this one answers it differently. So it stands
/// with [`register_file`], which is the same fact said one register earlier.
///
/// # A piece, and never a frame
///
/// It writes no byte and names no instruction. A row calls it to say *which
/// address* it wants and then spells its own instruction around the answer;
/// this cannot know which row asked and has nothing to branch on if it did.
#[inline]
pub(crate) fn slot(slot: Slot) -> Result<Memory> {
    let Slot { guest } = slot;
    let stride = i32::try_from(word_bytes()).map_err(|_| {
        error!(
            Unsupported,
            "one machine word is {} bytes, which is further than an address \
             reaches from its base",
            word_bytes()
        )
    })?;
    let Some(displacement) = i32::from(guest.number()).checked_mul(stride)
    else {
        bail!(
            Unsupported,
            "the guest register numbered {} sits further into the file than \
             an address reaches from its base",
            guest.number()
        )
    };
    Ok(Memory {
        base: register_file(),
        displacement,
    })
}

/// One slot of the guest's floating bank, named by the register that indexes
/// it.
///
/// A type of its own beside [`Slot`] and not a second use of it, because the
/// two banks are two runs of the same file: a floating register read against
/// the integer run reaches the cell an integer register of that number
/// occupies, which is the overlap [`crate::file::Region`] was written to make
/// unspellable, and one struct standing for both banks would put it back.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct FloatingSlot {
    /// The guest floating register whose cell of the file is wanted.
    pub(crate) guest: GuestRegister,
}

/// The address one slot of the guest's floating bank sits at.
///
/// [`slot`] one bank further in. Where the bank begins is read off
/// [`crate::file::Region`], which is the one place this machine's file layout
/// is written, and how far into it a register sits is that register's own
/// number times the width of a machine word — the same stride the integer
/// bank is laid out in, because the bank holds one word per register and says
/// so there. A file whose banks move moves here with them, and there is no
/// figure standing beside the map for the two to disagree about.
///
/// # A piece, and never a frame
///
/// It writes no byte and names no instruction, for the reason [`slot`] does
/// not: a row calls it to say which address it wants and spells its own
/// instruction around the answer.
#[inline]
pub(crate) fn floating_slot(floating: FloatingSlot) -> Result<Memory> {
    let FloatingSlot { guest } = floating;
    let stride = i32::try_from(word_bytes()).map_err(|_| {
        error!(
            Unsupported,
            "one machine word is {} bytes, which is further than an address \
             reaches from its base",
            word_bytes()
        )
    })?;
    let bank = i32::try_from(Region::Floating.offset()).map_err(|_| {
        error!(
            Unsupported,
            "the guest's floating bank begins {} bytes into the file, which \
             is further than an address reaches from its base",
            Region::Floating.offset()
        )
    })?;
    let Some(into_bank) = i32::from(guest.number()).checked_mul(stride) else {
        bail!(
            Unsupported,
            "the guest floating register numbered {} sits further into its \
             bank than an address reaches from its base",
            guest.number()
        )
    };
    let Some(displacement) = bank.checked_add(into_bank) else {
        bail!(
            Unsupported,
            "the guest floating register numbered {} sits further into the \
             file than an address reaches from its base",
            guest.number()
        )
    };
    Ok(Memory {
        base: register_file(),
        displacement,
    })
}

/// One slot of the guest's vector bank, named by the register that indexes
/// it.
///
/// A type of its own beside [`Slot`] and [`FloatingSlot`] for the reason
/// those two stand apart from each other: the three banks are three runs of
/// one file, a vector register read against either of the narrower runs
/// reaches a cell some other register occupies, and one struct standing for
/// all three would put that overlap back.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct VectorSlot {
    /// The guest vector register whose cell of the file is wanted.
    pub(crate) guest: GuestRegister,
}

/// The address one slot of the guest's vector bank sits at.
///
/// [`floating_slot`] one bank further in, and one stride wider: this bank
/// holds a whole vector per register rather than a word, so the stride is
/// [`vector_bytes`] and where the bank begins is read off
/// [`crate::file::Region`], which is the one place this machine's file
/// layout is written.
///
/// # Why the bank is reached and not held
///
/// This processor names sixteen vector registers and the format names
/// thirty-two per bank, so the bank does not fit in the silicon whatever is
/// done with it: a machine holding guest vector registers in the chip's own
/// would have to say, of each row, whether that row's registers were among
/// the ones it held — and a row that asks such a question is a row with a
/// branch in it. The chip's registers are therefore this machine's own
/// working registers, named by [`vector_scratch`] and its neighbours, and
/// the bank the guest addresses stays where the rest of the file is. No slot
/// is dug for it: the run already exists and every other bank is reached the
/// same way.
///
/// # A piece, and never a frame
///
/// It writes no byte and names no instruction, for the reason [`slot`] does
/// not: a row calls it to say which address it wants and spells its own
/// instruction around the answer.
#[inline]
pub(crate) fn vector_slot(vector: VectorSlot) -> Result<Memory> {
    let VectorSlot { guest } = vector;
    let stride = i32::try_from(vector_bytes()).map_err(|_| {
        error!(
            Unsupported,
            "one vector is {} bytes, which is further than an address reaches \
             from its base",
            vector_bytes()
        )
    })?;
    let bank = i32::try_from(Region::Vector.offset()).map_err(|_| {
        error!(
            Unsupported,
            "the guest's vector bank begins {} bytes into the file, which is \
             further than an address reaches from its base",
            Region::Vector.offset()
        )
    })?;
    let Some(into_bank) = i32::from(guest.number()).checked_mul(stride) else {
        bail!(
            Unsupported,
            "the guest vector register numbered {} sits further into its bank \
             than an address reaches from its base",
            guest.number()
        )
    };
    let Some(displacement) = bank.checked_add(into_bank) else {
        bail!(
            Unsupported,
            "the guest vector register numbered {} sits further into the file \
             than an address reaches from its base",
            guest.number()
        )
    };
    Ok(Memory {
        base: register_file(),
        displacement,
    })
}

/// The host register the base of the guest's linear memory sits in.
#[inline]
#[must_use]
pub(crate) const fn linear_memory() -> Register {
    Register::Rsi
}

/// The host register this machine forms its own intermediate answers in.
#[inline]
#[must_use]
pub(crate) const fn scratch() -> Register {
    Register::Rax
}

/// The host register a record spends a word of stack on where its seats
/// leave the stack off the boundary a call needs.
///
/// The eleventh, because what the word carries is never read and the
/// platform lets a callee destroy it: this machine holds nothing in it
/// between rows, and [`answer`] cannot serve because a return writes the
/// status into it before the stack is given back.
#[inline]
#[must_use]
pub(crate) const fn padding() -> Register {
    Register::R11
}

/// The host register this machine forms an address in.
///
/// [`scratch`] is one register, and a row that reaches the guest's memory
/// holds two things at once: where it is writing and what it is writing
/// there. This is the first of those, and it is a role of its own rather
/// than a second use of [`scratch`] because a row that folded the two would
/// have formed its address and then written over it.
///
/// It stands outside [`HELD`], so a guest register is never what a row finds
/// here; and it is one of the registers this platform lets a body destroy, so
/// a row that writes it writes it and nothing else. It was a preserved
/// register once, and every row that formed an address paid a push and a pop
/// for the promise — one hundred and eighty-eight thousand pairs in one
/// image, seven and a half of every hundred instructions the guest ran — for
/// a value no row read across a row boundary.
#[inline]
#[must_use]
pub(crate) const fn address_scratch() -> Register {
    Register::R11
}

/// The host register the guest's frame pointer sits in.
#[inline]
#[must_use]
pub(crate) const fn guest_frame() -> Register {
    Register::Rbp
}

/// The host register the machine's own stack is reached through.
///
/// Named and not spelled: every row that moves the stack moves it through a
/// push or a pop, and those two carry the register in the opcode itself
/// rather than in an operand byte, so no body here writes this number. What
/// reads it is the canary that holds the roles apart, which is the one place
/// the answer has to exist for.
#[inline]
#[must_use]
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "a push and a pop carry this register in the opcode, so the \
                  role is held by a canary rather than written by a row"
    )
)]
pub(crate) const fn host_stack() -> Register {
    Register::Rsp
}

/// The host register a body leaves its status in when it returns.
///
/// Not this machine's choice either: a body is entered by the process that
/// holds it, so what it answers in is the calling convention this platform
/// runs, and a body that answered somewhere else would be read as whatever
/// that register happened to hold. Stated apart from [`quotient`] even though
/// both are the accumulator today, because they are two different facts —
/// one is what a division is obliged to write into, the other is what a
/// caller is obliged to read — and a machine that folded them would follow
/// one of them when the other moved.
#[inline]
#[must_use]
pub(crate) const fn answer() -> Register {
    Register::Rax
}

/// The host register a variable shift is obliged to read its count from.
///
/// Not a choice this machine makes: the encoding of a shift by a register
/// names no register at all, so the count is wherever the instruction says it
/// is.
#[inline]
#[must_use]
pub(crate) const fn shift_count() -> Register {
    Register::Rcx
}

/// The host register a repeated string operation counts down.
///
/// Not a choice this machine makes. The encoding of a string operation names
/// no register at all — the counter, the source and the destination are all
/// implicit — so a body spelling one puts its values where the instruction
/// already reads them. Stated apart from [`shift_count`] though both are the
/// counter today, because they are two obligations of two different
/// instructions and a machine that folded them would follow one when the
/// other moved.
#[inline]
#[must_use]
pub(crate) const fn string_count() -> Register {
    Register::Rcx
}

/// The host register a repeated string operation reads through.
///
/// It is the register [`linear_memory`] is also held in, and that is why a
/// row spelling a string operation saves the memory base before it writes
/// here and restores it after: the two roles want the same register at the
/// same time, one because this machine chose it and one because the encoding
/// gives no choice.
#[inline]
#[must_use]
pub(crate) const fn string_source() -> Register {
    Register::Rsi
}

/// The host register a repeated string operation writes through.
///
/// It is the register [`register_file`] is also held in, for the reason
/// [`string_source`] collides with [`linear_memory`], and it is saved and
/// restored for the same reason.
#[inline]
#[must_use]
pub(crate) const fn string_destination() -> Register {
    Register::Rdi
}

/// The host register this machine forms a second value in.
///
/// [`scratch`] is one register and several rows hold two values at once: a
/// compare-and-exchange reads what it expects out of the accumulator and what
/// it would write out of somewhere else, and a fold spelled as a loop holds
/// the value it observed while it forms the value it would put back. This is
/// that somewhere else, and it is a role of its own rather than a second use
/// of [`scratch`] because a row that folded the two would have formed its
/// replacement over the value it was comparing against.
///
/// Unlike [`address_scratch`] it stands *inside* [`HELD`], so a guest register
/// may be what a row finds here. That is why a row writing it puts it on the
/// stack first and takes it back after, and it is the only borrowing left in
/// this emitter: what obliges it is the record, which may have seated a guest
/// register here, and not the platform, which lets a body destroy this
/// register as freely as it destroys [`address_scratch`]. No slot of the file is added
/// beside it, because a value that lived in memory for the length of a fold
/// would be the memory access this machine spends its rows avoiding.
#[inline]
#[must_use]
pub(crate) const fn second_scratch() -> Register {
    Register::Rdx
}

/// The host register a one-operand multiplication forms the high half of its
/// product in.
///
/// A multiplication whose operand byte names one value reads the other out of
/// the accumulator and answers twice a register wide, low half in the
/// accumulator and high half here. Stated apart from [`remainder`] though both
/// are the data register today, because they are two different obligations of
/// two different instructions — one is where a division leaves what it could
/// not divide, the other is where a multiplication leaves what did not fit —
/// and a row that named the remainder to reach a product's high half would be
/// writing down a fact that is not true of it.
#[inline]
#[must_use]
pub(crate) const fn product_high() -> Register {
    Register::Rdx
}

/// The host register a division writes its quotient into.
#[inline]
#[must_use]
pub(crate) const fn quotient() -> Register {
    Register::Rax
}

/// The host register a division writes its remainder into.
#[inline]
#[must_use]
pub(crate) const fn remainder() -> Register {
    Register::Rdx
}

/// The vector register this machine forms its own intermediate answers in.
#[inline]
#[must_use]
pub(crate) const fn vector_scratch() -> Vector {
    Vector::Xmm0
}

/// The vector register this machine reads a second operand out of.
#[inline]
#[must_use]
pub(crate) const fn vector_operand() -> Vector {
    Vector::Xmm1
}

/// The vector register this machine forms a mask in.
#[inline]
#[must_use]
pub(crate) const fn vector_mask() -> Vector {
    Vector::Xmm2
}

/// The host registers a guest register may be held in for the length of a
/// record.
///
/// The volatile ones come first, so a record that needs few of them buys no
/// saves at its opening.
///
/// No row reads it yet: every row this emitter has written reaches its guest
/// registers through the file in memory, and this is the pool a record's
/// opening will seat them in instead. What holds it today is the canary that
/// checks no role stands inside it and that its order follows the platform's
/// convention, which is the statement that has to be true before a seat is
/// handed out.
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "the pool a record's opening will seat guest registers in, \
                  held today by the canary over the roles and the order"
    )
)]
pub(crate) const HELD: [Register; 10] = [
    Register::Rcx,
    Register::Rdx,
    Register::R8,
    Register::R9,
    Register::R10,
    Register::Rbx,
    Register::R12,
    Register::R13,
    Register::R14,
    Register::R15,
];

/// The host registers a guest register is seated in for the length of one
/// record.
///
/// A prefix of [`HELD`] and not the whole of it, because that pool was
/// written for a record's opening that saves what it takes and this one saves
/// nothing. Three of `HELD`'s first five carry roles a row reaches for
/// without announcing it — [`shift_count`] is where a shift reads its count,
/// [`second_scratch`], [`product_high`] and [`remainder`] are all one
/// register — and a residence seated in one of those would be overwritten in
/// the middle of a body by a row that never said so.
///
/// What is left is the three a call may destroy and no row of this emitter
/// names outside a call: the write-back a residence already owes at a call
/// covers the destruction, and a record's opening spends no byte saving them.
/// Three of `HELD`'s ten. `%rcx` and `%rdx` are out because they carry roles
/// a row reaches for without announcing it — a shift reads its count out of
/// [`shift_count`], and [`second_scratch`], [`product_high`] and
/// [`remainder`] are all one register — and the five preserved ones are out
/// because a record of this machine opens no frame and would have to buy a
/// save and a restore for each.
///
/// What is left is the three a call may destroy. `%r8` and `%r9` are named by
/// exactly one row, the four-argument call, and that row marks every seat
/// stale at its head before it forms a single argument, so what it writes
/// there is written over nothing. `%r10` is named by no row at all.
/// One register and not three, and the count is a measurement. `%rcx` and
/// `%rdx` carry roles a row reaches for without announcing it — a shift reads
/// its count out of [`shift_count`], and [`second_scratch`], [`product_high`]
/// and [`remainder`] are all one register — and the five preserved ones would
/// each cost a save and a restore in a record that opens no frame.
///
/// That left `%r8`, `%r9` and `%r10`, and the first two are a miscompile.
/// The four-argument call names them, and it names them *between* the point
/// it marks every seat stale and the point it reads them back: a seat served
/// after the argument move and before the call reads what the argument put
/// there. Seated in `%r8` and `%r9`, `copy-4-kib` and `epipe-stage-1` both
/// stopped on a signal; seated in `%r10` alone, all seven names answer
/// exactly what they answer with no seat at all.
/// **Why the other five are the preserved bank and not more scratch.** A
/// seat the record writes holds a value the cell does not, so it owes the
/// cell a write wherever somebody else could read it — and a caller-saved
/// register owes a second thing beside that: the callee destroys it, so
/// every call costs a write out and a read back whatever the debt is. The
/// five the platform makes the *callee* preserve owe neither. Measured over
/// the two hot bodies of this image, `%rbx` and `%r12` through `%r15` are
/// referenced **zero** times on either arm, `Dlmalloc::malloc` calls nothing
/// at all and `Dlmalloc::free` calls once, so what a record spends on them
/// is one push where it opens and one pop where it returns.
///
/// The first seat is still `%r10` and still caller-saved, because the offer
/// is ordered unwritten first and the unwritten cell is read back after a
/// call for one instruction and never written at all.
/// # What the preserved bank buys
///
/// Every cell the walk calls written is seated [`Home::Register`] in one of
/// the five, and the file traffic of the two hot bodies falls by three
/// thousand two hundred and eleven: `Dlmalloc::free` from 1,334 touches to
/// 505 and `Dlmalloc::malloc` from 4,448 to 2,066, against 110 and 173 more
/// instructions. The object goes from 18,690,032 bytes with no seat to
/// 18,644,976, and the two bodies from 12,354 and 39,184 to 11,460 and
/// 34,580.
///
/// Two things had to stand first and both are values rather than guesses.
/// The debt is owed at [`Leaving::Flow`], [`Leaving::Indirect`] and
/// [`Leaving::Body`] and **not** at [`Leaving::Landing`]: paying it at all
/// sixty-four transfer rows put 1,140 instructions into the two bodies and
/// pushed the object to 20,127,728, past the arm with no seat at all. And a
/// record that pushes an odd number of the five stands eight bytes off the
/// boundary the platform requires at a call, which is what
/// [`Assembler::padding`] answers.
///
/// [`Assembler::padding`]: Assembler::padding
pub(crate) const RESIDENCE: [Register; 6] = [
    Register::R10,
    Register::Rbx,
    Register::R12,
    Register::R13,
    Register::R14,
    Register::R15,
];

/// How many guest registers one record may seat.
///
/// Read off [`RESIDENCE`] rather than written beside it, so the pool is the
/// one statement of the width.
#[inline]
#[must_use]
pub(crate) const fn residence() -> usize {
    RESIDENCE.len()
}

/// Whether a host register a seat sits in is one the record has to give back
/// to whoever entered it.
///
/// A closed pair and never a `bool`, so the site that reads it says which of
/// the two it meant.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Keeping {
    /// The platform lets a callee destroy it, so a record that seats it owes
    /// its caller nothing and spells no push.
    Free,
    /// The platform makes the callee preserve it, so a record that seats it
    /// pushes it where it opens and pops it where it returns.
    Owed,
}

/// Whether the registers a record pushes leave the host stack where the
/// platform requires it at a call.
///
/// A closed pair and never a `bool`, so the site that reads it says which of
/// the two it meant.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Padding {
    /// An even number is pushed, so the stack stands where the record was
    /// entered with it and every call this body makes is aligned.
    Even,
    /// An odd number is pushed, so one more word is spent to put the stack
    /// back on the boundary a call needs.
    Odd,
}

/// Which of the two one host register is.
///
/// Written as a walk over the closed set of this processor's registers, so a
/// register added beside these is named here by the compiler rather than
/// falling to a wildcard that would have let a record destroy its caller's.
#[inline]
#[must_use]
pub(crate) const fn keeping(register: Register) -> Keeping {
    match register {
        Register::Rbx
        | Register::Rbp
        | Register::R12
        | Register::R13
        | Register::R14
        | Register::R15 => Keeping::Owed,
        Register::Rax
        | Register::Rcx
        | Register::Rdx
        | Register::Rsp
        | Register::Rsi
        | Register::Rdi
        | Register::R8
        | Register::R9
        | Register::R10
        | Register::R11 => Keeping::Free,
    }
}

/// Whether an access through the guest's linear memory is spelled as one
/// indexed instruction or as an addition and an access.
///
/// A closed pair and never a `bool`, so the site that reads it says which of
/// the two it meant.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Folding {
    /// One instruction, the base of the memory and the guest's address named
    /// together in the scaled index byte.
    Indexed,
    /// Two: the base is added into the register holding the guest's address,
    /// and the access is spelled against that register alone.
    Added,
}

/// One access this machine makes through the guest's linear memory.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Reached {
    /// The opcode the access is spelled with.
    pub(crate) primary: Primary,
    /// How wide the value the access moves is.
    pub(crate) size: OperandSize,
    /// The host register the value is read out of or written into.
    pub(crate) value: Register,
    /// The host register the guest's own address stands in.
    pub(crate) address: Register,
    /// How far from the guest's address the access sits.
    pub(crate) displacement: i32,
}

/// Whether a record takes an odd number of the bank it has to give back.
///
/// A closed pair and never a `bool`, so the site that reads it says which of
/// the two it meant.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Banking {
    /// It does not: the last seat of an odd bank is left empty, and
    /// [`Assembler::aligns`] spells nothing.
    Evened,
    /// It takes every seat the offer reaches, and pays the word where the
    /// count comes out odd.
    Whole,
}

/// One record's offer, and whether this machine evens the bank it takes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Evening {
    /// Whether an odd bank is evened.
    pub(crate) banking: Banking,
    /// How many seats the record offers.
    pub(crate) offered: usize,
}

/// How many of the first registers of [`RESIDENCE`] the platform makes the
/// callee give back.
///
/// Read off the pool and [`keeping`] rather than written down, so a pool
/// reordered or widened is answered by this walk and not by a number that
/// would have gone stale beside it.
#[inline]
#[must_use]
pub(crate) fn owing(taken: usize) -> usize {
    let mut owed = 0_usize;
    for register in RESIDENCE.into_iter().take(taken) {
        match keeping(register) {
            Keeping::Free => (),
            Keeping::Owed => owed = owed.wrapping_add(1),
        }
    }
    owed
}

/// How many of a record's offered seats this machine takes.
///
/// **What the last seat of an odd bank actually costs.** A seat of
/// [`RESIDENCE`] the platform makes the callee give back costs a load at the
/// record's head, a push where it opens and a pop where it returns — three
/// instructions. It costs three *until the count comes out odd*, and then it
/// costs five: a record that pushed an odd number of them stands eight bytes
/// off the boundary the platform requires at a call, so [`Assembler::aligns`]
/// pushes a word carrying nothing and [`Assembler::restores`] pops it back.
///
/// Both hot bodies of this image are that record. `Dlmalloc::malloc` and
/// `Dlmalloc::free` each open with one load into the caller-saved seat, five
/// pushes and five loads into the bank, and then `push %r11` — five preserved
/// seats, an odd number, and the word is spent on every one of the two
/// thousand entries `malloc-64-uninit-1000-x` makes.
///
/// So the last seat of an odd bank is the one seat of a record that has to
/// earn five instructions rather than three, and it is also the one the walk
/// itself ranks last: [`::polytime_core::machine::Residence`] arrives worth
/// first, [`::polytime_core::machine::Seat::unwritten`] before
/// [`::polytime_core::machine::Seat::touches`], so what is dropped here is the
/// cheapest seat the record offered and never a seat somebody picked.
#[inline]
#[must_use]
pub(crate) fn evened(evening: Evening) -> usize {
    let Evening { banking, offered } = evening;
    let taken = offered.min(residence());
    match banking {
        Banking::Whole => taken,
        Banking::Evened => match owing(taken) % 2 {
            0 => taken,
            _ => taken.saturating_sub(1),
        },
    }
}

/// How many times a call site pays what its seats owe the file.
///
/// A closed pair and never a `bool`, so the site that reads it says which of
/// the two it meant.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Paying {
    /// Twice: once before the row forms the callee's arguments, and once at
    /// the transfer itself.
    Twice,
    /// Once, at the transfer, which is the only point the callee reads
    /// anything at.
    Once,
}

/// Whether a call site names the reader it hands the file to, or hands it to
/// every register there is.
///
/// A closed pair and never a `bool`, so the site that reads it says which of
/// the two it meant.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Narrowing {
    /// It names it, and a seat holding a cell past the callee's last
    /// argument owes that callee nothing.
    Named,
    /// It does not, and every leaving pays for the whole file.
    Whole,
}

/// One call site's own bound, and whether this machine is reading such bounds
/// at all.
///
/// The bound is carried as the last guest register the callee's arguments
/// occupy, and absent where the callee takes none — [`Option`] and never a
/// number standing for nothing, because a call of no arguments and a call
/// this walk could not bound are the two facts [`Reader::Nothing`] and
/// [`Reader::Whole`] are parted for.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Narrowed {
    /// Whether this machine reads a call site's bound.
    pub(crate) narrowing: Narrowing,
    /// The last guest register the callee's arguments occupy, absent where
    /// it takes none.
    pub(crate) upto: Option<GuestRegister>,
}

/// How far the body one call site enters reaches into the guest file.
///
/// **Where an opcode's own arity becomes a bound.** Every direct entry this
/// emitter writes moves the caller's arguments into the file's first
/// registers itself, one row a register, so the number of registers a callee
/// reads is the number of arguments the row carries and no lookup of the
/// callee's declaration can disagree with the rows already spelled beside
/// this call. A row that cannot say — an indirect entry, an entry into the
/// host — passes nothing and is answered [`Reader::Whole`], which is what
/// [`owed`] answers [`housed`](::polytime_core::machine::housed) for arm for arm.
#[inline]
#[must_use]
pub(crate) const fn narrowed(narrowed: Narrowed) -> Reader {
    let Narrowed { narrowing, upto } = narrowed;
    match (narrowing, upto) {
        (Narrowing::Whole, _) => Reader::Whole,
        (Narrowing::Named, None) => Reader::Nothing,
        (Narrowing::Named, Some(last)) => Reader::Upto(last),
    }
}

/// One reader a leaving hands the file to, and what the host register a seat
/// sits in does across that leaving.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Narrowable {
    /// Whether the platform makes the body entered give the host register
    /// back.
    pub(crate) keeping: Keeping,
    /// The guest register whose cell the debt is about.
    pub(crate) cell: GuestRegister,
    /// How far the body entered reaches into the guest file.
    pub(crate) reader: Reader,
}

/// Whether a cell's debt is one a bound on the reader may forgive at all.
///
/// A closed pair and never a `bool`, so the site that reads it says which of
/// the two it meant.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Forgiving {
    /// It is: the cell is one of the working registers below the bank, which
    /// no body entered may keep and every body entered writes before it
    /// reads.
    Allowed,
    /// It is not, whatever the bound says.
    Never,
}

/// Whether a cell's debt is one a bound on the reader may forgive.
///
/// **What [`Reader::Upto`] does not say and a machine acting on it alone
/// would.** The bound counts the registers the callee's *arguments* occupy,
/// and every register above the count answers as one no road out of the call
/// can name. Two kinds of cell stand above that count and are read by every
/// callee there is.
///
/// The first is [`::polyasm_format::executable::STACK_POINTER`]. A body reads it
/// to open its own frame before it does anything else, and it is the cell the
/// hot bodies of this image read most — nine hundred and forty-nine times in
/// `Dlmalloc::malloc` and two hundred and sixty-nine in `Dlmalloc::free`,
/// which is why it is the first seat both of them take. A machine that
/// forgave its write-back would hand every callee the stack pointer of some
/// earlier moment.
///
/// The second is the bank [`::polyasm_format::saved::naming`] carves out of
/// the file's upper half. The promise a caller collects there is the callee's
/// own frame-save word, and a callee that promises reads the cell to save it
/// before it writes anything of its own. A cell in the bank is therefore read
/// by the very body the bound says cannot name it.
///
/// What is left is the working half below the bank and above the arguments,
/// and that is the whole of what a bound may forgive. The five seats a call
/// of this image writes back are `R11` through `R15`, every one of them
/// there.
///
/// [`::polyasm_format::saved::naming`] answers nothing for both kinds — the
/// bank's floor is below every working register and the stack pointer is the
/// one hole carved in the bank itself — so the two are asked apart here
/// rather than read off one answer that means two things.
#[inline]
#[must_use]
pub(crate) fn forgiving(cell: GuestRegister) -> Forgiving {
    match (
        ::polyasm_format::saved::naming(cell),
        cell == ::polyasm_format::executable::STACK_POINTER,
    ) {
        (Some(_), _) | (None, true) => Forgiving::Never,
        (None, false) => Forgiving::Allowed,
    }
}

/// How far a reader reaches for one seat, once what the leaving does to the
/// host register the seat sits in is taken into account.
///
/// **The miscompile a narrowing walks into where this is not asked.** A debt
/// forgiven is a cell left holding the elder value and a register left
/// holding the true one, and that trade is only a trade where the register
/// survives the leaving. Five of [`RESIDENCE`] are registers the platform
/// makes the callee give back and they do survive it; [`Register::R10`] is
/// not, and a callee destroys it. Forgiving its debt would leave the true
/// value in neither place — the cell unwritten because the reader was said
/// not to reach it, the register overwritten because the platform let the
/// callee have it — and every road past the call would read a number nobody
/// wrote.
///
/// So a seat this machine cannot keep across the leaving keeps paying
/// whatever the reader reads, and the narrowing reaches exactly the seats it
/// can be true for.
#[inline]
#[must_use]
pub(crate) fn narrowable(narrowable: Narrowable) -> Reader {
    let Narrowable {
        keeping,
        cell,
        reader,
    } = narrowable;
    match (keeping, forgiving(cell)) {
        (Keeping::Free, _) | (Keeping::Owed, Forgiving::Never) => {
            Reader::Whole
        }
        (Keeping::Owed, Forgiving::Allowed) => reader,
    }
}

/// Whether this machine takes the seats a record offers it.
///
/// A closed pair and never a `bool`, so the site that reads it says which of
/// the two it meant.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Residency {
    /// Every register a record offers is seated.
    Offered,
    /// None is, and every cell is read and written where the file holds it.
    Refused,
}

/// Whether the host register a seat holds still carries what its cell does.
///
/// A closed pair and never a `bool`, so the site that reads it says which of
/// the two it meant.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Freshness {
    /// The register carries the cell's value, so a read may be served from
    /// it.
    Fresh,
    /// It does not, so a read is spelled against the cell until the register
    /// is read back.
    Stale,
}

/// One guest register seated in a host register for the length of a record.
///
/// The cell travels as its whole address and not as a number, because that is
/// the form every row hands [`Assembler::address`] and recognising the pair
/// is the whole of what a residence does.
///
/// # Why the cell stays authoritative and the register is the copy
///
/// The other way round was written first and refused a body: a cell written
/// at half a word leaves the half above it holding what an earlier write put
/// there, and a host register written at half a word has that half cleared,
/// so a machine holding the register authoritative cannot spell a narrow
/// write at all. It refused three cells of one image and the refusal killed
/// the bake.
///
/// Held this way there is nothing to refuse. Every write is spelled against
/// the cell exactly as it was before, the cell is right on every road at
/// every point, and the register is a copy that says so or says it is stale.
/// What a residence buys is the reads, and the reads are where the whole of
/// the traffic is: the guest stack pointer is read a thousand nine hundred
/// and ninety-nine times against eight writes across the four hottest bodies
/// of this image.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Housed {
    /// The guest register whose cell the host register stands for.
    ///
    /// Carried beside the address because a debt is forgiven by *number*:
    /// [`owed`] asks whether the reader's own declaration reaches this
    /// register, and an address is a displacement that only this machine's
    /// layout can turn back into one.
    pub(crate) cell: GuestRegister,
    /// The address of the cell the host register stands for.
    pub(crate) memory: Memory,
    /// The host register that stands for it.
    pub(crate) register: Register,
    /// Whether the register still carries what the cell holds.
    pub(crate) freshness: Freshness,
    /// Whether any step of this record writes the cell.
    pub(crate) written: Written,
    /// Which of the two the value lives in.
    ///
    /// **The field the seven written cells wait on.** Every point that hands
    /// the file to somebody else used to name [`Home::CellMirrored`] where it
    /// stood, so [`housed`](::polytime_core::machine::housed) could answer [`Settled::EndedOwing`] at none of
    /// them and no seat could ever hold a value the cell did not. A seat that
    /// is [`Home::Register`] owes the cell a write at each of those points,
    /// and the owing is what lets a cell the record *writes* be seated at
    /// all: the write goes to the register, and the file learns of it once,
    /// where somebody else could read it.
    pub(crate) home: Home,
}

/// Whether any step of the record writes the cell a seat stands for.
///
/// A closed pair and never a `bool`, so the site that reads it says which of
/// the two it meant. It is the walk's answer and never this machine's: a
/// machine emits one step at a time and cannot see forward, so *no step of
/// this record writes this cell* is a fact only a walk over the whole record
/// can state.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Written {
    /// No step does, so the value read where the record opens is the value
    /// every reader wants on every road to the end, and no landing has to
    /// drop the seat.
    Never,
    /// One may, so the seat is dropped where the cell is written and read
    /// back at the next reader.
    ///
    /// No seat is handed out under it today, and the count is why. Seated
    /// alongside the unwritten ones, `Dlmalloc::free` grew two hundred and
    /// four instructions and eighty-seven file touches while `malloc` gained
    /// three instructions for nine hundred and forty-four touches saved: a
    /// cell some step writes is dropped at every write and at every landing,
    /// and the read back at the next reader is the very instruction the row
    /// would have spelled with no seat at all. Seating only the unwritten
    /// ones turned `free`'s two hundred and four into five and its
    /// eighty-seven into two hundred and sixty-two saved.
    ///
    /// It is named rather than deleted because it is what the walk's
    /// [`::polytime_core::machine::Seat::unwritten`] parts *from*, and a
    /// machine that carried only the one arm could not say which question it
    /// had been answered.
    Maybe,
}

/// One seated cell being read out of the file, said in the two things a read
/// needs and nothing else.
///
/// Parted from [`Sitting`] because a read is the one direction that does not
/// care which guest register the cell belongs to: a write-back is forgiven by
/// register *number* and a read never is, so a site that opened a read had no
/// number to give and would have had to invent one.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Fetching {
    /// The address of the cell.
    pub(crate) memory: Memory,
    /// The host register it is read into.
    pub(crate) register: Register,
}

/// One leaving, and how far the body it hands the file to reaches into it.
///
/// The two travel together because a debt is decided by both and a site that
/// named one without the other would be asking [`housed`](::polytime_core::machine::housed)'s question again.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Settling {
    /// What reached the housed cells.
    pub(crate) leaving: Leaving,
    /// How far into the file the body it hands them to reaches.
    pub(crate) reader: Reader,
}

/// One seat, named by every half of what it is.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Sitting {
    /// The guest register whose cell this is.
    pub(crate) cell: GuestRegister,
    /// The address of the cell.
    pub(crate) memory: Memory,
    /// The host register standing for it.
    pub(crate) register: Register,
    /// Whether any step of this record writes the cell.
    pub(crate) written: Written,
    /// Which of the two the value lives in.
    pub(crate) home: Home,
}

/// Whether the cell one address names is seated in a host register.
///
/// A closed pair beside [`Located`] and not a fourth arm of it, because the
/// two are answered from different things and one of them can refuse: a
/// window is a permission the walk handed down and rests on the bytes already
/// written, and a residence is a fact about the whole record that no byte can
/// end.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Residing {
    /// The cell is where the file holds it.
    Elsewhere,
    /// A host register stands for it, and the operand byte names that
    /// register instead of an address.
    Housed(Register, Written, Refill),
}

/// Whether a round trip whose cell comes out cleared is spelled as one write
/// of nothing into the half above the value.
///
/// A closed pair and never a `bool`, so the site that reads it says which of
/// the two it meant.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Topping {
    /// It is, wherever the contract answers that the two leave one cell.
    Cleared,
    /// It is not, and both rows of every such round trip are spelled.
    Nothing,
}

/// One cell whose upper half is to be written at nothing.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Topped {
    /// The address of the cell, which is where its *value* begins and not
    /// where the half above it does.
    pub(crate) memory: Memory,
}

/// Whether a seat has to be read back before the instruction now being
/// spelled can be served from it.
///
/// A closed pair and never a `bool`, so the site that reads it says which of
/// the two it meant.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Refill {
    /// The register already carries the cell, so nothing stands before the
    /// instruction.
    Standing,
    /// It does not, so one read of the cell is opened at the head of the
    /// instruction.
    Needed,
}

/// One instruction whose memory field is a seated cell.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Homing {
    /// Everything already written about the instruction.
    pub(crate) asking: Asking,
    /// The host register its memory field is to name.
    pub(crate) register: Register,
    /// Whether any step of this record writes the cell.
    pub(crate) written: Written,
    /// Whether the register has to be read back first.
    pub(crate) refill: Refill,
}

/// One instruction that needs a read of its cell opened before it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Refilling {
    /// The byte the instruction began at.
    pub(crate) began: usize,
    /// The cell to be read.
    pub(crate) memory: Memory,
    /// The register to read it into.
    pub(crate) register: Register,
    /// Whether any step of this record writes the cell.
    pub(crate) written: Written,
    /// Whether anything is to be opened at all.
    pub(crate) refill: Refill,
}

/// How many bytes of one instruction can stand written before its address is
/// asked for.
///
/// The prefix, the byte that says the opcode is read out of the two-byte
/// space, and the opcode. Nothing else is written before an address, and a
/// spelling that had written more is refused by name where the room is
/// opened rather than silently truncated.
#[inline]
#[must_use]
pub(crate) const fn head_bytes() -> usize {
    3
}

/// One prefix already written, and the half of the file its memory field is
/// to name instead.
///
/// The three travel together because the rewriting needs all of them: what
/// the prefix said, where it was said, and what it has to say now.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Reprefixing {
    /// The prefix the instruction was spelled with.
    pub(crate) prefix: Rex,
    /// The byte the instruction began at.
    pub(crate) began: usize,
    /// The half of the file the memory field now names.
    pub(crate) base: Extended,
}

/// The bytes into which one record's instructions are written.
///
/// It holds a caller's slice and how much of it is spent, because a machine
/// can be hardware and hardware has no heap: every answer is written into
/// what the caller lent and its length is returned.
///
/// Both slots are public and there is no `fn new`, so a site that stands one
/// up writes the two names and cannot hand the length where the bytes belong.
/// The prefix of the instruction being spelled, and where that instruction
/// began.
///
/// The prefix is written first and names the upper bit of the operand byte's
/// register field, so it is the only place the *whole* name of that register
/// is said: the operand byte carries three bits and the fourth lives here. A
/// site that wanted to know which register an instruction reads into has to
/// read both halves, and the two are written by two different calls, so the
/// first one leaves this behind for the second.
///
/// Where the instruction began travels beside it because both facts are the
/// same call's, and because the only question this is asked is whether the
/// instruction before this one ended exactly here.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Prefixed {
    /// The prefix the instruction being spelled carries.
    pub(crate) prefix: Rex,
    /// How much of the emission was written before the instruction began.
    pub(crate) began: usize,
}

/// One cell of the guest register file this emitter wrote, and the host
/// register it wrote it out of.
///
/// The machine's own half of what [`Emitter::forwarded`] asks. That directive
/// names which cell the next step reads and deliberately carries neither a
/// width nor a host register, because both are answers the machine already
/// has — and this is where it has them.
///
/// [`Emitter::forwarded`]: ::polytime_core::machine::Emitter::forwarded
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Held {
    /// The address of the cell that was written.
    pub(crate) memory: Memory,
    /// The host register the value was written out of.
    pub(crate) register: Register,
    /// How wide the write was.
    ///
    /// A cell is one machine word and a store narrower than one leaves the
    /// upper half of it holding whatever an earlier store put there. So a
    /// read wider than the write reads bytes the register never held, and the
    /// width the write was made at is the only thing that says so.
    pub(crate) size: OperandSize,
    /// How much of the emission was written when that instruction ended.
    pub(crate) ended: usize,
    /// How many steps this emitter had been directed when it was written.
    ///
    /// What tells the step directed next from a step further along, which is
    /// the whole of when the widened permission has to be asked for: the step
    /// directed next reaches the cell under either arm of the contract, and
    /// every step after it reaches the cell only under the wider one.
    pub(crate) stepped: usize,
}

/// One width a cell was written at, and one width it is read back at.
///
/// Two [`OperandSize`]s in a positional list would let a caller hand the read
/// where the write belongs, which answers *covered* for exactly the pair that
/// is not.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Covering {
    /// The width the cell was written at.
    pub(crate) written: OperandSize,
    /// The width the cell is read back at.
    pub(crate) read: OperandSize,
}

/// Whether every byte a read names was put there by the write.
///
/// A whole word covers both widths. Half a word covers the half that was
/// written and does not cover the word, because the upper half of that cell
/// still holds what an earlier store left and no register holds it.
#[inline]
#[must_use]
pub(crate) const fn covers(covering: Covering) -> bool {
    match (covering.written, covering.read) {
        (OperandSize::Quadword, OperandSize::Quadword)
        | (OperandSize::Quadword, OperandSize::Doubleword)
        | (OperandSize::Doubleword, OperandSize::Doubleword) => true,
        (OperandSize::Doubleword, OperandSize::Quadword) => false,
    }
}

/// The instruction that is not written, and where it would have begun.
///
/// A move of a register onto itself at the full width of the machine leaves
/// every bit of that register as it found it, so the bytes that spell it are
/// bytes that say nothing. Rather than spell them and let the processor read
/// them, the emission is wound back to where the instruction began and the
/// next one is written there.
///
/// The width is not carried, because this stands for the one width at which a
/// move onto the same register writes nothing: the narrower one clears the
/// upper half of its register, which is a value and not silence.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Withdrawn {
    /// How much of the emission was written before the instruction began.
    pub(crate) began: usize,
}

/// What put an end to a value standing in the host register it was written
/// out of.
///
/// The window a forwarded cell is answered out of is not a distance. It opens
/// where a cell is written out of a register and closes at the first thing
/// that makes the register stop holding what the cell holds, and the whole of
/// the contract is that this list is closed and every arm of it is named. A
/// machine that said "one instruction" would be naming the commonest ending
/// rather than the rule, and would have nothing to say the day the walk names
/// a cell two steps back.
///
/// Every one of these is decided by reading back bytes this emitter already
/// wrote, or by a boundary the emitter is told about. None of them is decided
/// by a row: the five hundred and fifty spellings write the instructions they
/// were always going to write, and this reads them.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Ending {
    /// A later instruction wrote the register itself, which is what the first
    /// instruction of almost every row does.
    Accumulator,
    /// A later instruction wrote another cell of the file out of a register,
    /// and one held pair is all this emitter records.
    Stored,
    /// The very cell was written again, so the cell and the register have
    /// parted and the register holds the elder of the two values.
    Cell,
    /// A step other steps reach begins here, or control leaves for one. What
    /// stands in a register on one road says nothing about the other.
    Landing,
    /// A call to a body of this image, which may write anything the platform
    /// lets a callee write.
    Called,
    /// A call through a pointer, which reaches a body outside this image.
    Hosted,
    /// A return, which ends the body the register was written in.
    Returned,
    /// A guard's stop, after which nothing runs.
    Trapped,
    /// A record opened or closed, which is a boundary between bodies and not
    /// an instruction at all.
    Record,
    /// A spelling this reader does not read back. Refused rather than guessed
    /// at, because a guess here is a guest that lost a value.
    Unread,
}

impl Ending {
    /// What this ending is, said in the words the permission is stated in.
    ///
    /// [`Overwritten`] names two writes because a permission rests on two
    /// things, and this machine sees seven endings that are neither: control
    /// arriving and leaving, a call, a return, a stop, a body boundary, and a
    /// spelling it cannot read back. Those answer [`Overwritten::Parted`],
    /// which is the arm that says *the window ended and no write ended it*.
    ///
    /// [`None`] is never answered here, and that is the whole of this
    /// function's job. `None` says **nothing was written**, and
    /// [`Forwarding::stands`] grants a permission on it at the step directed
    /// next — so the seven answering `None` left every one of them to be
    /// refused by a second rule written where this is asked, and a second
    /// rule parts from the first. There is now one rule and this hands it the
    /// word it needs.
    ///
    /// The answer is an [`Overwritten`] and never an [`Option`] of one: every
    /// ending is an ending, so there is no absence here to spell. The absence
    /// the contract does carry is *no ending at all*, and that one belongs to
    /// [`Vouched::Intact`], where it is spelled.
    ///
    /// Written as a walk over the closed set, so an ending added beside these
    /// is named here by the compiler rather than falling to a wildcard that
    /// would have granted the permission.
    #[inline]
    #[must_use]
    pub(crate) const fn overwriting(self) -> Overwritten {
        match self {
            Self::Accumulator => Overwritten::Carrier,
            Self::Stored | Self::Cell => Overwritten::Cell,
            Self::Landing
            | Self::Called
            | Self::Hosted
            | Self::Returned
            | Self::Trapped
            | Self::Record
            | Self::Unread => Overwritten::Parted,
        }
    }
}

/// Whether a value still stands in the register it was written out of.
///
/// A closed pair and never a `bool`, because the interesting half carries the
/// reason: a canary that reads this holds the *contract* and not merely its
/// outcome, and a reading that only said no would leave every ending looking
/// alike.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Vouched {
    /// It does, so an address naming that cell may be spelled against the
    /// register.
    Intact,
    /// It does not, and this is what ended it.
    Ended(Ending),
}

/// How many steps stand between the step that wrote a cell and the step
/// directed next after it.
///
/// One, stated as what it is rather than written at the site that compares
/// against it, because a number at that site is the contract's own shape
/// spelled a second time.
#[inline]
#[must_use]
pub(crate) const fn one_step() -> usize {
    1
}

/// How this machine satisfies itself that a value still stands in the host
/// register it was written out of.
///
/// A closed pair and never a `bool`. The two are not degrees of one thing:
/// one is a position and the other is a reading, and a site that took them
/// for degrees would think the second is the first with a wider number.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Vouching {
    /// The store ended at the very byte this instruction begins at, so
    /// nothing at all stands between the two and nothing needs reading.
    Adjacent,
    /// The bytes standing between are read back, instruction by instruction,
    /// and each is asked what it writes.
    Walked,
}

/// How many of one row's addresses a forwarding permission reaches.
///
/// A closed pair and never a `bool`, so the site that reads it says which of
/// the two it meant. What the machine can vouch for decides it: adjacency
/// alone could only ever cover a row's first address, and a walk over the
/// bytes between covers every one of them.
///
/// Named for the reach and not for the seating, because
/// [`::polytime_core::machine::Seated`] is the contract's own word for what
/// stands above a value in a cell and the two are not one thing: this is a
/// count of addresses and that is a statement about bits.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Reaches {
    /// The first, and the permission is spent there whether or not it
    /// matched.
    First,
    /// Every one, each vouched for by the bytes standing between the store
    /// and it.
    Every,
}

/// What one of this processor's opcodes carries after its opcode byte.
///
/// The whole of how long an instruction is, which is the whole of how a
/// reader walking forward finds the next one.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Shape {
    /// An operand byte and the address it forms, and nothing after it.
    Address,
    /// An operand byte, the address it forms, and one byte after it.
    AddressByte,
    /// An operand byte, the address it forms, and four bytes after it.
    AddressDoubleword,
    /// The register the opcode's own low bits name, and an immediate as wide
    /// as the instruction's operands.
    FoldedImmediate,
    /// Nothing at all.
    Nothing,
}

/// Which of an instruction's fields names the register it writes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Wrote {
    /// No register at all. The instruction keeps only flags, or writes a cell
    /// of memory and no register.
    Nothing,
    /// The operand byte's register field.
    RegisterField,
    /// The operand byte's memory field, which names a register only where the
    /// mode says the field is the value and not an address.
    MemoryField,
    /// The register the opcode's own low bits name.
    FoldedRegister,
}

/// One instruction's length and the register it writes, together.
///
/// Two answers about one instruction, named rather than paired, because a
/// reader that took them positionally could step forward by the wrong one.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Form {
    /// What follows the opcode byte.
    pub(crate) shape: Shape,
    /// Which field names the register the instruction writes.
    pub(crate) wrote: Wrote,
}

/// What one spelling is to a reader walking forward over emitted bytes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Spelling {
    /// An instruction this reader reads back, and its form.
    Read(Form),
    /// A spelling that puts an end to the window, and what the ending is.
    Ends(Ending),
}

/// How one instruction of this emitter's own output reads back.
///
/// Written as a walk over the closed set of this processor's opcodes, so an
/// opcode added beside them is named here by the compiler rather than falling
/// into whichever answer a wildcard happened to carry. The safe fall is
/// [`Ending::Unread`]: a spelling this reader cannot take apart ends the
/// window, and ending a window costs an addressing this machine would have
/// had while reading one wrongly costs the guest a value.
///
/// The byte-wide spellings are read back like their wide twins here and not
/// refused, because what refuses them at the other end is the *reading* of a
/// held cell and not the walking past one: an instruction between the store
/// and the read may be as narrow as it likes so long as the register it
/// writes is not the one being held.
#[inline]
#[must_use]
pub(crate) fn spelling(spelled: Spelled) -> Spelling {
    match spelled.opcode {
        Primary::Load
        | Primary::LoadAddress
        | Primary::SignExtendDoubleword
        | Primary::AddIntoRegister
        | Primary::OrIntoRegister
        | Primary::OrIntoRegisterByte
        | Primary::AddWithCarryIntoRegister
        | Primary::SubtractWithBorrowFromRegister
        | Primary::AndIntoRegister
        | Primary::AndIntoRegisterByte
        | Primary::SubtractFromRegister
        | Primary::ExclusiveOrIntoRegister
        | Primary::ExclusiveOrIntoRegisterByte => Spelling::Read(Form {
            shape: Shape::Address,
            wrote: Wrote::RegisterField,
        }),
        Primary::MultiplySignedByImmediate => Spelling::Read(Form {
            shape: Shape::AddressDoubleword,
            wrote: Wrote::RegisterField,
        }),
        Primary::CompareWithMemory
        | Primary::CompareWithRegister
        | Primary::CompareWithRegisterByte
        | Primary::TestRegisterAgainstMemory => Spelling::Read(Form {
            shape: Shape::Address,
            wrote: Wrote::Nothing,
        }),
        Primary::Store
        | Primary::StoreByte
        | Primary::AddIntoMemory
        | Primary::OrIntoMemory
        | Primary::AndIntoMemory
        | Primary::SubtractFromMemory
        | Primary::ExclusiveOrIntoMemory
        | Primary::ShiftByCounter => Spelling::Read(Form {
            shape: Shape::Address,
            wrote: Wrote::MemoryField,
        }),
        Primary::ShiftByImmediate => Spelling::Read(Form {
            shape: Shape::AddressByte,
            wrote: Wrote::MemoryField,
        }),
        Primary::StoreImmediate => Spelling::Read(Form {
            shape: Shape::AddressDoubleword,
            wrote: Wrote::MemoryField,
        }),
        Primary::ArithmeticByImmediateByte => Spelling::Read(Form {
            shape: Shape::AddressByte,
            wrote: arithmetic_wrote(Spelled {
                opcode: spelled.opcode,
                extension: spelled.extension,
            }),
        }),
        Primary::ArithmeticByImmediateDoubleword => Spelling::Read(Form {
            shape: Shape::AddressDoubleword,
            wrote: arithmetic_wrote(Spelled {
                opcode: spelled.opcode,
                extension: spelled.extension,
            }),
        }),
        Primary::LoadImmediateIntoRegister => Spelling::Read(Form {
            shape: Shape::FoldedImmediate,
            wrote: Wrote::FoldedRegister,
        }),
        Primary::NoOperation => Spelling::Read(Form {
            shape: Shape::Nothing,
            wrote: Wrote::Nothing,
        }),
        Primary::Return => Spelling::Ends(Ending::Returned),
        Primary::CallRelative => Spelling::Ends(Ending::Called),
        Primary::Transfer => Spelling::Ends(Ending::Hosted),
        Primary::JumpRelative | Primary::JumpRelativeByte => {
            Spelling::Ends(Ending::Landing)
        }
        Primary::Exchange
        | Primary::ExchangeByte
        | Primary::SignExtendAccumulator
        | Primary::Unary
        | Primary::UnaryByte
        | Primary::PushRegister
        | Primary::PopRegister
        | Primary::MoveStringByte
        | Primary::CompareStringByte
        | Primary::StoreStringByte
        | Primary::ClearDirection
        | Primary::SetDirection => Spelling::Ends(Ending::Unread),
    }
}

/// Which register one of the two immediate groups writes.
///
/// Seven of the eight operations each group carries write their memory field
/// and the eighth is a comparison that keeps only the flags, so the extension
/// is the whole of the answer and the opcode byte says nothing about it.
#[inline]
#[must_use]
pub(crate) fn arithmetic_wrote(spelled: Spelled) -> Wrote {
    match spelled.extension == ArithmeticExtension::Compare.field() {
        true => Wrote::Nothing,
        false => Wrote::MemoryField,
    }
}

/// How many bytes follow the address one instruction forms.
///
/// The immediate, where the opcode carries one, read off the shape it was
/// classified as and the width its prefix asked for. The one opcode whose
/// immediate is as wide as its operands is the one that folds its register
/// into its own low bits, and that is why the width is asked for here at all.
#[inline]
#[must_use]
pub(crate) fn trailing(trailing: Trailing) -> usize {
    match trailing.shape {
        Shape::Address | Shape::Nothing => usize::default(),
        Shape::AddressByte => mem::size_of::<u8>(),
        Shape::AddressDoubleword => displacement_bytes(),
        Shape::FoldedImmediate => match trailing.size {
            OperandSize::Doubleword => displacement_bytes(),
            OperandSize::Quadword => word_bytes(),
        },
    }
}

/// One instruction's shape, and how wide its prefix said its operands are.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Trailing {
    /// What the opcode carries after its own byte.
    pub(crate) shape: Shape,
    /// How wide the instruction's operands are.
    pub(crate) size: OperandSize,
}

/// The operand byte of one instruction already written, by where it sits.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Addressing {
    /// The byte the operand byte occupies.
    pub(crate) at: usize,
}

/// How wide a displacement is spelled.
///
/// A closed set and never a count, because the narrow spelling carries its
/// sign and the wide one does not have to: the two are read back differently
/// and a number saying only how many bytes would let one be read as the
/// other.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Spread {
    /// None, which is the distance nought from the base register.
    Nothing,
    /// One byte, carrying its sign.
    Byte,
    /// Four bytes.
    Doubleword,
}

impl Spread {
    /// How many bytes a displacement of this width occupies.
    #[inline]
    #[must_use]
    pub(crate) fn bytes(self) -> usize {
        match self {
            Self::Nothing => usize::default(),
            Self::Byte => mem::size_of::<u8>(),
            Self::Doubleword => displacement_bytes(),
        }
    }
}

/// One displacement already written, by where it sits and how wide it is.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Displaced {
    /// The byte the displacement begins at.
    pub(crate) at: usize,
    /// How wide it was spelled.
    pub(crate) spread: Spread,
}

/// One address read back out of the bytes an instruction was written into.
///
/// Named slots and not a triple, because two of the three are numbers and a
/// reader that swapped them would name a cell of the file that is real and is
/// not the one written.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Formed {
    /// The three bits of the base register the address is formed from.
    pub(crate) base: Field,
    /// How far from that register the address sits.
    pub(crate) displacement: i32,
    /// The byte after the last one the address occupies.
    pub(crate) next: usize,
}

/// What ended one window, said at a boundary no instruction spells.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Ended {
    /// The ending itself.
    pub(crate) ending: Ending,
}

/// One register a value has to still stand in, and the bytes it has to have
/// stood through.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Surviving {
    /// The register the value was written out of.
    pub(crate) register: Register,
    /// The cell of the file the value belongs to, which a later write makes
    /// stale rather than destroys.
    pub(crate) memory: Memory,
    /// The byte the instruction that wrote it ended at.
    pub(crate) from: usize,
    /// The byte the instruction reading it back begins at.
    pub(crate) until: usize,
}

/// One instruction of already-written bytes, and the register it is held
/// against.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Walking {
    /// The byte the instruction begins at.
    pub(crate) at: usize,
    /// The register whose survival is the question.
    pub(crate) register: Register,
    /// The cell of the file whose freshness is the other half of it.
    pub(crate) memory: Memory,
}

/// What one step of a walk over written bytes found.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Walked {
    /// One instruction that left the register alone, and the byte the next
    /// instruction begins at.
    Past(usize),
    /// A spelling that ended the window, and what the ending is.
    Ends(Ending),
}

/// Where the value one operand names is read from.
///
/// The closed pair [`Assembler::address`] branches on, and the only branch of
/// its kind in this module: a row asks for the address of a cell and this
/// says whether the address has to be spelled at all, because the value may
/// already sit in the very register the row is reading it into.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Located {
    /// Nowhere but the file, so the address is spelled and memory is read.
    Filed(Memory),
    /// A host register this emitter left the value in.
    Registered(Register),
    /// The very register the instruction reads into, at the width that leaves
    /// it whole — so the instruction moves a register onto itself and writes
    /// nothing, and is wound back rather than spelled.
    Withdrawn(Withdrawn),
}

/// Whether the register a fetched cell was read into still carries it.
///
/// **The machine's own half of a question the contract answers about
/// something else.** [`Standing::UntilCellWritten`] says a write of the
/// carrier does not end the permission, and it is right for what it was
/// written for: a value that arrives in the file and is written back with
/// `subq $imm,disp(%rdi)` has no carrier, so no carrier write can destroy it.
///
/// This machine's second slot does have one — the register its own fetch read
/// the cell into — and a later write of that register destroys the value
/// exactly as it would a store's. So the contract is asked about the
/// *permission* and this is asked beside it about the *register*. A machine
/// that let the first answer the second forwards out of a clobbered register,
/// and `regex-stage-2` faulted on exactly that.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Carried {
    /// The register still holds what the fetch put in it.
    Standing,
    /// It does not, whatever the permission says about the cell.
    Lost,
}

/// Which of the two openings this machine writes a carrier down for.
///
/// A closed pair and never a `bool`, so the site that reads it says which of
/// the two it meant. The two are not degrees of one thing: a store's carrier
/// is a value the machine chose a register for, and a load's carrier is a
/// value that arrived in the file and was fetched, and
/// [`::polytime_core::machine::Opened`] is the contract's word for the
/// difference.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Recording {
    /// A load of a cell is written down beside a store of one, each in a slot
    /// of its own.
    Loaded,
    /// A store alone, which is what every number this machine recorded before
    /// the second slot was taken with.
    Stored,
}

/// Whether a round trip of one cell is spelled at all.
///
/// A closed pair and never a `bool`, so the site that reads it says which of
/// the two it meant, and so a third arm — a fold that keeps the load and
/// drops only the store — could be added without every caller silently
/// taking one of these.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Withdrawing {
    /// A round trip whose cell comes out holding what it held is wound back,
    /// and neither of its two rows is spelled.
    Settled,
    /// Every row a body spells is spelled.
    Nothing,
}

/// Where a store and the row standing immediately before it leave the cell
/// they both name.
///
/// The closed pair [`Assembler::address`] branches on before it spells a
/// store, and a different question from [`Located`]: that one asks where a
/// value is *read* from and is answered out of a permission the walk granted,
/// and this one asks whether two rows already written say anything at all and
/// is answered out of the emitted bytes alone. Nothing here needs a
/// permission, because the load it withdraws is one this machine planted
/// itself.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Reseated {
    /// The two rows part the cell, so both stand and the address is spelled.
    Standing,
    /// The two rows leave one cell behind, so the emission is wound back to
    /// where the first of them began and neither is spelled.
    Withdrawn(Withdrawn),
    /// The two rows clear the half above the value and change nothing else,
    /// so they are wound back and one write of nothing into that half is
    /// spelled in their place.
    ///
    /// **The arm that needs no `before`.** Winding a narrow read and a whole
    /// write back to *nothing* is only right where the half above the value
    /// already stood at zero, and that is a fact about the cell this machine
    /// can answer at a fifth of the sites and no more: every landing, call
    /// and record boundary drops the bank, and the first round trip of a cell
    /// after one of those is answered [`Seated::Kept`], which costs the fold.
    ///
    /// A row that *clears the half itself* is the same cell on every road.
    /// [`kept`] says so — a fold whose replacement clears and whose standing
    /// rows clear leaves one cell whatever stood before — so the judgement is
    /// still the contract's and what changed is the row offered to it. Two
    /// instructions and thirteen bytes become one instruction and ten, and
    /// the read of the cell goes away with them.
    Topped(Withdrawn),
}

/// The instruction this emitter spelled last, in the three things a fold has
/// to know about it.
///
/// One record and not two, because the two questions asked of it are asked at
/// the same site about the same instruction and need the same facts: a store
/// putting a cell straight back needs the cell the row before it read and the
/// register it read it into, and a store whose cell comes out cleared needs
/// the width that row wrote its register at. A machine holding those apart
/// would answer one of them about an instruction the other never saw.
///
/// Every field is read against [`Prefixed::began`] of the store, so a record
/// left standing by some instruction further back cannot be mistaken for the
/// row immediately before: a stale record's `ended` is not the byte the store
/// begins at, and nothing else is asked of it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Preceding {
    /// The cell of the register file it read into that register, where it
    /// read one.
    ///
    /// An [`Option`] and not a cell standing for nowhere, because an
    /// instruction that read no cell of the file read *no* cell and the file
    /// has a real cell at every address a number could name.
    pub(crate) read: Option<Memory>,
    /// The host register it wrote.
    pub(crate) register: Register,
    /// How wide its operands were.
    pub(crate) size: OperandSize,
    /// The byte it began at.
    pub(crate) began: usize,
    /// The byte after its last.
    pub(crate) ended: usize,
}

/// What stands above the value in every cell of the guest's integer bank.
///
/// **The invariant [`::polytime_core::machine::Seated`] names, held as a
/// value for as many cells as the specification says the bank has.** One cell
/// was not enough and the count says by how much: over the image this seat
/// inherited, a machine holding only the cell it wrote last could answer the
/// question at 4,819 of the 28,146 round trips that ask it, and one holding a
/// seat per cell answers 20,473 of them.
///
/// # Why every seat is dropped at a join
///
/// Two roads into one row are two seatings, and a machine that carried the
/// road it happened to spell would be answering about the road the guest did
/// not come by. So a landing, a record boundary and a call each drop the
/// whole bank back to [`Seated::Kept`], which is the answer that costs a fold
/// and never a value.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Seats {
    /// One answer per cell of the bank, by the number of the register that
    /// names it.
    pub(crate) above: [Seated; REGISTER_SET_WIDTH],
}

impl Seats {
    /// Every cell of the bank holding whatever it holds.
    ///
    /// The state at a join and the state a record opens in, which are the
    /// same state: nothing has been written and nothing is known.
    #[inline]
    #[must_use]
    pub(crate) const fn joined() -> Self {
        Self {
            above: [Seated::Kept; REGISTER_SET_WIDTH],
        }
    }

    /// Which cell of the bank one address names, where it names one.
    ///
    /// The bank begins where the file does and lays one machine word out per
    /// register, which is [`slot`] read the other way around. An address
    /// against any other base, or one reaching past the bank into the one
    /// beside it, names no cell here and is answered as absent rather than
    /// folded onto a cell it is not.
    #[inline]
    #[must_use]
    pub(crate) fn cell(memory: Memory) -> Option<usize> {
        let stride = i32::try_from(word_bytes()).ok()?;
        let number = usize::try_from(memory.displacement.checked_div(stride)?)
            .ok()?;
        (memory.base == register_file()
            && memory.displacement.checked_rem(stride) == Some(i32::default())
            && number < REGISTER_SET_WIDTH)
            .then_some(number)
    }

    /// What stands above the value in the cell one address names.
    #[inline]
    #[must_use]
    pub(crate) fn at(&self, memory: Memory) -> Seated {
        Self::cell(memory)
            .and_then(|number| self.above.get(number).copied())
            .unwrap_or(Seated::Kept)
    }

    /// Writes down what a row left standing above the value in the cell it
    /// wrote.
    #[inline]
    pub(crate) fn seat(&mut self, seating: Seat) {
        let Some(cell) = Self::cell(seating.memory) else {
            return;
        };
        let Some(above) = self.above.get_mut(cell) else {
            return;
        };
        *above = seating.above;
    }
}

/// Where each register of this processor's integer file was last left holding
/// a value whose upper half stands at zero.
///
/// **One slot per register and not one slot in all, which is the whole
/// difference between this and the record that was tried and rejected.** A
/// single slot is evicted by the next narrow write of any *other* register,
/// and the rows this is read for put two and three registers to work between
/// the write and the store — so a single slot answers *nothing is known* at
/// almost every store that is not the row after its own load.
///
/// # Why nothing here is ever invalidated
///
/// It is not a note about the present. Each slot says *this register stood
/// narrow at this byte*, which was true when it was written and stays true;
/// whether it is still true where a store reads it is decided by walking the
/// bytes between, which is the same walk [`Assembler::vouched`] does for a
/// forwarded cell and stops at the first spelling that writes the register.
///
/// That is what makes a missed write safe. A row this reader never saw — an
/// immediate folded into its opcode, a widening spelled behind the escape —
/// leaves its slot holding an older byte, and the walk from that byte crosses
/// the row it missed and refuses. A record that had to be invalidated at
/// every write would have to see every write; this one has to see none of
/// them.
///
/// Every slot is dropped at a join, for the reason [`Seats`] are: a walk
/// cannot cross a byte two roads reach.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Clearings {
    /// The byte after the row that left each register narrow, absent where no
    /// such row has been read since the last join.
    pub(crate) since: [Option<usize>; host_registers()],
}

impl Clearings {
    /// Nothing known of any register.
    #[inline]
    #[must_use]
    pub(crate) const fn joined() -> Self {
        Self {
            since: [None; host_registers()],
        }
    }

    /// Which slot of this record one register's name reaches.
    ///
    /// Both halves of the name, because the three bits of an operand byte are
    /// eight registers and this processor has twice that: a record keyed on
    /// the field alone would hold the ninth register's answer against the
    /// first.
    #[inline]
    #[must_use]
    fn slot(register: Register) -> usize {
        usize::from(register.field().bits)
            + match register.extended() {
                Extended::Low => usize::default(),
                Extended::High => usize::from(field_mask()) + 1,
            }
    }

    /// Writes down that one register was left narrow.
    #[inline]
    pub(crate) fn clear(&mut self, clearing: Clearing) {
        let Some(slot) = self.since.get_mut(Self::slot(clearing.register))
        else {
            return;
        };
        *slot = Some(clearing.since);
    }

    /// The byte one register was last left narrow at, where one is known.
    #[inline]
    #[must_use]
    pub(crate) fn narrow(&self, register: Register) -> Option<usize> {
        self.since.get(Self::slot(register)).copied().flatten()
    }
}

/// One register, and the byte the row that left it narrow ended at.
///
/// Named slots and not a pair, because one of the two is a register and the
/// other is a position and a caller that handed them positionally would
/// record a byte against the register that never stood there.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Clearing {
    /// The register that was left holding a value whose upper half is zero.
    pub(crate) register: Register,
    /// The byte after the row that left it so.
    pub(crate) since: usize,
}

/// One cell of the bank, and what a row left standing above its value.
///
/// Named slots and not a pair, because both halves of it are answers about
/// the same write and a caller that handed them positionally would seat one
/// cell with another's answer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Seat {
    /// The cell that was written.
    pub(crate) memory: Memory,
    /// What the write left above the value in it.
    pub(crate) above: Seated,
}

/// One address, and everything already written about the instruction that
/// carries it.
///
/// Three things a positional list would let a caller reorder in silence, two
/// of which are `Option`s of different types only by luck.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Asking {
    /// The address the instruction is forming.
    pub(crate) address: Address,
    /// The prefix the instruction spelled, where it spelled one.
    pub(crate) prefixed: Option<Prefixed>,
    /// The opcode the instruction spelled, where it is one this processor
    /// writes in a single byte.
    pub(crate) opcode: Option<Primary>,
}

/// The bytes into which one record's instructions are written, and the little
/// the writing of one instruction owes the next.
#[derive(Debug)]
pub(crate) struct Assembler<'bytes> {
    /// The bytes being written into.
    pub(crate) into: &'bytes mut [u8],
    /// How many of them are spent.
    pub(crate) written: usize,
    /// The prefix and the beginning of the instruction being spelled.
    ///
    /// Written by [`Self::rex`] and read once by [`Self::address`], which
    /// takes it: an instruction that spelled no prefix leaves nothing here
    /// and is answered as though nothing were known about it, which is what
    /// every instruction of this emitter was answered as before.
    pub(crate) prefixed: Option<Prefixed>,
    /// The cell of the guest register file this emitter wrote last.
    pub(crate) held: Option<Held>,
    /// The cell of the guest register file this emitter *read* last.
    ///
    /// **A slot of its own, and that is the whole of what it is.** A machine
    /// was told once to record a carrier at every load as well as at every
    /// store and was measured a loss — `free` gained a hundred and fourteen
    /// file reads, `malloc` four hundred and four, and the object grew five
    /// hundred and forty-eight thousand eight hundred and sixty-four bytes.
    /// The cause was one slot: every load overwrote a store's window that was
    /// still standing and still worth more.
    ///
    /// [`::polytime_core::machine::Sharing`] states that the two may not
    /// share, and [`Standing`] is what says which of the two a permission
    /// belongs to: a permission that rests on the cell alone was opened by a
    /// load and is answered out of here, and every other permission was
    /// opened by a store and is answered out of [`Self::held`].
    ///
    /// What it is for is a value that arrives by *being loaded*. The guest
    /// stack pointer is the whole of the case: `Dlmalloc::free` reads it two
    /// hundred and sixty-five times more than it writes it and `malloc` nine
    /// hundred and forty-five, and no step of either record writes it — so
    /// the store slot was empty at every one of those reads and there was
    /// nothing to offer.
    pub(crate) loaded: Option<Held>,
    /// The cell the walk says the step being spelled reads out of the step
    /// spelled before it.
    ///
    /// Written by [`Emitter::forwarded`] at every step, which is why it is
    /// held in a field and never cleared by a row: absence is said as often
    /// as presence is.
    ///
    /// [`Emitter::forwarded`]: ::polytime_core::machine::Emitter::forwarded
    pub(crate) forwarded: Option<Forwarding>,
    /// How many steps this emitter has been directed.
    ///
    /// Counted where the directive arrives and nowhere else, because the
    /// directive is the one thing said at every step whether or not it
    /// carries a permission. What reads it is [`Held::stepped`], which is
    /// this number at the moment a cell was written, and the difference
    /// between the two is the only distance the contract draws.
    pub(crate) stepped: usize,
    /// How the machine satisfies itself that a held value still stands.
    ///
    /// Read off what the machine was told and kept here rather than reached
    /// through the emitter, because the one site that asks it is the site
    /// that turns an address into bytes and that site holds no options.
    pub(crate) vouching: Vouching,
    /// How many of one row's addresses a permission reaches.
    pub(crate) reaches: Reaches,
    /// The instruction this emitter spelled last, where it wrote a host
    /// register.
    ///
    /// Two questions are answered out of it and both need the same three
    /// facts, which is why it is one record and not two: whether the store
    /// now being spelled is putting straight back the cell the row before it
    /// took, and whether the register that store writes out of holds a value
    /// whose upper half stands at zero.
    ///
    /// A row that wrote no register at all leaves this empty, so a store
    /// following one is answered as though nothing were known — which is what
    /// every store of this emitter was answered as before.
    pub(crate) preceding: Option<Preceding>,
    /// What stands above the value in each cell of the guest's integer bank.
    pub(crate) seats: Seats,
    /// Where each host register was last left holding a value whose upper
    /// half stands at zero.
    pub(crate) clearings: Clearings,
    /// Whether a round trip that leaves its cell as it found it is spelled.
    pub(crate) withdrawing: Withdrawing,
    /// Which of the two openings this machine writes a carrier down for.
    pub(crate) recording: Recording,
    /// What ended the window most recently, where one has ended.
    ///
    /// Absent until one has, because an emitter that has opened no window has
    /// closed none and a filled cell would name a reason nothing happened
    /// for. Read by the canaries that hold the contract: an ending is the
    /// only thing that separates a fold this machine declined from a fold it
    /// never had the chance at, and a reading that saw only the bytes could
    /// not tell the two apart.
    pub(crate) ended: Option<Ending>,
    /// The byte the row being spelled began at.
    ///
    /// **What makes opening room in front of an instruction safe.** A row of
    /// this emitter is several instructions and some of them jump over the
    /// others: [`Self::pending`] leaves a hole for a jump that lands inside
    /// the row now spelling it, and that displacement is written from byte
    /// counts taken *while the row is being spelled*. Bytes opened in front
    /// of a later instruction of the same row move its target and leave the
    /// displacement pointing into the middle of an instruction, which is a
    /// guest that stops on an invalid opcode — `malloc-4-kib-uninit` and
    /// `malloc-4-kib-zeroed` both did, six runs of six, while every other
    /// name of the set ran clean.
    ///
    /// The first instruction of a row cannot be inside any such span, because
    /// a row has to spell an instruction before it can jump over one. So this
    /// is written at every step directive and read where the room is opened,
    /// and nothing else is asked of it.
    pub(crate) row: usize,
    /// Whether a round trip whose cell comes out cleared is spelled as one
    /// write of nothing into the half above the value.
    pub(crate) topping: Topping,
    /// Whether the seats a record offers are taken at all.
    pub(crate) residency: Residency,
    /// Whether a call site's own bound on the reader is read.
    pub(crate) narrowing: Narrowing,
    /// How many times a call site pays what its seats owe the file.
    pub(crate) paying: Paying,
    /// Whether a record takes an odd number of the bank it gives back.
    pub(crate) banking: Banking,
    /// Whether an access through the guest's linear memory is one indexed
    /// instruction or an addition and an access.
    pub(crate) folding: Folding,
    /// What the last leaving of this record handed the file to, where one
    /// stands.
    ///
    /// **The one cell that keeps a debt paid narrowly from being read back
    /// widely.** [`Self::settles`] and [`Self::resumes`] are one arrangement
    /// seen from both sides, and they are only that while they are asked the
    /// same question: a cell written out because the callee could read it is
    /// read back because the callee could write it, and a cell left standing
    /// because the callee could not name it is left standing on the way back
    /// for the same reason. Two sites naming the reader separately is two
    /// chances to name it differently, and the wide reading of a narrow
    /// payment loads an elder cell over the register holding the true value —
    /// `malloc-4-kib-uninit-1000-x` and `malloc-4-kib-zeroed-1000-x` both
    /// answered 139 that way.
    ///
    /// So the reader travels in one direction only. [`Self::leaves`] writes
    /// it here and [`Self::returns`] takes it, and there is no second place
    /// for a site to say it.
    ///
    /// [`Option`] because a record that has left nothing has nothing to come
    /// back from, and an emptied cell is what [`Self::vacate`] leaves at
    /// every record boundary.
    pub(crate) settling: Option<Settling>,
    /// The guest registers seated in host registers for this record.
    ///
    /// One slot per seat and [`Option`] in each, because a record that offers
    /// fewer than the pool holds leaves the rest empty and an empty seat is
    /// an absence rather than some reserved register.
    pub(crate) housed: [Option<Housed>; residence()],
}

impl Assembler<'_> {
    /// Writes one byte.
    #[inline]
    pub(crate) fn byte(&mut self, byte: Byte) -> Result<()> {
        let Some(cell) = self.into.get_mut(self.written) else {
            bail!(
                WriteZero,
                "a record wanted a byte past the {} it was lent",
                self.into.len()
            )
        };
        *cell = byte.value;
        self.written = self.written.saturating_add(mem::size_of::<u8>());
        Ok(())
    }

    /// Writes the prefix, where it carries anything.
    ///
    /// A prefix naming the low half of every field on a doubleword
    /// instruction says what its absence says, so it is not written: the byte
    /// it would spend is spent once per instruction of every program this
    /// tree compiles.
    #[inline]
    pub(crate) fn rex(&mut self, prefix: Rex) -> Result<()> {
        self.prefixed = Some(Prefixed {
            prefix,
            began: self.written,
        });
        match prefix.presence() {
            Presence::Omitted => Ok(()),
            Presence::Written => self.byte(Byte {
                value: prefix.byte(),
            }),
        }
    }

    /// Writes the prefix whether or not it carries anything.
    ///
    /// The spelling a byte-wide operand needs: without the prefix the low
    /// byte of four of the registers is read as the high byte of another,
    /// so an instruction touching one of those has to carry it empty.
    #[inline]
    pub(crate) fn rex_always(&mut self, prefix: Rex) -> Result<()> {
        self.prefixed = Some(Prefixed {
            prefix,
            began: self.written,
        });
        self.byte(Byte {
            value: prefix.byte(),
        })
    }

    /// Writes the byte that says the opcode is read out of the two-byte
    /// space.
    #[inline]
    pub(crate) fn escape(&mut self) -> Result<()> {
        self.byte(Byte { value: escape() })
    }

    /// Writes the prefix that makes the instruction after it indivisible.
    #[inline]
    pub(crate) fn lock(&mut self) -> Result<()> {
        self.byte(Byte { value: lock() })
    }

    /// Writes the operand byte.
    ///
    /// The operand byte of a row spelling its operands against registers
    /// alone passes through here and nowhere else, which is why the record of
    /// what the last instruction wrote is taken here as well as at an
    /// address. Those rows are most of the arithmetic this emitter spells,
    /// and a machine that only ever saw the addressed ones would be answering
    /// *nothing is known* about the register a store is about to write out
    /// of, in every body that did its work between two registers.
    ///
    /// A row whose prefix has already been taken is a row [`Self::address`]
    /// is spelling, and that one records itself; the prefix still standing
    /// here is the whole of the difference and it is read rather than
    /// announced.
    #[inline]
    pub(crate) fn modrm(&mut self, operand: ModRm) -> Result<()> {
        self.directed(operand);
        self.byte(Byte {
            value: operand.byte(),
        })
    }

    /// Writes down a row that spells its operands against registers alone.
    ///
    /// Called with the operand byte still unwritten, so the byte before this
    /// emitter's position is the opcode and the row can be read back out of
    /// what is already there — the same reading [`Self::address`] does, from
    /// the same two bytes.
    ///
    /// # What a spelling this reader cannot take apart does here
    ///
    /// It drops the record of the last row and leaves every seat of the bank
    /// standing, which is the opposite of what the same spelling does at an
    /// address, and the reason is the mode: a row spelling its operands
    /// against registers writes no cell of the guest file at all, whatever
    /// else it does. The endings that mean *another body runs* are named
    /// apart and drop the bank, because the body that runs is not this one.
    #[inline]
    fn directed(&mut self, operand: ModRm) {
        let (Some(prefixed), Mode::Direct) = (self.prefixed, operand.mode)
        else {
            return;
        };
        let Some(opcode) = self.opcode(prefixed) else {
            self.preceding = None;
            return;
        };
        let form = match spelling(Spelled {
            opcode,
            extension: operand.register,
        }) {
            Spelling::Read(form) => form,
            Spelling::Ends(
                Ending::Landing
                | Ending::Called
                | Ending::Hosted
                | Ending::Returned
                | Ending::Trapped
                | Ending::Record,
            ) => {
                self.seats = Seats::joined();
                self.clearings = Clearings::joined();
                self.preceding = None;
                return;
            }
            Spelling::Ends(
                Ending::Accumulator
                | Ending::Stored
                | Ending::Cell
                | Ending::Unread,
            ) => {
                self.preceding = None;
                return;
            }
        };
        let wrote = match form.wrote {
            Wrote::RegisterField => Register::named(Named {
                field: operand.register,
                extended: prefixed.prefix.register,
            }),
            Wrote::MemoryField => Register::named(Named {
                field: operand.memory,
                extended: prefixed.prefix.base,
            }),
            Wrote::Nothing | Wrote::FoldedRegister => None,
        };
        let ended = self
            .written
            .checked_add(mem::size_of::<u8>())
            .and_then(|after| {
                after.checked_add(trailing(Trailing {
                    shape: form.shape,
                    size: prefixed.prefix.size,
                }))
            });
        let (Some(register), Some(ended)) = (wrote, ended) else {
            self.preceding = None;
            return;
        };
        match prefixed.prefix.size {
            OperandSize::Doubleword => {
                self.clearings.clear(Clearing {
                    register,
                    since: ended,
                })
            }
            OperandSize::Quadword => (),
        }
        self.preceding = Some(Preceding {
            read: None,
            register,
            size: prefixed.prefix.size,
            began: prefixed.began,
            ended,
        });
    }

    /// Writes the scaled index byte.
    #[inline]
    pub(crate) fn sib(&mut self, index: Sib) -> Result<()> {
        self.byte(Byte {
            value: index.byte(),
        })
    }

    /// Writes one byte of displacement.
    #[inline]
    pub(crate) fn displacement_byte(
        &mut self,
        displacement: DisplacementByte,
    ) -> Result<()> {
        self.byte(Byte {
            value: displacement.value.to_unsigned(),
        })
    }

    /// Writes four bytes of displacement, low byte first.
    ///
    /// The order is this processor's own and is stated here, where the
    /// processor is, rather than at each of the sites that write a number.
    #[inline]
    pub(crate) fn displacement_doubleword(
        &mut self,
        displacement: DisplacementDoubleword,
    ) -> Result<()> {
        for value in displacement.value.to_le_bytes() {
            self.byte(Byte { value })?;
        }
        Ok(())
    }

    /// Writes one byte of immediate.
    #[inline]
    pub(crate) fn immediate_byte(
        &mut self,
        immediate: ImmediateByte,
    ) -> Result<()> {
        self.byte(Byte {
            value: immediate.value.to_unsigned(),
        })
    }

    /// Writes four bytes of immediate, low byte first.
    #[inline]
    pub(crate) fn immediate_doubleword(
        &mut self,
        immediate: ImmediateDoubleword,
    ) -> Result<()> {
        for value in immediate.value.to_le_bytes() {
            self.byte(Byte { value })?;
        }
        Ok(())
    }

    /// Writes eight bytes of immediate, low byte first.
    #[inline]
    pub(crate) fn immediate_quadword(
        &mut self,
        immediate: ImmediateQuadword,
    ) -> Result<()> {
        for value in immediate.value.to_le_bytes() {
            self.byte(Byte { value })?;
        }
        Ok(())
    }

    /// Writes the lane index an instruction ends with.
    #[inline]
    pub(crate) fn lane(&mut self, lane: Lane) -> Result<()> {
        self.byte(Byte { value: lane.index })
    }

    /// Writes the operand byte, the scaled index and the displacement one
    /// address needs.
    ///
    /// The three travel together because the encoding does not let them come
    /// apart: which of them appear is read off the address, and a site that
    /// chose them separately could announce one and write another.
    #[inline]
    pub(crate) fn address(&mut self, address: Address) -> Result<()> {
        let prefixed = self.prefixed.take();
        let asking = Asking {
            address,
            prefixed,
            opcode: prefixed.and_then(|prefixed| self.opcode(prefixed)),
        };
        match self.residing(asking)? {
            Residing::Housed(register, written, refill) => {
                return self.homed(Homing {
                    asking,
                    register,
                    written,
                    refill,
                });
            }
            Residing::Elsewhere => (),
        }
        match self.located(asking) {
            Located::Withdrawn(withdrawn) => {
                self.written = withdrawn.began;
                Ok(())
            }
            Located::Registered(register) => self.modrm(ModRm {
                mode: Mode::Direct,
                register: address.register,
                memory: register.field(),
            }),
            Located::Filed(memory) => match self.reseated(asking) {
                Reseated::Withdrawn(withdrawn) => {
                    self.written = withdrawn.began;
                    self.preceding = None;
                    Ok(())
                }
                Reseated::Topped(withdrawn) => {
                    self.written = withdrawn.began;
                    self.preceding = None;
                    self.top(Topped {
                        memory: address.memory,
                    })
                }
                Reseated::Standing => {
                    self.filed(Address {
                        register: address.register,
                        memory,
                    })?;
                    self.reseat(asking);
                    self.remember(asking);
                    self.precede(asking);
                    Ok(())
                }
            },
        }
    }

    /// Seats each guest register a record offers in a host register of its
    /// own, and reads the cell into it once.
    ///
    /// The offer arrives as a set and the pool is a list, so the two are
    /// walked against each other from the top of the file down: the offer is
    /// a bit set and carries no order, and the cell every hot body of this
    /// image reads most is the guest stack pointer, which is the highest
    /// slot the file has. Walking down hands it the first seat wherever the
    /// pool is narrower than the offer.
    ///
    /// # Why the load stands at the record's head
    ///
    /// A residence is a fact about the whole record, so the value has to be
    /// in the register before any step of the body runs and the head is the
    /// one point every road through the body passes. What it costs is one
    /// load per seat per entry, which is what [`Emitter::resident`] is
    /// declared to answer `Result` for.
    ///
    /// [`Emitter::resident`]: ::polytime_core::machine::Emitter::resident
    #[inline]
    pub(crate) fn house(&mut self, residence: Residence<'_>) -> Result<()> {
        let Residence { seats } = residence;
        self.vacate();
        match self.residency {
            Residency::Refused => return Ok(()),
            Residency::Offered => (),
        }
        let taken = evened(Evening {
            banking: self.banking,
            offered: seats.len(),
        });
        for (offer, register) in seats.iter().take(taken).zip(RESIDENCE) {
            let written = match offer.unwritten {
                true => Written::Never,
                false => Written::Maybe,
            };
            let home = match written {
                Written::Never => Home::CellMirrored,
                Written::Maybe => Home::Register,
            };
            let memory = slot(Slot {
                guest: offer.register,
            })?;
            self.settle(Sitting {
                cell: offer.register,
                memory,
                register,
                written,
                home,
            })?;
        }
        self.aligns()
    }

    /// Empties every seat.
    ///
    /// A record boundary and nothing else, because a residence is the
    /// record's own and the body on the other side of the boundary was
    /// offered its own set.
    #[inline]
    pub(crate) fn vacate(&mut self) {
        self.housed = [None; residence()];
        self.settling = None;
    }

    /// Writes one seat down and reads its cell into the register.
    #[inline]
    fn settle(&mut self, sitting: Sitting) -> Result<()> {
        let Some(seat) = self.housed.iter().position(Option::is_none) else {
            return Ok(());
        };
        let Some(cell) = self.housed.get_mut(seat) else {
            return Ok(());
        };
        *cell = Some(Housed {
            cell: sitting.cell,
            memory: sitting.memory,
            register: sitting.register,
            freshness: Freshness::Fresh,
            written: sitting.written,
            home: sitting.home,
        });
        match keeping(sitting.register) {
            Keeping::Free => (),
            Keeping::Owed => self.stacks(sitting.register)?,
        }
        self.fetch(Fetching {
            memory: sitting.memory,
            register: sitting.register,
        })
    }

    /// Pushes one host register a record has to give back.
    #[inline]
    fn stacks(&mut self, register: Register) -> Result<()> {
        self.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register.extended(),
        })?;
        self.byte(Byte {
            value: Primary::PushRegister.folded(Folded { register }),
        })?;
        self.prefixed = None;
        self.preceding = None;
        Ok(())
    }

    /// Whether the registers this record pushed leave the host stack on the
    /// boundary a call needs.
    ///
    /// **The fault this exists for.** The platform requires the stack aligned
    /// to sixteen bytes at every call, and a record that pushed an odd number
    /// of registers stands eight bytes off it for the whole of its body. The
    /// body runs anyway; what does not is the first host row reached from it
    /// that spells an aligned move. `ReverseInner::search` seats guest
    /// registers zero, one and two in `%rbx`, `%r12` and `%r13` — three, an
    /// odd number — and the host it calls faulted on
    /// `movaps %xmm0,0x850(%rsp)` with `yield-now-by-host` answering 139.
    #[inline]
    #[must_use]
    fn padding(&self) -> Padding {
        let mut owed = 0_usize;
        for seat in self.housed.into_iter().flatten() {
            match keeping(seat.register) {
                Keeping::Free => (),
                Keeping::Owed => owed = owed.wrapping_add(1),
            }
        }
        match owed % 2 {
            0 => Padding::Even,
            _ => Padding::Odd,
        }
    }

    /// Spends one word where the pushes left the stack off the boundary.
    ///
    /// Directed once, after every seat of the record is taken, so the word is
    /// the last thing pushed and [`Self::restores`] takes it back first. The
    /// register is a caller-saved one this machine holds nothing in, so what
    /// the word carries is never read.
    #[inline]
    pub(crate) fn aligns(&mut self) -> Result<()> {
        match self.padding() {
            Padding::Even => Ok(()),
            Padding::Odd => self.stacks(padding()),
        }
    }

    /// Pops every host register this record pushed where it opened, in the
    /// order that undoes the pushing.
    ///
    /// Directed at the byte a return is spelled on and nowhere else. A stop
    /// asks for nothing here: an invalid opcode reaches nothing after it, so
    /// the stack it leaves standing is never read.
    #[inline]
    pub(crate) fn restores(&mut self) -> Result<()> {
        match self.padding() {
            Padding::Even => (),
            Padding::Odd => self.unstacks(padding())?,
        }
        for seat in self.housed.into_iter().rev() {
            let Some(Housed { register, .. }) = seat else {
                continue;
            };
            match keeping(register) {
                Keeping::Free => continue,
                Keeping::Owed => (),
            }
            self.unstacks(register)?;
        }
        Ok(())
    }

    /// Pops one host register back off the stack.
    #[inline]
    fn unstacks(&mut self, register: Register) -> Result<()> {
        self.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register.extended(),
        })?;
        self.byte(Byte {
            value: Primary::PopRegister.folded(Folded { register }),
        })?;
        self.prefixed = None;
        self.preceding = None;
        Ok(())
    }

    /// Reads one seated cell out of the file and into its host register.
    #[inline]
    fn fetch(&mut self, fetching: Fetching) -> Result<()> {
        let Fetching { memory, register } = fetching;
        self.rex(Rex {
            size: OperandSize::Quadword,
            register: register.extended(),
            index: Extended::Low,
            base: memory.base.extended(),
        })?;
        self.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.filed(Address {
            register: register.field(),
            memory,
        })?;
        self.prefixed = None;
        self.preceding = None;
        Ok(())
    }

    /// Writes one seated register back into the cell it stands for.
    ///
    /// [`Self::fetch`] the other way, and the whole of what
    /// [`Settled::EndedOwing`] asks for. A seat that is [`Home::Register`]
    /// holds a value the cell does not, so every point that could let
    /// somebody else read the cell — a call, a return, a stop, a transfer of
    /// control, the record's own ending — is preceded by this, and nothing
    /// downstream of it can read a number nobody wrote.
    #[inline]
    fn keep(&mut self, sitting: Sitting) -> Result<()> {
        let Sitting {
            memory, register, ..
        } = sitting;
        self.rex(Rex {
            size: OperandSize::Quadword,
            register: register.extended(),
            index: Extended::Low,
            base: memory.base.extended(),
        })?;
        self.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.filed(Address {
            register: register.field(),
            memory,
        })?;
        self.prefixed = None;
        self.preceding = None;
        Ok(())
    }

    /// Pays what the seats owe the file where somebody else reads it, and
    /// marks every one of them stale.
    ///
    /// The answer is [`housed`](::polytime_core::machine::housed)'s and not this machine's, so an arm added to
    /// [`Home`] or [`Leaving`] is named there rather than falling to a
    /// comparison written here.
    ///
    /// **The home is the seat's own and no longer a constant.** It was
    /// written [`Home::CellMirrored`] at every one of these points, which is
    /// a true statement about every seat handed out so far and a false one
    /// about the arrangement: a constant there makes [`housed`](::polytime_core::machine::housed) answer
    /// [`Settled::Ended`] whatever the seat is, so a seat holding a value the
    /// cell does not could never be handed out, and the seven cells the walk
    /// calls written — 3,736 of the 4,251 file touches the two hot bodies
    /// have left — had no road into a register. The seat carries its home now
    /// and the debt is spelled here.
    ///
    /// What does not change is the copy. Every register of [`RESIDENCE`] is
    /// one the platform lets a callee destroy, so what stands in it once
    /// control comes back is the callee's, and a read served from it after
    /// that would read a number nobody wrote.
    #[inline]
    pub(crate) fn leaves(&mut self, settling: Settling) -> Result<()> {
        self.settles(settling)?;
        self.settling = Some(settling);
        for seat in self.housed.iter_mut().flatten() {
            seat.freshness = Freshness::Stale;
        }
        Ok(())
    }

    /// Reaches one place in the guest's linear memory, at an address the
    /// guest formed and a displacement the row carries.
    ///
    /// **One instruction where the processor has one.** A guest's address is
    /// an offset into the memory this host lent it, so every access is that
    /// offset plus the base the memory stands at, and this machine spelled
    /// the plus: an addition of [`linear_memory`] into the register holding
    /// the offset, and then the access against that register. The processor
    /// forms exactly that address in one operand byte — a base, an index and
    /// a displacement — and [`Self::indexed_address`] already spells it,
    /// which is what the frame rows use.
    ///
    /// **What the fold takes away, and why nothing here needs it.** The
    /// addition leaves two things behind: the sum, in the register that held
    /// the offset, and the flags. No row of this family reads either — the
    /// register is overwritten by the access one instruction later where the
    /// access loads, and is dead at the row's end where it stores — so the
    /// two spellings answer the same thing and one of them is a whole
    /// instruction shorter. It asks nothing of the walk and vouches for
    /// nothing: the offset is loaded narrow into a whole register either way,
    /// and an index the processor reads whole is the same number the addition
    /// added.
    ///
    /// Counted over the standing image, `add %rsi,%rax` and `add %rsi,%r11`
    /// stand 1,354 times in `Dlmalloc::malloc` and 402 in `Dlmalloc::free` —
    /// 14.7% and 13.7% of the two bodies — and 764 and 580 of them are
    /// followed by exactly the four-byte load and the four-byte store this is
    /// reached from.
    #[inline]
    pub(crate) fn reaches(&mut self, reached: Reached) -> Result<()> {
        let Reached {
            primary,
            size,
            value,
            address,
            displacement,
        } = reached;
        match self.folding {
            Folding::Added => {
                self.rex(Rex {
                    size: OperandSize::Quadword,
                    register: address.extended(),
                    index: Extended::Low,
                    base: linear_memory().extended(),
                })?;
                self.byte(Byte {
                    value: Primary::AddIntoRegister.byte(),
                })?;
                self.modrm(ModRm {
                    mode: Mode::Direct,
                    register: address.field(),
                    memory: linear_memory().field(),
                })?;
                self.rex(Rex {
                    size,
                    register: value.extended(),
                    index: Extended::Low,
                    base: address.extended(),
                })?;
                self.byte(Byte {
                    value: primary.byte(),
                })?;
                self.address(Address {
                    register: value.field(),
                    memory: Memory {
                        base: address,
                        displacement,
                    },
                })
            }
            Folding::Indexed => {
                self.rex(Rex {
                    size,
                    register: value.extended(),
                    index: address.extended(),
                    base: linear_memory().extended(),
                })?;
                self.byte(Byte {
                    value: primary.byte(),
                })?;
                self.indexed_address(IndexedAddress {
                    register: value.field(),
                    base: linear_memory(),
                    index: address,
                    scale: Scale::Byte,
                    displacement,
                })
            }
        }
    }

    /// Pays what the seats owe before a call forms the callee's arguments,
    /// where this machine still spells that payment.
    ///
    /// **The row that paid twice.** A call of arguments is two leavings in
    /// this emitter and always was: one written where the row opens, before
    /// a single argument is formed, and one written at the transfer. The
    /// second is the call; the first is not a leaving at all. Nothing stands
    /// between them but rows this machine wrote itself — one load and one
    /// store a register, into the file both sides read — and no road out of
    /// them reaches anything that could read a cell.
    ///
    /// [`Self::settles`] does not ask whether it has already paid, so both
    /// wrote out every seat holding a value the cell did not: measured over
    /// the standing image, the six seats of [`RESIDENCE`] are written back to
    /// the file two hundred and thirty-five thousand nine hundred and
    /// ninety-four times against thirty-one thousand and sixty-nine calls,
    /// which is seven and a half a call where six is the whole bank.
    ///
    /// What the first one bought was staleness: every seat is marked stale by
    /// [`Self::leaves`], so the argument rows behind it read the file rather
    /// than the register. That is a cost and never a gain. An argument read
    /// out of a seat is a register named in an operand byte, and a seated
    /// cell an argument row *writes* is answered by [`Self::residing`] the
    /// same way with the leaving gone: a seat holding the value is written in
    /// the register and paid once at the transfer, and a seat mirroring its
    /// cell is dropped there and the store goes to the file, which is where
    /// the callee reads it.
    ///
    /// [`Self::residing`]: Assembler::residing
    #[inline]
    pub(crate) fn forms(&mut self, settling: Settling) -> Result<()> {
        match self.paying {
            Paying::Twice => self.leaves(settling),
            Paying::Once => Ok(()),
        }
    }

    /// Reads back every seat a call could have written behind this machine's
    /// back.
    ///
    /// A seat that is [`Home::Register`] handed the cell its value before the
    /// call, and the body entered may have written that cell — every guest
    /// register is the callee's to write. So the cell is authoritative across
    /// the call in both directions and the register is read back here,
    /// whatever the platform did to the register itself.
    ///
    /// **Read back exactly what was written out and nothing else.** The debt
    /// and this are one arrangement seen from both sides: a cell handed to
    /// the callee is the callee's to change, so it is read back; a cell the
    /// callee's own declaration cannot name was never written out, so the
    /// cell still holds the elder value and reading it back would put that
    /// elder value into a register holding the true one. So this asks
    /// [`owed`] the same question [`Self::settles`] asked, with the same
    /// reader, and reads back the seats that answered
    /// [`Settled::EndedOwing`].
    #[inline]
    pub(crate) fn resumes(&mut self, settling: Settling) -> Result<()> {
        let Settling { leaving, reader } = settling;
        for seat in self.housed {
            let Some(Housed {
                cell,
                memory,
                register,
                home,
                ..
            }) = seat
            else {
                continue;
            };
            match owed(Owed {
                cell,
                housing: Housing {
                    home,
                    leaving: Some(leaving),
                },
                reader: narrowable(Narrowable {
                    keeping: keeping(register),
                    cell,
                    reader,
                }),
            }) {
                Settled::Stands
                | Settled::Ended
                | Settled::EndedUnread => continue,
                Settled::EndedOwing => (),
            }
            self.fetch(Fetching { memory, register })?;
        }
        for seat in self.housed.iter_mut().flatten() {
            match seat.home {
                Home::Register => seat.freshness = Freshness::Fresh,
                Home::CellAlone | Home::CellMirrored => (),
            }
        }
        Ok(())
    }

    /// Pays what the seats owe the file, and leaves the copies standing.
    ///
    /// The half of [`Self::leaves`] a transfer of control inside the record
    /// needs. A jump reaches a byte of this same record with this same
    /// machine holding this same register, so nothing about the copy ends
    /// there and staling it would buy a read back at the landing for
    /// nothing — which is the very cost [`Self::lands`] was written to
    /// refuse. What *does* end there is this machine's ability to say which
    /// road the file was last written on, so a seat that is
    /// [`Home::Register`] hands the cell its value before the transfer and
    /// every road out of the row carries a file somebody else can read.
    ///
    /// Sixty-four rows transfer control and none of them paid anything:
    /// `Jump`, `BrTable32` and the sixty-two `BrIf*`. They pay here.
    ///
    /// **The reader is asked for and no longer assumed.** [`owed`] is
    /// [`housed`](::polytime_core::machine::housed) narrowed by the one fact the housing cannot carry: how far
    /// into the file the body this leaving hands it to actually reaches. A
    /// call of two arguments names `R0` and `R1` and nothing above them, so a
    /// seat holding `R5` across it owed a write-back to a reader the format
    /// says does not exist. Reached with [`Reader::Whole`] this answers
    /// [`housed`](::polytime_core::machine::housed) arm for arm, so a row that cannot name its reader keeps
    /// paying exactly what it paid.
    #[inline]
    pub(crate) fn settles(&mut self, settling: Settling) -> Result<()> {
        let Settling { leaving, reader } = settling;
        for seat in self.housed {
            let Some(Housed {
                cell,
                memory,
                register,
                written,
                home,
                ..
            }) = seat
            else {
                continue;
            };
            match owed(Owed {
                cell,
                housing: Housing {
                    home,
                    leaving: Some(leaving),
                },
                reader: narrowable(Narrowable {
                    keeping: keeping(register),
                    cell,
                    reader,
                }),
            }) {
                Settled::Stands
                | Settled::Ended
                | Settled::EndedUnread => (),
                Settled::EndedOwing => self.keep(Sitting {
                    cell,
                    memory,
                    register,
                    written,
                    home,
                })?,
            }
        }
        Ok(())
    }

    /// Reads back every seat whose cell no step of this record writes.
    ///
    /// Directed at the byte a call comes back to and nowhere else. The
    /// registers a seat sits in are the ones the platform lets a callee
    /// destroy, so what stands in them after a call is the callee's; a cell
    /// no step writes has one value for the whole record, so one read here
    /// puts it back and every road past this point carries it again.
    ///
    /// **The leaving is taken and never named again.** What this owes is
    /// decided by the reader [`Self::leaves`] was given, and a site that
    /// named it a second time here could name it differently — which is the
    /// wide reading of a narrow payment [`Self::settling`] exists to make
    /// unspellable. A return with no leaving behind it is a defect of the row
    /// that wrote it and is refused by name, because the alternative is a
    /// machine guessing at a debt.
    #[inline]
    pub(crate) fn returns(&mut self) -> Result<()> {
        let Some(settling) = self.settling.take() else {
            bail!(
                InvalidInput,
                "a record comes back from an entry it never left for"
            )
        };
        self.resumes(settling)?;
        for seat in self.housed {
            let Some(Housed {
                memory,
                register,
                written: Written::Never,
                ..
            }) = seat
            else {
                continue;
            };
            self.fetch(Fetching { memory, register })?;
        }
        for seat in self.housed.iter_mut().flatten() {
            match seat.written {
                Written::Never => seat.freshness = Freshness::Fresh,
                Written::Maybe => (),
            }
        }
        Ok(())
    }

    /// Reads back every seat the row just spelled parted from its cell, at
    /// the byte that row ends on.
    ///
    /// **The hole this closes.** A write of a seated cell leaves the register
    /// holding the elder value, and the repair used to stand at the next
    /// *reader* of the cell: one load per stretch that reads it at all, and
    /// none where nothing reads it. That is the right count and the wrong
    /// place. The reader is reached on one road; a branch spelled between the
    /// write and that reader carries the elder value to a landing this
    /// emitter has already decided is fresh, because a landing keeps a
    /// [`Written::Never`] seat rather than dropping it.
    ///
    /// `Dlmalloc::malloc` is that branch. The frame it opens subtracts its
    /// extent from guest register thirty, the request-size test three
    /// instructions later leaves for the large-request road, and the seat
    /// stood eleven thousand six hundred and sixty-four bytes above the cell
    /// on every one of the two hundred and forty-one allocations
    /// `malloc-4-kib-uninit-1000-x` makes before the heap it wrote into
    /// answered `psize >= size + min_overhead` false.
    ///
    /// Read back where the write ends and the register parts from the cell
    /// for the length of one row on every road, so no landing and no jump can
    /// carry the elder value. The count does not change in either hot body:
    /// each frame row is followed by a reader of the cell, so the load this
    /// opens is the load the reader would have opened.
    #[inline]
    pub(crate) fn freshen(&mut self) -> Result<()> {
        for seat in self.housed {
            let Some(Housed {
                memory,
                register,
                freshness: Freshness::Stale,
                ..
            }) = seat
            else {
                continue;
            };
            self.fetch(Fetching { memory, register })?;
        }
        for seat in self.housed.iter_mut().flatten() {
            seat.freshness = Freshness::Fresh;
        }
        Ok(())
    }

    /// Drops the seats a landing cannot vouch for, and keeps the ones it
    /// needs not.
    ///
    /// **Where the whole cost of a residence was.** A landing is reached from
    /// roads this straight line cannot see, so a seat whose cell some step
    /// writes holds one road's value and is dropped here — the next reader
    /// reads it back, which is the very instruction it would have spelled
    /// with no seat at all.
    ///
    /// A seat the walk marks [`Written::Never`] owes none of that. No step of
    /// the record writes the cell, the only thing that ever writes the
    /// register is the read at the record's head and the read after a call,
    /// so every road into this landing carries the same value and dropping it
    /// would buy a load a landing for nothing. `Dlmalloc::malloc` grew six
    /// hundred and twenty-one instructions and `free` two hundred and seven
    /// when this dropped everything.
    #[inline]
    pub(crate) fn lands(&mut self) {
        for seat in self.housed.iter_mut().flatten() {
            match seat.home {
                Home::Register => (),
                Home::CellAlone | Home::CellMirrored => match seat.written {
                    Written::Never => (),
                    Written::Maybe => seat.freshness = Freshness::Stale,
                },
            }
        }
    }


    /// Whether the cell one address names is served out of a host register.
    ///
    /// Three things have to hold, and nothing here can refuse: a machine that
    /// answers [`Residing::Elsewhere`] spells exactly the instruction it
    /// spelled before a seat existed, which is why every answer this can give
    /// is a correct one.
    ///
    /// - A seat names the cell. Nothing else is a residence.
    /// - The register still carries what the cell holds. It stops carrying it
    ///   at a call and at every write of the cell, and it starts again where
    ///   [`Self::returns`] reads it back.
    /// - The instruction reads its memory field and writes nothing to it,
    ///   which [`reads_its_memory_field`] answers over the closed set of this
    ///   processor's opcodes and an opcode this reader cannot take apart
    ///   answers as a write.
    ///
    /// A write is spelled against the cell and leaves the copy stale. It is
    /// not refused and it is not folded: the cell is authoritative on every
    /// road, so the instruction the row wrote is the right instruction
    /// whatever width it carries — which is the whole reason the cell keeps
    /// the value and the register only copies it.
    #[inline]
    fn residing(&mut self, asking: Asking) -> Result<Residing> {
        let Asking {
            address,
            prefixed,
            opcode,
        } = asking;
        let Some(prefixed) = prefixed else {
            return Ok(Residing::Elsewhere);
        };
        let reads = opcode.is_some_and(|opcode| {
            reads_its_memory_field(Spelled {
                opcode,
                extension: address.register,
            })
        });
        let Some(seat) = self
            .housed
            .iter_mut()
            .flatten()
            .find(|seat| seat.memory == address.memory)
        else {
            return Ok(Residing::Elsewhere);
        };
        let register = seat.register;
        let written = seat.written;
        let home = seat.home;
        let refill = match seat.freshness {
            Freshness::Fresh => Refill::Standing,
            Freshness::Stale => Refill::Needed,
        };
        let heads = prefixed.began == self.row;
        match (home, reads, refill, heads) {
            (Home::Register, _, _, _) => {
                seat.freshness = Freshness::Fresh;
                Ok(Residing::Housed(register, written, Refill::Standing))
            }
            (Home::CellAlone | Home::CellMirrored, true, Refill::Standing, _) => {
                seat.freshness = Freshness::Fresh;
                Ok(Residing::Housed(register, written, refill))
            }
            (
                Home::CellAlone | Home::CellMirrored,
                true,
                Refill::Needed,
                true,
            ) => {
                seat.freshness = Freshness::Fresh;
                Ok(Residing::Housed(register, written, refill))
            }
            (
                Home::CellAlone | Home::CellMirrored,
                true,
                Refill::Needed,
                false,
            ) => Ok(Residing::Elsewhere),
            (Home::CellAlone | Home::CellMirrored, false, _, _) => {
                seat.freshness = Freshness::Stale;
                Ok(Residing::Elsewhere)
            }
        }
    }

    /// Opens one read of a seated cell at the head of the instruction now
    /// being spelled, and answers where that instruction now begins.
    ///
    /// **The reason a landing costs nothing.** A seat that is read back at
    /// every landing pays a load per landing per seat whether or not the body
    /// goes on to read the cell, and that was measured a loss. A seat that is
    /// read back *where a read of it is being spelled* pays exactly one load
    /// per stretch that reads the cell at all, and the read it opens is the
    /// very read the instruction would have spelled against the file anyway.
    ///
    /// The bytes already written are the prefix and the opcode, which is at
    /// most [`head_bytes`]. They are lifted out, the emitter is wound back to
    /// where they stood, the read is spelled there, and they are written down
    /// again after it — so the instruction keeps every byte it had and only
    /// its position moves.
    ///
    /// # Why the span this opens cannot be jumped into
    ///
    /// Control enters a record's bytes at a landing and nowhere else, and
    /// [`Self::leaves`] marks every seat stale at each of them. So a stretch
    /// that serves a read out of a seat holds no landing between the read
    /// this opens and the read it serves: if one stood there, the seat would
    /// have been stale at the second and this would have opened a read there
    /// too.
    #[inline]
    fn refill(&mut self, refilling: Refilling) -> Result<usize> {
        let Refilling {
            began,
            memory,
            register,
            refill,
            ..
        } = refilling;
        match refill {
            Refill::Standing => return Ok(began),
            Refill::Needed => (),
        }
        let mut head = [u8::default(); head_bytes()];
        let Some(spelled) = self.into.get(began..self.written) else {
            bail!(
                InvalidData,
                "an instruction beginning at byte {began} stands past the {} \
                 this record was lent",
                self.into.len()
            )
        };
        let spent = spelled.len();
        let Some(room) = head.get_mut(..spent) else {
            bail!(
                Unsupported,
                "an instruction beginning at byte {began} had {spent} bytes \
                 written before its address, which is more than the {} a \
                 prefix and an opcode occupy",
                head_bytes()
            )
        };
        room.copy_from_slice(spelled);
        self.written = began;
        self.fetch(Fetching { memory, register })?;
        let opened = self.written;
        for byte in head.into_iter().take(spent) {
            self.byte(Byte { value: byte })?;
        }
        Ok(opened)
    }

    /// Spells one instruction's memory field against the register its cell is
    /// seated in.
    ///
    /// # Why the prefix is rewritten rather than written
    ///
    /// The prefix carries the upper bit of the memory field's name and it was
    /// already written, for the register the file is entered through. Every
    /// register of [`RESIDENCE`] sits in the other half of the file, so that
    /// bit has to change, and the byte it lives in is behind this emitter's
    /// position by the time an address is asked for. Where the instruction
    /// spelled a prefix the byte is overwritten in place; where it spelled
    /// none — which is what a doubleword instruction over the low half says —
    /// one byte of room is opened at the head of the instruction and the
    /// prefix is written into it.
    ///
    /// Opening that room is safe at exactly the instructions that need it. A
    /// prefix is omitted only where every field names the low half and the
    /// operands are four bytes wide, and an instruction whose operands are
    /// one byte wide carries its prefix empty rather than omitting it —
    /// which is [`Self::rex_always`] — so no instruction whose meaning a
    /// prefix would change is reached here.
    #[inline]
    fn homed(&mut self, homing: Homing) -> Result<()> {
        let Homing {
            asking,
            register,
            written,
            refill,
        } = homing;
        let Asking {
            address, prefixed, ..
        } = asking;
        let Some(Prefixed { prefix, began }) = prefixed else {
            return Ok(());
        };
        let began = self.refill(Refilling {
            began,
            memory: address.memory,
            register,
            written,
            refill,
        })?;
        self.reprefix(Reprefixing {
            prefix,
            began,
            base: register.extended(),
        })?;
        self.preceding = None;
        self.modrm(ModRm {
            mode: Mode::Direct,
            register: address.register,
            memory: register.field(),
        })
    }

    /// Rewrites one instruction's prefix so its memory field names the other
    /// half of the file.
    #[inline]
    fn reprefix(&mut self, reprefixing: Reprefixing) -> Result<()> {
        let Reprefixing {
            prefix,
            began,
            base,
        } = reprefixing;
        let wanted = Rex {
            size: prefix.size,
            register: prefix.register,
            index: prefix.index,
            base,
        };
        match (prefix.presence(), wanted.presence()) {
            (Presence::Omitted, Presence::Omitted) => Ok(()),
            (Presence::Written, Presence::Omitted)
            | (Presence::Written, Presence::Written) => {
                let Some(cell) = self.into.get_mut(began) else {
                    bail!(
                        WriteZero,
                        "an instruction beginning at byte {began} carries a \
                         prefix past the {} this record was lent",
                        self.into.len()
                    )
                };
                *cell = wanted.byte();
                Ok(())
            }
            (Presence::Omitted, Presence::Written) => {
                let Some(end) =
                    self.written.checked_add(mem::size_of::<u8>())
                else {
                    bail!(
                        WriteZero,
                        "a record wanted a byte past the {} this host counts",
                        self.into.len()
                    )
                };
                let Some(room) = self.into.get_mut(began..end) else {
                    bail!(
                        WriteZero,
                        "an instruction beginning at byte {began} wants one \
                         byte of room past the {} this record was lent",
                        self.into.len()
                    )
                };
                let Some(head) = room.len().checked_sub(mem::size_of::<u8>())
                else {
                    bail!(
                        InvalidData,
                        "an instruction beginning at byte {began} has been \
                         written no opcode to open room before"
                    )
                };
                room.copy_within(..head, mem::size_of::<u8>());
                let Some(cell) = room.first_mut() else {
                    bail!(
                        WriteZero,
                        "an instruction beginning at byte {began} was opened \
                         no room for a prefix"
                    )
                };
                *cell = wanted.byte();
                self.written = end;
                Ok(())
            }
        }
    }

    /// Whether the store now being spelled and the row immediately before it
    /// leave the cell they both name exactly as they found it.
    ///
    /// **The normalisation this machine plants and then does not need.** A
    /// guest cell is a machine word and a thirty-two bit value fills half of
    /// it, so a row that widens such a value reads the low half — which
    /// clears the half above it in the host register — and writes the whole
    /// word back. Where the cell's upper half already stood at zero the two
    /// rows leave it at zero, which is what it already held, and the pair
    /// says nothing at all.
    ///
    /// Whether it says nothing is not decided here: the three statements go
    /// to [`kept`], which walks the closed product of them, and the fold
    /// stands only where that answers [`Kept::Whole`]. The one this machine
    /// has to produce is `before` — what stood above the value when the pair
    /// began — and it is read out of [`Assembler::seats`], which answers
    /// [`Seated::Kept`] for every cell it cannot vouch for. That answer is
    /// safe and costs the fold.
    ///
    /// # Why no permission is asked for
    ///
    /// [`Assembler::located`] answers only where the walk handed this machine
    /// a permission naming a cell, because what it is doing is *reading a
    /// value out of a register the walk vouched for*. Nothing of the sort is
    /// happening here. The load being wound back is one this machine planted
    /// itself one instruction ago, the store being wound back is the one it
    /// is spelling now, and both facts are in the bytes already written. A
    /// fold laid on the forwarding path would be asking the walk's permission
    /// for a question the walk was never asked — which is how the guest stack
    /// pointer's window came out byte for byte identical on both arms.
    ///
    /// # What the widths say
    ///
    /// A narrow read put back at the whole width is the only pairing that
    /// changes anything above the value: it clears the half above it. Every
    /// other pairing of the two widths puts back exactly the bytes it took,
    /// so `standing` is [`Seated::Kept`] and the fold stands whatever the
    /// cell held — which is the whole of why a whole-width self copy needs no
    /// `before` at all.
    #[inline]
    #[must_use]
    fn reseated(&self, asking: Asking) -> Reseated {
        let Asking {
            address,
            prefixed,
            opcode,
        } = asking;
        let standing = Reseated::Standing;
        let (Some(prefixed), Some(opcode), Some(preceding)) =
            (prefixed, opcode, self.preceding)
        else {
            return standing;
        };
        let Some(register) = Register::named(Named {
            field: address.register,
            extended: prefixed.prefix.register,
        }) else {
            return standing;
        };
        let paired = self.withdrawing == Withdrawing::Settled
            && opcode == Primary::Store
            && address.memory.base == register_file()
            && preceding.read == Some(address.memory)
            && preceding.register == register
            && preceding.ended == prefixed.began;
        let above = match (preceding.size, prefixed.prefix.size) {
            (OperandSize::Doubleword, OperandSize::Quadword) => {
                Seated::Cleared
            }
            (OperandSize::Doubleword, OperandSize::Doubleword)
            | (OperandSize::Quadword, OperandSize::Doubleword)
            | (OperandSize::Quadword, OperandSize::Quadword) => Seated::Kept,
        };
        let before = self.seats.at(address.memory);
        let whole = kept(Seating {
            before,
            folded: Seated::Kept,
            standing: above,
        });
        let topped = kept(Seating {
            before,
            folded: Seated::Cleared,
            standing: above,
        });
        let wound = Withdrawn {
            began: preceding.began,
        };
        match (paired, whole, topped, self.topping) {
            (false, _, _, _) | (true, Kept::Parted, Kept::Parted, _) => {
                standing
            }
            (true, Kept::Parted, Kept::Whole, Topping::Nothing) => standing,
            (true, Kept::Whole, _, _) => Reseated::Withdrawn(wound),
            (true, Kept::Parted, Kept::Whole, Topping::Cleared) => {
                Reseated::Topped(wound)
            }
        }
    }

    /// Writes nothing into the half of one cell that stands above the value.
    ///
    /// The one row [`Reseated::Topped`] winds a round trip back to. It writes
    /// four bytes of zero at the byte the upper half begins, which is the
    /// cell's own address one narrow half along, so the value below it is
    /// left exactly as the round trip left it and the half above comes out at
    /// zero exactly as the round trip left that.
    ///
    /// # Why every record of the bytes behind is dropped here
    ///
    /// **This is the difference between winding two rows back to nothing and
    /// winding them back to something.** [`Reseated::Withdrawn`] leaves the
    /// emitter standing at the byte the pair began, so every byte a carrier
    /// or a clearing names is *ahead* of it and the walk that reads those
    /// bytes back refuses on the position alone. This writes seven bytes into
    /// that same room, so the byte a carrier names lands in the *middle* of
    /// an instruction that was never there when the carrier was written, and
    /// a walk from it decodes bytes nobody spelled.
    ///
    /// So the carrier a load left, the load slot beside it and every clearing
    /// go, which is the same answer [`Assembler::end`] gives at a boundary and
    /// for the same reason: what a reader would read back is no longer what
    /// was written.
    #[inline]
    fn top(&mut self, topping: Topped) -> Result<()> {
        let Topped { memory } = topping;
        let Ok(half) = i32::try_from(doubleword_bytes()) else {
            bail!(
                Unsupported,
                "the narrow half of a machine word is {} bytes, which is \
                 further than an address reaches from its base",
                doubleword_bytes()
            )
        };
        let Some(displacement) = memory.displacement.checked_add(half) else {
            bail!(
                Unsupported,
                "the cell at {} has its upper half further into the file than \
                 an address reaches from its base",
                memory.displacement
            )
        };
        let upper = Memory {
            base: memory.base,
            displacement,
        };
        self.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: upper.base.extended(),
        })?;
        self.byte(Byte {
            value: Primary::StoreImmediate.byte(),
        })?;
        self.filed(Address {
            register: MoveExtension::Immediate.field(),
            memory: upper,
        })?;
        self.immediate_doubleword(ImmediateDoubleword { value: i32::ZERO })?;
        self.prefixed = None;
        self.preceding = None;
        self.held = None;
        self.loaded = None;
        self.clearings = Clearings::joined();
        self.seats.seat(Seat {
            memory,
            above: Seated::Cleared,
        });
        Ok(())
    }

    /// The opcode of the instruction being spelled, where it is one this
    /// processor writes in a single byte.
    ///
    /// The byte before an operand byte is that operand byte's opcode: this
    /// processor spells prefixes, then the escape, then the opcode, then the
    /// operand byte, and nothing stands between the last two. So the one
    /// thing a row does not hand [`Self::address`] — whether the memory it
    /// names is being read or written — is already written down one byte
    /// back, and reading it there is what keeps five hundred and fifty bodies
    /// from having to say it a second time.
    ///
    /// # Why the position is checked and not only the byte
    ///
    /// An opcode read out of the two-byte space is a byte that follows the
    /// escape, and the numbers of the two spaces are two numberings: the
    /// second byte of a widening is the number of some entirely different
    /// one-byte opcode, and a landing that read it as one would be answering
    /// about an instruction nobody spelled. A one-byte opcode sits exactly
    /// one prefix past where the instruction began and an escaped one never
    /// does, so the distance is the whole of the difference and it is checked
    /// here rather than trusted.
    #[inline]
    #[must_use]
    fn opcode(&self, prefixed: Prefixed) -> Option<Primary> {
        let head = prefixed
            .began
            .checked_add(prefixed.prefix.presence().bytes())?;
        let last = self.written.checked_sub(mem::size_of::<u8>())?;
        let byte = self.into.get(last).copied()?;
        (head == last)
            .then_some(byte)
            .and_then(|byte| Primary::try_from(byte).ok())
    }

    /// Where the value one address names is read from.
    ///
    /// Every one of the following has to hold before an address is answered
    /// out of a register, and each closes a way the answer could be wrong:
    ///
    /// - The walk named a cell for this step, and said how far its permission
    ///   reaches. The permission is *read* here and not spent, because what
    ///   makes a later address in the same body safe is no longer its
    ///   position: the bytes between the write and this read are walked and
    ///   the register is vouched for, so an address that comes second in a
    ///   row reaches the cell exactly when the first one did not write over
    ///   it. Spending the permission at the first address — which is what
    ///   this did while adjacency was the whole rule — refused every row
    ///   whose forwarded operand is not the one it loads first.
    /// - The cell it named is of the integer file. The other two banks are
    ///   written out of vector registers and read back by other opcodes, and
    ///   [`Bank`] travelling with the cell is what lets this say so instead
    ///   of comparing two register numbers that mean different cells.
    /// - The instruction reads its memory field and writes nothing back to
    ///   it, which [`reads_its_memory_field`] answers over the closed set of
    ///   this processor's opcodes. A store spelled against a register would
    ///   write the register and leave the cell holding what it held, and the
    ///   directive gives no permission to drop a write.
    /// - The address is that cell's own address in the file, by the same
    ///   [`slot`] every row reaches it through.
    /// - This emitter wrote that cell, and the instruction it wrote it with
    ///   ended exactly where this instruction began. Anything at all between
    ///   the two is an instruction that may have written the register.
    /// - The write that filled the cell was at least as wide as this read. A
    ///   cell is one machine word; a write of half a word leaves the upper
    ///   half of it holding what an earlier store put there, and no register
    ///   holds that, so a whole-word read of a half-word write would read
    ///   bytes the register never carried.
    /// - The half of the file the register sits in is the half the prefix
    ///   already names for the memory field. Three of the four bits of that
    ///   field's name are written in the operand byte and the fourth is
    ///   written in the prefix, which was spelled for the file's own base
    ///   register — so a register out of the other half would be spelled here
    ///   as its counterpart in this one.
    ///
    /// # Three answers, because one of them is nothing
    ///
    /// An address that survives all of the above is spelled against the
    /// register instead of against memory, which is [`Located::Registered`]:
    /// the operand byte names a register in both fields, the displacement is
    /// not written, and no cell is read. That is the answer for a comparison
    /// against the file, for a widening of it, and for a read of one cell
    /// into a register that is not the one it was written out of.
    ///
    /// One shape of it is answered differently. Where the instruction is a
    /// load and the register it reads into is the very register the cell was
    /// written out of — both halves of the name agreeing — the instruction is
    /// the move a register makes to itself, and what such a move *does* is
    /// decided by how wide it is. At the full width of the machine it leaves
    /// every bit as it found it, which is [`Located::Withdrawn`]: the
    /// emission is wound back to where the instruction began and nothing is
    /// spelled at all. At half that width it clears the upper half of its
    /// register, which is a value the read was asked for and not silence, so
    /// it is spelled like any other.
    /// # What this cannot reach, and the cell that proves it
    ///
    /// Nothing here is asked at all unless the walk handed this machine a
    /// permission naming the cell. The pair this machine writes down is the
    /// *second* half of the answer and never the first: a cell standing in a
    /// register buys nothing where no permission names it.
    ///
    /// The guest stack pointer is where that shows. It is slot thirty of the
    /// file, `Dlmalloc::free` reads it 267 times and `malloc` 947, and each
    /// body writes it exactly twice — the frame taken at the top and given
    /// back at the bottom, both spelled as an immediate added to memory
    /// rather than a register stored into it. So 265 and 945 of those reads
    /// read one value that never changes while they run, and not one of them
    /// is closed.
    ///
    /// It is not the width and not the displacement, and both were read out
    /// rather than argued: the cell at `0xe8` needs the same four-byte
    /// displacement and the seating handle closed eleven of its reads, and
    /// this cell is read at both widths. It was also given a standing pair of
    /// its own — a second slot recording what a load leaves, kept beside the
    /// store's so neither evicts the other — and the two images came out
    /// **byte for byte identical**, `free` still reading the file 743 times
    /// and the cell still read 269 times on both arms. A window that is never
    /// named is never taken.
    ///
    /// So this cell cannot be closed here. What has to name it is the walk.
    #[inline]
    #[must_use]
    fn located(&mut self, asking: Asking) -> Located {
        let Asking {
            address,
            prefixed,
            opcode,
        } = asking;
        let filed = Located::Filed(address.memory);
        let permission = match self.reaches {
            Reaches::First => self.forwarded.take(),
            Reaches::Every => self.forwarded,
        };
        let (Some(forwarding), Some(prefixed), Some(opcode)) =
            (permission, prefixed, opcode)
        else {
            return filed;
        };
        let opened = match forwarding.standing {
            Standing::UntilCellWritten => self.loaded,
            Standing::ThroughNextStep | Standing::UntilCarrierWritten => {
                self.held
            }
        };
        let Some(held) = opened else {
            return filed;
        };
        let Ok(memory) = slot(Slot {
            guest: forwarding.cell.register,
        }) else {
            return filed;
        };
        let vouched = match self.vouching {
            Vouching::Adjacent => match held.ended == prefixed.began {
                true => Vouched::Intact,
                false => Vouched::Ended(Ending::Unread),
            },
            Vouching::Walked => self.vouched(Surviving {
                register: held.register,
                memory: held.memory,
                from: held.ended,
                until: prefixed.began,
            }),
        };
        self.ended = match vouched {
            Vouched::Intact => self.ended,
            Vouched::Ended(ending) => Some(ending),
        };
        let reaching = match self.stepped.checked_sub(held.stepped)
            == Some(one_step())
        {
            true => Reaching::Next,
            false => Reaching::Beyond,
        };
        let overwritten = match vouched {
            Vouched::Intact => None,
            Vouched::Ended(ending) => Some(ending.overwriting()),
        };
        let permitted = taken(Taking {
            asked: Asked {
                reaching,
                serving: Serving::Reader,
                overwritten,
            },
            permission: Some(&forwarding),
        }) == Worth::Taken;
        let carried = match (forwarding.standing, vouched) {
            (Standing::UntilCellWritten, Vouched::Ended(_)) => Carried::Lost,
            (Standing::UntilCellWritten, Vouched::Intact)
            | (
                Standing::ThroughNextStep | Standing::UntilCarrierWritten,
                Vouched::Intact | Vouched::Ended(_),
            ) => Carried::Standing,
        };
        let answered = carried == Carried::Standing
            && forwarding.cell.bank == Bank::Integer
            && reads_its_memory_field(Spelled {
                opcode,
                extension: address.register,
            })
            && memory == address.memory
            && held.memory == address.memory
            && permitted
            && held.register.extended() == prefixed.prefix.base
            && covers(Covering {
                written: held.size,
                read: prefixed.prefix.size,
            });
        let itself = opcode == Primary::Load
            && held.register.field() == address.register
            && held.register.extended() == prefixed.prefix.register;
        match (answered, itself, prefixed.prefix.size) {
            (false, _, _) => filed,
            (true, true, OperandSize::Quadword) => {
                Located::Withdrawn(Withdrawn {
                    began: prefixed.began,
                })
            }
            (true, true, OperandSize::Doubleword) | (true, false, _) => {
                Located::Registered(held.register)
            }
        }
    }

    /// Ends the window a held value stands in, and says what ended it.
    ///
    /// The one boundary no instruction spells and no walk reaches across: a
    /// record opening or closing, which is a different body. Everything else
    /// that ends a window is a spelling, and a spelling is read back out of
    /// the bytes rather than announced here.
    #[inline]
    pub(crate) fn end(&mut self, ended: Ended) {
        self.held = None;
        self.loaded = None;
        self.ended = Some(ended.ending);
        self.seats = Seats::joined();
        self.clearings = Clearings::joined();
        self.preceding = None;
    }

    /// Records a landing without taking the pair this machine holds.
    ///
    /// A landing spells no bytes at all, so there is nothing here for this
    /// machine to read back and nothing it can answer out of the emission.
    /// What it would be answering is which roads reach the byte and what
    /// stands in a register on each, and that is the walk's question: the
    /// walk holds the whole body and names the cell a step reads, and this
    /// machine holds one store and the bytes after it.
    ///
    /// So the ending is recorded and the pair is left standing. A machine
    /// that took the pair here would be refusing every permission the walk
    /// granted at the head of a loop — which is every loop's carried value,
    /// and the whole of `malloc-0-uninit-1000-x`: the recorded image answers
    /// that head out of the register in two bytes and the emission that took
    /// the pair reads it back out of the file in three, turning a rename into
    /// a store the next turn's load forwards from.
    ///
    /// # Why the load's slot is taken here and the store's is not
    ///
    /// A landing spells no bytes, so [`Self::vouched`] — which reads the
    /// emission back instruction by instruction — walks straight past it and
    /// answers [`Vouched::Intact`] for a window a second road runs into. That
    /// is harmless for a store's slot, because the walk names a permission
    /// there only over a cell some step of this record wrote, and it is a
    /// miscompile for a load's: the register was filled by a fetch on *this*
    /// road and holds whatever the other road left in it. Handed one, the
    /// guest reads a number nobody put there, and `regex-stage-2` faulted on
    /// exactly that.
    ///
    /// So the fetch is dropped at every landing and the store's pair is left
    /// standing, which is what keeps the head of every loop answered out of a
    /// register.
    #[inline]
    pub(crate) fn land(&mut self, ended: Ended) {
        self.loaded = None;
        self.ended = Some(ended.ending);
        self.seats = Seats::joined();
        self.clearings = Clearings::joined();
        self.preceding = None;
    }

    /// Whether the value this emitter wrote into a host register is still
    /// standing there where the instruction now being spelled reads it.
    ///
    /// This is the contract in one function. The window opened where the
    /// store ended and the question is what has been written since, so the
    /// answer is taken from the bytes themselves: the emission between the
    /// two points is walked instruction by instruction, and the walk stops at
    /// the first spelling that ends the window and names which ending it was.
    ///
    /// # Why the bytes and not a note kept beside them
    ///
    /// A note would have to be written by whoever spelled the instruction,
    /// and the instructions are spelled by five hundred and fifty bodies that
    /// this contract is not allowed to touch. The bytes are already there and
    /// they are the only record of what was written that cannot disagree with
    /// what was written.
    ///
    /// # Why it costs nothing worth counting
    ///
    /// The permission is taken once per step — [`Self::located`] spends
    /// [`Self::forwarded`] before it asks — so this runs at most once for
    /// each step directed, and it walks from the last store into the file to
    /// the step now being spelled. That is bounded by one step's emission,
    /// which makes the whole of it linear in the bytes emitted.
    ///
    /// # Why landing exactly matters
    ///
    /// The walk steps forward by each instruction's own length, so a length
    /// read wrongly puts the next reading at a byte that is not an
    /// instruction. Overshooting the point the read begins at is therefore
    /// refused by name rather than rounded to it: a chain that does not land
    /// exactly where the instruction being spelled begins was not the chain
    /// that was written.
    #[inline]
    #[must_use]
    fn vouched(&self, surviving: Surviving) -> Vouched {
        let mut at = surviving.from;
        loop {
            match at.cmp(&surviving.until) {
                Ordering::Equal => return Vouched::Intact,
                Ordering::Greater => return Vouched::Ended(Ending::Unread),
                Ordering::Less => (),
            }
            match self.walked(Walking {
                at,
                register: surviving.register,
                memory: surviving.memory,
            }) {
                Walked::Ends(ending) => return Vouched::Ended(ending),
                Walked::Past(next) => at = next,
            }
        }
    }

    /// One instruction of the bytes already written, read back.
    ///
    /// Bytes that run out mid-instruction are the same answer as bytes this
    /// reader does not take apart, because both are a spelling it cannot
    /// account for and both have to end the window.
    #[inline]
    #[must_use]
    fn walked(&self, walking: Walking) -> Walked {
        self.reading(walking)
            .unwrap_or(Walked::Ends(Ending::Unread))
    }

    /// One instruction of the bytes already written, where every byte it
    /// needs is there.
    #[inline]
    #[must_use]
    fn reading(&self, walking: Walking) -> Option<Walked> {
        let head = self.into.get(walking.at).copied()?;
        let prefix = Rex::read(Reading { byte: head });
        let size = match prefix {
            Some(prefix) => prefix.size,
            None => OperandSize::Doubleword,
        };
        let register_half = match prefix {
            Some(prefix) => prefix.register,
            None => Extended::Low,
        };
        let base_half = match prefix {
            Some(prefix) => prefix.base,
            None => Extended::Low,
        };
        let opcode_at = walking.at.checked_add(match prefix {
            Some(_) => mem::size_of::<u8>(),
            None => usize::default(),
        })?;
        let byte = self.into.get(opcode_at).copied()?;
        let after = opcode_at.checked_add(mem::size_of::<u8>())?;
        match byte == escape() {
            true => {
                return Some(Walked::Ends(
                    match self.into.get(after).copied()
                        == Some(Escaped::Undefined.byte())
                    {
                        true => Ending::Trapped,
                        false => Ending::Unread,
                    },
                ));
            }
            false => (),
        }
        let folded = Field {
            bits: byte & field_mask(),
        };
        let opcode = match Primary::try_from(byte.checked_sub(folded.bits)?)
            == Ok(Primary::LoadImmediateIntoRegister)
        {
            true => Primary::LoadImmediateIntoRegister,
            false => Primary::try_from(byte).ok()?,
        };
        let operand =
            ModRm::read(Reading {
                byte: self.into.get(after).copied()?,
            })?;
        let form = match spelling(Spelled {
            opcode,
            extension: operand.register,
        }) {
            Spelling::Ends(ending) => return Some(Walked::Ends(ending)),
            Spelling::Read(form) => form,
        };
        let formed = match form.shape {
            Shape::Nothing | Shape::FoldedImmediate => None,
            Shape::Address
            | Shape::AddressByte
            | Shape::AddressDoubleword => {
                Some(self.addressed(Addressing { at: after })?)
            }
        };
        let next = match formed {
            Some(formed) => formed.next,
            None => after,
        }
        .checked_add(trailing(Trailing {
            shape: form.shape,
            size,
        }))?;
        let wrote = match form.wrote {
            Wrote::Nothing => None,
            Wrote::RegisterField => Register::named(Named {
                field: operand.register,
                extended: register_half,
            }),
            Wrote::MemoryField => match operand.mode {
                Mode::Direct => Register::named(Named {
                    field: operand.memory,
                    extended: base_half,
                }),
                Mode::Indirect
                | Mode::DisplacementByte
                | Mode::DisplacementDoubleword => None,
            },
            Wrote::FoldedRegister => Register::named(Named {
                field: folded,
                extended: base_half,
            }),
        };
        let filed = match (form.wrote, formed, operand.mode) {
            (Wrote::MemoryField, Some(formed), Mode::Indirect)
            | (
                Wrote::MemoryField,
                Some(formed),
                Mode::DisplacementByte | Mode::DisplacementDoubleword,
            ) => {
                Register::named(Named {
                    field: formed.base,
                    extended: base_half,
                }) == Some(walking.memory.base)
                    && formed.displacement == walking.memory.displacement
            }
            (Wrote::MemoryField, Some(_), Mode::Direct)
            | (Wrote::MemoryField, None, _)
            | (
                Wrote::Nothing | Wrote::RegisterField | Wrote::FoldedRegister,
                _,
                _,
            ) => false,
        };
        match (wrote == Some(walking.register), filed) {
            (true, _) => Some(Walked::Ends(Ending::Accumulator)),
            (false, true) => Some(Walked::Ends(Ending::Cell)),
            (false, false) => Some(Walked::Past(next)),
        }
    }

    /// The byte after the operand byte, the scaled index and the
    /// displacement one instruction spells.
    ///
    /// The three are read back the way [`Self::filed`] writes them, off the
    /// mode and the memory field and nothing else, so an address whose
    /// spelling changes changes on both sides at once.
    ///
    /// The one shape that is read here and never written is the address whose
    /// base is a displacement from the instruction itself: the memory field
    /// names the base pointer under the mode that spells no displacement, and
    /// four bytes follow all the same. No row of this emitter forms one, and
    /// a reader that assumed so would walk into the middle of an instruction
    /// the day one did.
    #[inline]
    #[must_use]
    fn addressed(&self, addressing: Addressing) -> Option<Formed> {
        let operand = ModRm::read(Reading {
            byte: self.into.get(addressing.at).copied()?,
        })?;
        let after = addressing.at.checked_add(mem::size_of::<u8>())?;
        let indexed = match operand.mode {
            Mode::Direct => Presence::Omitted,
            Mode::Indirect
            | Mode::DisplacementByte
            | Mode::DisplacementDoubleword => {
                match operand.memory == scaled_index_follows() {
                    true => Presence::Written,
                    false => Presence::Omitted,
                }
            }
        };
        let base = match indexed {
            Presence::Omitted => operand.memory,
            Presence::Written => {
                Sib::read(Reading {
                    byte: self.into.get(after).copied()?,
                })?
                .base
            }
        };
        let at = after.checked_add(indexed.bytes())?;
        let spread = match operand.mode {
            Mode::Direct => Spread::Nothing,
            Mode::Indirect => match base == Register::Rbp.field() {
                true => Spread::Doubleword,
                false => Spread::Nothing,
            },
            Mode::DisplacementByte => Spread::Byte,
            Mode::DisplacementDoubleword => Spread::Doubleword,
        };
        Some(Formed {
            base,
            displacement: self.displaced(Displaced { at, spread })?,
            next: at.checked_add(spread.bytes())?,
        })
    }

    /// The displacement one address carries, read back at the width it was
    /// spelled at.
    ///
    /// The narrow spelling carries its sign, so it is read back through the
    /// signed byte and widened by the language rather than by a shift written
    /// here: a cell far enough down the file is a negative byte in that
    /// spelling, and a reader that widened it without its sign would answer an
    /// address nothing names.
    ///
    /// An address spelling no displacement is the distance nought from its
    /// base, which is a real answer here and not an absence: it is the
    /// address the base register itself holds.
    #[inline]
    #[must_use]
    fn displaced(&self, displaced: Displaced) -> Option<i32> {
        match displaced.spread {
            Spread::Nothing => Some(i32::default()),
            Spread::Byte => Some(i32::from(i8::from_le_bytes([self
                .into
                .get(displaced.at)
                .copied()?]))),
            Spread::Doubleword => {
                let end = displaced.at.checked_add(displacement_bytes())?;
                let bytes = self.into.get(displaced.at..end)?;
                Some(i32::from_le_bytes(bytes.try_into().ok()?))
            }
        }
    }

    /// Records the cell of the guest register file this instruction wrote and
    /// the host register it wrote it out of.
    ///
    /// The machine's half of [`Emitter::forwarded`]. The directive says which
    /// cell the next step reads and carries neither the width nor the host
    /// register on purpose, because those are the emitter's own answers, and
    /// this is the emitter writing them down.
    ///
    /// The register is looked up by both halves of its name rather than
    /// carried, because an operand byte holds three of the four bits and the
    /// prefix holds the fourth: a row that recorded the three alone would
    /// have written down the accumulator where a body wrote the ninth
    /// register.
    ///
    /// [`Emitter::forwarded`]: ::polytime_core::machine::Emitter::forwarded
    #[inline]
    fn remember(&mut self, asking: Asking) {
        let Asking {
            address,
            prefixed,
            opcode,
        } = asking;
        let (Some(prefixed), Some(opcode)) = (prefixed, opcode) else {
            return;
        };
        let Some(register) = Register::named(Named {
            field: address.register,
            extended: prefixed.prefix.register,
        }) else {
            return;
        };
        let stored =
            opcode == Primary::Store && address.memory.base == register_file();
        match stored {
            true => {
                self.ended = match self.held {
                    Some(held) => Some(match held.memory == address.memory {
                        true => Ending::Cell,
                        false => Ending::Stored,
                    }),
                    None => self.ended,
                };
            }
            false => (),
        }
        match stored {
            true => {
                self.held = Some(Held {
                    memory: address.memory,
                    register,
                    size: prefixed.prefix.size,
                    ended: self.written,
                    stepped: self.stepped,
                })
            }
            false => (),
        }
        let fetched = self.recording == Recording::Loaded
            && opcode == Primary::Load
            && address.memory.base == register_file();
        match fetched {
            true => {
                self.loaded = Some(Held {
                    memory: address.memory,
                    register,
                    size: prefixed.prefix.size,
                    ended: self.written,
                    stepped: self.stepped,
                })
            }
            false => (),
        }
    }

    /// Writes down what the instruction just spelled leaves standing above
    /// the value in the cell it addressed.
    ///
    /// Read off the encoding and nothing else. A write of the low half alone
    /// leaves the half above it holding what it held, so the seat is left
    /// where it stood; a whole-width store leaves what the register it stored
    /// held, which is zero exactly where the row before it wrote that
    /// register at the narrow width; and every other whole-width write of a
    /// cell — the arithmetic that carries into the upper half among them —
    /// leaves an answer this machine cannot state and drops the seat.
    ///
    /// A spelling this reader does not take apart drops every seat of the
    /// bank rather than the one cell, because what it cannot take apart it
    /// cannot bound either.
    ///
    /// This is called before [`Self::precede`] and reads what that wrote at
    /// the row before, which is the whole of the order between them.
    #[inline]
    fn reseat(&mut self, asking: Asking) {
        let Asking {
            address,
            prefixed,
            opcode,
        } = asking;
        let dropped = Seat {
            memory: address.memory,
            above: Seated::Kept,
        };
        let (Some(prefixed), Some(opcode)) = (prefixed, opcode) else {
            self.seats.seat(dropped);
            return;
        };
        let form = match spelling(Spelled {
            opcode,
            extension: address.register,
        }) {
            Spelling::Read(form) => form,
            Spelling::Ends(_) => {
                self.seats = Seats::joined();
                self.clearings = Clearings::joined();
                return;
            }
        };
        let surviving = Register::named(Named {
            field: address.register,
            extended: prefixed.prefix.register,
        })
        .and_then(|register| {
            Some(Surviving {
                register,
                memory: address.memory,
                from: self.clearings.narrow(register)?,
                until: prefixed.began,
            })
        });
        let narrowed = match surviving {
            Some(surviving) => match self.vouched(surviving) {
                Vouched::Intact => Seated::Cleared,
                Vouched::Ended(_) => Seated::Kept,
            },
            None => Seated::Kept,
        };
        match (form.wrote, prefixed.prefix.size, opcode) {
            (
                Wrote::Nothing | Wrote::RegisterField | Wrote::FoldedRegister,
                _,
                _,
            )
            | (Wrote::MemoryField, OperandSize::Doubleword, _) => (),
            (Wrote::MemoryField, OperandSize::Quadword, Primary::Store) => {
                self.seats.seat(Seat {
                    memory: address.memory,
                    above: narrowed,
                })
            }
            (Wrote::MemoryField, OperandSize::Quadword, _) => {
                self.seats.seat(dropped)
            }
        }
    }

    /// Writes down the instruction just spelled, where it wrote a host
    /// register.
    ///
    /// What the next instruction asks of it is whether it stands immediately
    /// before, which is a byte and not a note: the record carries the byte
    /// the instruction began at and the byte after its last, and a store
    /// beginning anywhere else is answered as though nothing were known.
    ///
    /// The byte after the last is this emitter's own position plus whatever
    /// the opcode carries after its address, which [`trailing`] reads off the
    /// shape the opcode was classified as. It is spelled out rather than
    /// taken to be the position, because a row carrying an immediate has not
    /// finished writing itself when this runs and a record that named the
    /// position would say the row ended four bytes before it did — losing the
    /// fold for every row that widens a constant into a register and stores
    /// it, which is the commonest producer of a cleared cell there is.
    #[inline]
    fn precede(&mut self, asking: Asking) {
        let Asking {
            address,
            prefixed,
            opcode,
        } = asking;
        let (Some(prefixed), Some(opcode)) = (prefixed, opcode) else {
            self.preceding = None;
            return;
        };
        let form = match spelling(Spelled {
            opcode,
            extension: address.register,
        }) {
            Spelling::Read(form) => form,
            Spelling::Ends(_) => {
                self.preceding = None;
                return;
            }
        };
        let wrote = match form.wrote {
            Wrote::RegisterField => Register::named(Named {
                field: address.register,
                extended: prefixed.prefix.register,
            }),
            Wrote::Nothing | Wrote::MemoryField | Wrote::FoldedRegister => {
                None
            }
        };
        let ended = self.written.checked_add(trailing(Trailing {
            shape: form.shape,
            size: prefixed.prefix.size,
        }));
        let (Some(register), Some(ended)) = (wrote, ended) else {
            self.preceding = None;
            return;
        };
        match prefixed.prefix.size {
            OperandSize::Doubleword => {
                self.clearings.clear(Clearing {
                    register,
                    since: ended,
                })
            }
            OperandSize::Quadword => (),
        }
        self.preceding = Some(Preceding {
            read: match opcode == Primary::Load
                && address.memory.base == register_file()
            {
                true => Some(address.memory),
                false => None,
            },
            register,
            size: prefixed.prefix.size,
            began: prefixed.began,
            ended,
        });
    }

    /// Writes the operand byte, the scaled index and the displacement one
    /// address spelled against memory needs.
    #[inline]
    fn filed(&mut self, address: Address) -> Result<()> {
        let mode = address.memory.mode();
        self.modrm(ModRm {
            mode,
            register: address.register,
            memory: address.memory.base.field(),
        })?;
        match address.memory.indexed() {
            Presence::Omitted => (),
            Presence::Written => self.sib(Sib {
                scale: Scale::Byte,
                index: Register::Rsp.field(),
                base: address.memory.base.field(),
            })?,
        }
        match mode {
            Mode::Indirect | Mode::Direct => Ok(()),
            Mode::DisplacementByte => {
                let Ok(value) = i8::try_from(address.memory.displacement)
                else {
                    bail!(
                        InvalidInput,
                        "an address said one byte of displacement and carried \
                         {}",
                        address.memory.displacement
                    )
                };
                self.displacement_byte(DisplacementByte { value })
            }
            Mode::DisplacementDoubleword => {
                self.displacement_doubleword(DisplacementDoubleword {
                    value: address.memory.displacement,
                })
            }
        }
    }

    /// Writes the operand byte, the scaled index and the displacement one
    /// address formed from a base and a shifted index needs.
    ///
    /// [`Self::address`] one register further. That one spells a scaled index
    /// only where the base's own field would otherwise be unreadable and puts
    /// nothing in it; this one is written where a row *has* an index, so the
    /// byte is always spent and carries the register and the shift the row
    /// named.
    ///
    /// The mode is read off the displacement through [`Memory::mode`], the
    /// same reading the unindexed spelling takes, because the rule that a
    /// base whose field names the base pointer has no displacement-free
    /// spelling holds on this side of the scaled index byte too.
    #[inline]
    pub(crate) fn indexed_address(
        &mut self,
        address: IndexedAddress,
    ) -> Result<()> {
        let memory = Memory {
            base: address.base,
            displacement: address.displacement,
        };
        let mode = memory.mode();
        self.modrm(ModRm {
            mode,
            register: address.register,
            memory: scaled_index_follows(),
        })?;
        self.sib(Sib {
            scale: address.scale,
            index: address.index.field(),
            base: address.base.field(),
        })?;
        match mode {
            Mode::Indirect | Mode::Direct => Ok(()),
            Mode::DisplacementByte => {
                let Ok(value) = i8::try_from(address.displacement) else {
                    bail!(
                        InvalidInput,
                        "an indexed address said one byte of displacement and \
                         carried {}",
                        address.displacement
                    )
                };
                self.displacement_byte(DisplacementByte { value })
            }
            Mode::DisplacementDoubleword => {
                self.displacement_doubleword(DisplacementDoubleword {
                    value: address.displacement,
                })
            }
        }
    }

    /// Leaves four empty bytes where a transfer's displacement belongs and
    /// answers where the hole sits.
    ///
    /// It is handed nothing and asks nothing, because the two facts a hole is
    /// — where it begins and what it is measured from — are both this
    /// assembler's own count. What the transfer was *for* is the caller's and
    /// travels beside the answer, so the same hole serves a jump waiting on a
    /// step, a call waiting on a placement, and a jump that lands inside the
    /// row now spelling it.
    ///
    /// # Why the seats of the bank are dropped at a call
    ///
    /// A called body writes the guest's registers, and this emitter is not
    /// spelling that body. So every statement [`Assembler::seats`] holds
    /// about what stands above a value is a statement about bytes on the
    /// other side of a call, and none of them survives it. Which of the
    /// transfers this hole belongs to is read back out of the byte before it
    /// rather than announced, for the reason every other reading in this
    /// machine is: the byte is already there and cannot disagree with what
    /// was written.
    #[inline]
    pub(crate) fn pending(&mut self) -> Result<Transfer> {
        let patch = self.written;
        let called = patch
            .checked_sub(mem::size_of::<u8>())
            .and_then(|at| self.into.get(at).copied())
            == Some(Primary::CallRelative.byte());
        self.seats = match called {
            true => Seats::joined(),
            false => self.seats,
        };
        self.clearings = match called {
            true => Clearings::joined(),
            false => self.clearings,
        };
        self.preceding = None;
        self.displacement_doubleword(DisplacementDoubleword {
            value: i32::default(),
        })?;
        Ok(Transfer {
            patch,
            after: self.written,
        })
    }

    /// Fills in the displacement of one jump whose landing is now a byte.
    ///
    /// The displacement a jump carries is measured from the end of the
    /// instruction and not from its start, which is the one thing about this
    /// encoding a reader gets wrong; it is stated here, once.
    #[inline]
    pub(crate) fn resolve(&mut self, resolved: Resolved) -> Result<()> {
        let landing = i64::try_from(resolved.landing).map_err(|_| {
            error!(
                Unsupported,
                "a landing sat at byte {} of a record", resolved.landing
            )
        })?;
        let after = i64::try_from(resolved.transfer.after).map_err(|_| {
            error!(
                Unsupported,
                "a jump ended at byte {} of a record", resolved.transfer.after
            )
        })?;
        let Some(reach) = landing.checked_sub(after) else {
            bail!(
                Unsupported,
                "a jump at byte {after} could not measure the landing at byte \
                 {landing}"
            )
        };
        let reach = i32::try_from(reach).map_err(|_| {
            error!(
                Unsupported,
                "a jump reached {reach} bytes, which is further than the \
                 displacement it carries"
            )
        })?;
        let mut at = resolved.transfer.patch;
        for value in reach.to_le_bytes() {
            let Some(cell) = self.into.get_mut(at) else {
                bail!(
                    WriteZero,
                    "a jump's displacement sat past the {} bytes a record was \
                     lent",
                    self.into.len()
                )
            };
            *cell = value;
            at = at.saturating_add(mem::size_of::<u8>());
        }
        Ok(())
    }
}

/// One address, and the register field the operand byte carries beside it.
///
/// The register field is a [`Field`] and not a [`Register`], because half the
/// instructions that form an address put an opcode extension there and the
/// other half put a register; both arrive as a field, and neither can be
/// written as a number.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Address {
    /// The register field of the operand byte.
    pub(crate) register: Field,
    /// The address the memory field and what follows it name.
    pub(crate) memory: Memory,
}

/// One address formed from a base, an index shifted by a scale and a
/// displacement, and the register field the operand byte carries beside it.
///
/// A type of its own rather than a slot added to [`Address`]: an address with
/// an index and one without are spelled by different bytes, and a single type
/// carrying an optional index would make every site that formed an address
/// say whether it had one.
///
/// # What the standing image spells instead, counted
///
/// `Dlmalloc::malloc` is 9,227 instructions with the residence on, and two
/// populations are more than half of it: 3,860 register-to-register moves
/// (41.8%) and 1,354 additions of [`linear_memory`] into a scratch register
/// (14.7%). They are mostly one shape seen twice. The guest's pointers are
/// narrow and its linear memory has a base, so every access through a seated
/// cell is spelled
///
/// ```text
/// mov %r10d,%eax      ; the seated cell, truncated to the guest's width
/// add %rsi,%rax       ; plus the base of the linear memory
/// mov ...(%rax),%rdx  ; the access
/// ```
///
/// and the first two of those three are what this operand exists to remove:
/// `mov ...(%rsi,%r10,1),%rdx` is the same address in one instruction with no
/// dependent pair in front of it. Counted over the two hot bodies of the
/// standing image, `mov %r10d,%eax` stands 629 times in `malloc` and 177 in
/// `free`, `mov %r10d,%r11d` 316 more, and `add %rsi,%rax` and
/// `add %rsi,%r11` 770 and 584 — against **thirty** rows in each body that
/// already spell `(%rsi,%rbp,1)`, which is the frame path and the only place
/// the fold is reached today.
///
/// # What the fold needs before it is safe
///
/// The truncation is not decoration. `%r10d` writes the low half and clears
/// the high one, and an index register the processor reads whole is a
/// different address wherever the seated cell carries anything above the
/// guest's width. So the fold is exactly as sound as the answer to *is this
/// register's upper half zero*, and that answer is already kept:
/// [`Clearings`] records the row after which each host register was last left
/// narrow. A fold spelled where [`Clearings`] cannot vouch for the index is
/// a guest reading somewhere else.
///
/// **Not the general fold.** Folding every load and store into a base-index
/// pair was measured at three and an eighth times the burden and is a
/// defeated arm. What is counted above is narrower: one index register, the
/// seated cell, whose width the walk already narrowed and whose upper half
/// [`Clearings`] already tracks.
///
/// # The half of it that needs no new fact at all
///
/// The three rows are two folds and only one of them asks anything. Every
/// load and store of the guest is spelled the shape
/// [`Emitter::emit_XLoad32LeO32`] spells:
///
/// ```text
/// mov <base cell>(%rdi),%eax   ; the guest's address, narrow
/// add %rsi,%rax                ; plus the base of the linear memory
/// mov ...(%rax),%eax           ; the access
/// mov %eax,<value cell>(%rdi)  ; the answer
/// ```
///
/// Dropping the **first** row is what needs the index's upper half vouched
/// for, because that row is the truncation. Dropping the **second** needs
/// nothing: `mov ...(%rsi,%rax,1),%eax` computes the same address as
/// `add %rsi,%rax` followed by `mov ...(%rax),%eax`, and the only two things
/// the addition leaves behind are the sum in the scratch register — which the
/// access overwrites one row later — and the flags, which no row of this
/// family reads. One instruction of four, asked of nothing.
///
/// Counted: `add %rsi,%rax` and `add %rsi,%r11` stand **1,354** times in
/// `Dlmalloc::malloc` and **402** in `Dlmalloc::free`, which is 14.7% and
/// 13.7% of the two bodies.
///
/// It is a hundred and forty-five rows and not one, because a row is an emit
/// method and this tree writes no helper between them. Each has to be read
/// for the one thing the fold takes away — a later row of the same method
/// reading the summed register or the flags — which is why the count above is
/// the size of the work and not the size of a patch.
///
/// [`Emitter::emit_XLoad32LeO32`]: emitter::Emission
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct IndexedAddress {
    /// The register field of the operand byte.
    pub(crate) register: Field,
    /// The register the address is formed from.
    pub(crate) base: Register,
    /// The register the index is read out of.
    pub(crate) index: Register,
    /// How far the index is shifted before it is added.
    pub(crate) scale: Scale,
    /// How far from base and index together the address sits.
    pub(crate) displacement: i32,
}

#[cfg(test)]
mod tests {
    use ::alloc::{vec, vec::Vec};

    use super::*;

    /// A register names itself in both halves of an instruction.
    ///
    /// The canary over the one statement of the numbering: the discriminant
    /// is the whole of it, and the two halves are read back out of it, so a
    /// renumbering that moved one half and not the other is caught here.
    #[test]
    fn a_register_names_itself_in_both_halves_of_an_instruction() {
        for register in Register::ALL {
            let rebuilt = register.field().bits
                | (u8::from(register.extended()) << field_bits());
            assert_eq!(
                rebuilt,
                u8::from(register),
                "{register:?} is named {} by the encoding and {rebuilt} by \
                 its two halves",
                u8::from(register),
            );
        }
    }

    /// A vector register names itself in both halves of an instruction.
    #[test]
    fn a_vector_register_names_itself_in_both_halves_of_an_instruction() {
        for vector in Vector::ALL {
            let rebuilt = vector.field().bits
                | (u8::from(vector.extended()) << field_bits());
            assert_eq!(
                rebuilt,
                u8::from(vector),
                "{vector:?} is named {} by the encoding and {rebuilt} by its \
                 two halves",
                u8::from(vector),
            );
        }
    }

    /// No two general registers share a name.
    #[test]
    fn no_two_general_registers_share_a_name() {
        for (at, register) in Register::ALL.iter().enumerate() {
            for other in Register::ALL.iter().skip(at.saturating_add(1)) {
                assert_ne!(
                    u8::from(*register),
                    u8::from(*other),
                    "{register:?} and {other:?} are named the same",
                );
            }
        }
    }

    /// The prefix carries nothing where nothing needs naming.
    ///
    /// The byte this saves is saved once per instruction, so the claim is
    /// held rather than described.
    #[test]
    fn the_prefix_is_omitted_where_it_would_carry_nothing() {
        assert_eq!(Rex::NARROW.presence(), Presence::Omitted);
        assert_eq!(
            Rex {
                size: OperandSize::Quadword,
                ..Rex::NARROW
            }
            .presence(),
            Presence::Written,
        );
        assert_eq!(
            Rex {
                base: Extended::High,
                ..Rex::NARROW
            }
            .presence(),
            Presence::Written,
        );
    }

    /// The prefix puts each half where the encoding reads it.
    #[test]
    fn the_prefix_puts_each_half_where_the_encoding_reads_it() {
        assert_eq!(
            Rex {
                size: OperandSize::Quadword,
                ..Rex::NARROW
            }
            .byte(),
            rex_marker() | (1 << rex_wide_bit()),
        );
        assert_eq!(
            Rex {
                register: Extended::High,
                ..Rex::NARROW
            }
            .byte(),
            rex_marker() | (1 << rex_register_bit()),
        );
        assert_eq!(
            Rex {
                index: Extended::High,
                ..Rex::NARROW
            }
            .byte(),
            rex_marker() | (1 << rex_index_bit()),
        );
        assert_eq!(
            Rex {
                base: Extended::High,
                ..Rex::NARROW
            }
            .byte(),
            rex_marker() | (1 << rex_base_bit()),
        );
    }

    /// The operand byte puts each of its three fields where the encoding
    /// reads it.
    #[test]
    fn the_operand_byte_puts_each_field_where_the_encoding_reads_it() {
        let operand = ModRm {
            mode: Mode::Direct,
            register: Register::Rcx.field(),
            memory: Register::Rdx.field(),
        };
        assert_eq!(
            operand.byte(),
            (u8::from(Mode::Direct) << mode_bit())
                | (u8::from(Register::Rcx) << register_field_bit())
                | u8::from(Register::Rdx),
        );
    }

    /// An address whose base is the stack pointer carries a scaled index.
    ///
    /// The base's low three bits are what the encoding reads, so the
    /// thirteenth register needs the byte for the same reason the stack
    /// pointer does; a spelling that gave it to one and not the other would
    /// address the wrong memory and still assemble.
    #[test]
    fn an_address_whose_base_is_read_as_an_index_carries_the_index_byte() {
        for base in [Register::Rsp, Register::R12] {
            assert_eq!(
                Memory {
                    base,
                    displacement: i32::default(),
                }
                .indexed(),
                Presence::Written,
                "{base:?} is read as a scaled index and was spelled without \
                 one",
            );
        }
        for base in [Register::Rax, Register::R15] {
            assert_eq!(
                Memory {
                    base,
                    displacement: i32::default(),
                }
                .indexed(),
                Presence::Omitted,
                "{base:?} needs no scaled index and was given one",
            );
        }
    }

    /// An address whose base has no displacement-free spelling carries a
    /// displacement.
    #[test]
    fn an_address_with_no_displacement_free_spelling_carries_one() {
        for base in [Register::Rbp, Register::R13] {
            assert_eq!(
                Memory {
                    base,
                    displacement: i32::default(),
                }
                .mode(),
                Mode::DisplacementByte,
                "{base:?} has no displacement-free spelling and was spelled \
                 without one",
            );
        }
        assert_eq!(
            Memory {
                base: Register::Rax,
                displacement: i32::default(),
            }
            .mode(),
            Mode::Indirect,
        );
    }

    /// An address takes the narrowest displacement that holds its number.
    #[test]
    fn an_address_takes_the_narrowest_displacement_that_holds_its_number() {
        let base = Register::Rax;
        assert_eq!(
            Memory {
                base,
                displacement: i32::from(i8::MAX),
            }
            .mode(),
            Mode::DisplacementByte,
        );
        assert_eq!(
            Memory {
                base,
                displacement: i32::from(i8::MAX).saturating_add(1),
            }
            .mode(),
            Mode::DisplacementDoubleword,
        );
    }

    /// A jump's displacement is measured from the end of the instruction.
    ///
    /// A jump written immediately before its own landing reaches nowhere, and
    /// a spelling that measured from the start of the instruction would land
    /// five bytes short of it.
    #[test]
    fn a_jumps_displacement_is_measured_from_the_end_of_the_instruction() {
        let mut bytes = [u8::default(); 16];
        let mut assembler = Assembler {
            into: &mut bytes,
            written: usize::default(),
            prefixed: None,
            held: None,
            loaded: None,
            forwarded: None,
            stepped: usize::default(),
            vouching: Vouching::Adjacent,
            reaches: Reaches::First,
            preceding: None,
            seats: Seats::joined(),
            clearings: Clearings::joined(),
            withdrawing: Withdrawing::Nothing,
            recording: Recording::Stored,
            ended: None,
            row: usize::default(),
            topping: Topping::Nothing,
            residency: Residency::Refused,
            narrowing: Narrowing::Whole,
            paying: Paying::Twice,
            banking: Banking::Whole,
            folding: Folding::Added,
            settling: None,
            housed: [None; residence()],
        };
        let opened = assembler.byte(Byte {
            value: Primary::JumpRelative.byte(),
        });
        assert!(opened.is_ok(), "one byte of sixteen was refused");

        let opened = assembler.pending();
        assert!(opened.is_ok(), "four bytes of sixteen were refused");
        let Ok(transfer) = opened else { return };
        let landing = assembler.written;
        let filled = assembler.resolve(Resolved { transfer, landing });
        assert!(filled.is_ok(), "a landing at the jump's end was refused");

        let displacement = bytes
            .get(transfer.patch..transfer.after)
            .and_then(|written| <[u8; 4]>::try_from(written).ok())
            .map(i32::from_le_bytes);
        assert_eq!(
            displacement,
            Some(i32::default()),
            "a jump landing where it ends reached {displacement:?} rather \
             than nowhere",
        );
    }

    /// A record refuses a byte past what it was lent.
    ///
    /// A refusal and never a panic: the caller lends the slice and a caller
    /// that lent too little is answered with a value.
    #[test]
    fn a_record_refuses_a_byte_past_what_it_was_lent() {
        let mut bytes = [u8::default(); 1];
        let mut assembler = Assembler {
            into: &mut bytes,
            written: usize::default(),
            prefixed: None,
            held: None,
            loaded: None,
            forwarded: None,
            stepped: usize::default(),
            vouching: Vouching::Adjacent,
            reaches: Reaches::First,
            preceding: None,
            seats: Seats::joined(),
            clearings: Clearings::joined(),
            withdrawing: Withdrawing::Nothing,
            recording: Recording::Stored,
            ended: None,
            row: usize::default(),
            topping: Topping::Nothing,
            residency: Residency::Refused,
            narrowing: Narrowing::Whole,
            paying: Paying::Twice,
            banking: Banking::Whole,
            folding: Folding::Added,
            settling: None,
            housed: [None; residence()],
        };
        assert!(
            assembler
                .byte(Byte {
                    value: Primary::NoOperation.byte()
                })
                .is_ok(),
            "the one byte a record was lent was refused",
        );
        assert!(
            assembler
                .byte(Byte {
                    value: Primary::NoOperation.byte()
                })
                .is_err(),
            "a record wrote past the one byte it was lent",
        );
    }

    /// Every opcode of the one-byte space is named once.
    #[test]
    fn every_opcode_of_the_one_byte_space_is_named_once() {
        let mut seen = [false; 256];
        for byte in u8::MIN..=u8::MAX {
            if let Ok(primary) = Primary::try_from(byte) {
                let at = usize::from(byte);
                assert!(
                    !seen[at],
                    "{primary:?} shares the byte {byte} with another opcode",
                );
                seen[at] = true;
            }
        }
    }

    /// A folded opcode names the register the encoding reads out of it.
    #[test]
    fn a_folded_opcode_names_the_register_the_encoding_reads_out_of_it() {
        for register in Register::ALL {
            let folded = Primary::PushRegister.folded(Folded { register });
            assert_eq!(
                folded & field_mask(),
                register.field().bits,
                "{register:?} was folded into a push as {folded}",
            );
        }
    }

    /// A conditional opcode names the condition the encoding reads out of it.
    #[test]
    fn a_conditional_opcode_names_the_condition_it_carries() {
        for condition in [
            Condition::Equal,
            Condition::NotEqual,
            Condition::Below,
            Condition::Greater,
        ] {
            let jump =
                Escaped::JumpOnCondition.conditioned(Conditioned { condition });
            assert_eq!(
                jump,
                Escaped::JumpOnCondition.byte() | u8::from(condition),
                "{condition:?} was folded into a jump as {jump}",
            );
        }
    }

    /// Writes one instruction out of the alphabet and answers its bytes.
    ///
    /// A piece the canaries below choose, and never one that chooses for
    /// them: it is handed a prefix, an opcode and an address and knows
    /// nothing about which instruction it is writing.
    fn spelled(spelling: Spelling) -> Option<Vec<u8>> {
        let mut bytes = [u8::default(); 16];
        let mut assembler = Assembler {
            into: &mut bytes,
            written: usize::default(),
            prefixed: None,
            held: None,
            loaded: None,
            forwarded: None,
            stepped: usize::default(),
            vouching: Vouching::Adjacent,
            reaches: Reaches::First,
            preceding: None,
            seats: Seats::joined(),
            clearings: Clearings::joined(),
            withdrawing: Withdrawing::Nothing,
            recording: Recording::Stored,
            ended: None,
            row: usize::default(),
            topping: Topping::Nothing,
            residency: Residency::Refused,
            narrowing: Narrowing::Whole,
            paying: Paying::Twice,
            banking: Banking::Whole,
            folding: Folding::Added,
            settling: None,
            housed: [None; residence()],
        };
        assembler.rex(spelling.prefix).ok()?;
        assembler
            .byte(Byte {
                value: spelling.opcode.byte(),
            })
            .ok()?;
        assembler.address(spelling.address).ok()?;
        let written = assembler.written;
        bytes.get(..written).map(<[u8]>::to_vec)
    }

    /// One instruction a canary asks the alphabet to spell.
    #[derive(Copy, Clone, Debug)]
    struct Spelling {
        /// The prefix the instruction carries.
        prefix: Rex,
        /// The opcode the instruction carries.
        opcode: Primary,
        /// The operand byte and everything after it.
        address: Address,
    }

    /// The bytes this alphabet writes are the bytes LLVM assembles.
    ///
    /// Every other assertion here reads a structure this module also filled
    /// in, so an alphabet that put a register in the wrong field and reported
    /// the right one would pass all of them. These bytes are LLVM's own
    /// answer to `llvm-mc -triple=x86_64 -show-encoding` for the instruction
    /// each line names, so a field written in the wrong place is a different
    /// number here.
    ///
    /// The six lines are the six shapes the encoding gets wrong: a plain
    /// displacement, a doubleword with no prefix at all, both halves of the
    /// file named at once, a register-to-register form, a base the encoding
    /// reads as a scaled index, and a base in the upper half whose
    /// displacement outgrows a byte.
    #[test]
    fn the_bytes_this_alphabet_writes_are_the_bytes_llvm_assembles() {
        assert_eq!(
            spelled(Spelling {
                prefix: Rex {
                    size: OperandSize::Quadword,
                    ..Rex::NARROW
                },
                opcode: Primary::Store,
                address: Address {
                    register: Register::Rcx.field(),
                    memory: Memory {
                        base: Register::Rdi,
                        displacement: 16,
                    },
                },
            }),
            Some(vec![0x48, 0x89, 0x4f, 0x10]),
            "movq %rcx, 16(%rdi)",
        );

        assert_eq!(
            spelled(Spelling {
                prefix: Rex::NARROW,
                opcode: Primary::Store,
                address: Address {
                    register: Register::Rcx.field(),
                    memory: Memory {
                        base: Register::Rax,
                        displacement: i32::default(),
                    },
                },
            }),
            Some(vec![0x89, 0x08]),
            "movl %ecx, (%rax)",
        );

        assert_eq!(
            spelled(Spelling {
                prefix: Rex {
                    size: OperandSize::Quadword,
                    register: Register::R11.extended(),
                    index: Extended::Low,
                    base: Register::R13.extended(),
                },
                opcode: Primary::Store,
                address: Address {
                    register: Register::R11.field(),
                    memory: Memory {
                        base: Register::R13,
                        displacement: -8,
                    },
                },
            }),
            Some(vec![0x4d, 0x89, 0x5d, 0xf8]),
            "movq %r11, -8(%r13)",
        );

        assert_eq!(
            spelled(Spelling {
                prefix: Rex {
                    size: OperandSize::Quadword,
                    ..Rex::NARROW
                },
                opcode: Primary::Load,
                address: Address {
                    register: Register::Rsi.field(),
                    memory: Memory {
                        base: Register::Rsp,
                        displacement: i32::default(),
                    },
                },
            }),
            Some(vec![0x48, 0x8b, 0x34, 0x24]),
            "movq (%rsp), %rsi",
        );

        assert_eq!(
            spelled(Spelling {
                prefix: Rex {
                    size: OperandSize::Quadword,
                    register: Extended::Low,
                    index: Extended::Low,
                    base: Register::R12.extended(),
                },
                opcode: Primary::Load,
                address: Address {
                    register: Register::Rax.field(),
                    memory: Memory {
                        base: Register::R12,
                        displacement: 4096,
                    },
                },
            }),
            Some(vec![0x49, 0x8b, 0x84, 0x24, 0x00, 0x10, 0x00, 0x00]),
            "movq 4096(%r12), %rax",
        );
    }

    /// A write covers a read exactly when it reached every byte the read
    /// names.
    ///
    /// The one pair that is not covered is the whole word read out of a cell
    /// half of which was written, and it is the pair a landing would answer
    /// wrongly: the register holds the half that was written and nothing at
    /// all of the half an earlier store left behind. The three covered pairs
    /// stand beside it as the denominator, so a judgement that answered
    /// *covered* for everything is caught here rather than in an image.
    #[test]
    fn a_write_covers_a_read_only_where_it_reached_every_byte_of_it() {
        assert!(covers(Covering {
            written: OperandSize::Quadword,
            read: OperandSize::Quadword,
        }));
        assert!(covers(Covering {
            written: OperandSize::Quadword,
            read: OperandSize::Doubleword,
        }));
        assert!(covers(Covering {
            written: OperandSize::Doubleword,
            read: OperandSize::Doubleword,
        }));
        assert!(!covers(Covering {
            written: OperandSize::Doubleword,
            read: OperandSize::Quadword,
        }));
    }

    /// A register-to-register form is the operand byte written directly.
    ///
    /// Held apart from the addresses above because the two are two shapes and
    /// not one with a flag: an address carries a mode read off its
    /// displacement and this carries the mode that names no memory at all.
    #[test]
    fn a_register_form_is_the_bytes_llvm_assembles() {
        let mut bytes = [u8::default(); 16];
        let mut assembler = Assembler {
            into: &mut bytes,
            written: usize::default(),
            prefixed: None,
            held: None,
            loaded: None,
            forwarded: None,
            stepped: usize::default(),
            vouching: Vouching::Adjacent,
            reaches: Reaches::First,
            preceding: None,
            seats: Seats::joined(),
            clearings: Clearings::joined(),
            withdrawing: Withdrawing::Nothing,
            recording: Recording::Stored,
            ended: None,
            row: usize::default(),
            topping: Topping::Nothing,
            residency: Residency::Refused,
            narrowing: Narrowing::Whole,
            paying: Paying::Twice,
            banking: Banking::Whole,
            folding: Folding::Added,
            settling: None,
            housed: [None; residence()],
        };
        let prefixed = assembler.rex(Rex {
            size: OperandSize::Quadword,
            ..Rex::NARROW
        });
        assert!(prefixed.is_ok(), "a prefix of sixteen bytes was refused");
        let opened = assembler.byte(Byte {
            value: Primary::AddIntoMemory.byte(),
        });
        assert!(opened.is_ok(), "an opcode of sixteen bytes was refused");
        let operand = assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: Register::Rdx.field(),
            memory: Register::Rbx.field(),
        });
        assert!(operand.is_ok(), "an operand byte of sixteen was refused");
        let written = assembler.written;

        assert_eq!(
            bytes.get(..written),
            Some([0x48_u8, 0x01, 0xd3].as_slice()),
            "addq %rdx, %rbx",
        );
    }

    /// The registers a call leaves alone are the ones the roles rely on.
    ///
    /// The frame pointer and the stack pointer are read after every call this
    /// machine writes, so a call that could write them would leave a body
    /// reading a frame that moved.
    #[test]
    fn the_registers_a_body_relies_on_survive_a_call() {
        for register in [guest_frame(), host_stack()] {
            assert_eq!(
                register.survival(),
                Survival::Preserved,
                "{register:?} carries a role a call would overwrite",
            );
        }
    }

    /// No two roles are the same register.
    ///
    /// The file, the memory and the frame are read at once wherever a guest
    /// touches its own memory, so two of them sharing a register would hand
    /// the guest one where it asked for the other.
    #[test]
    fn no_two_roles_this_machine_relies_on_are_the_same_register() {
        let roles = [
            register_file(),
            linear_memory(),
            guest_frame(),
            host_stack(),
        ];
        for (at, role) in roles.iter().enumerate() {
            for other in roles.iter().skip(at.saturating_add(1)) {
                assert_ne!(
                    role, other,
                    "two roles this machine relies on are both {role:?}",
                );
            }
        }
    }

    /// Every guest register has a slot of its own, one word from its
    /// neighbour.
    ///
    /// The whole file is walked against itself, so the denominator is every
    /// register the format names: a slot shared by two of them would hand a
    /// body the value another register holds, and a stride read from
    /// somewhere other than [`word_bytes`] would leave the last registers of
    /// the file overlapping the first ones of whatever follows it.
    #[test]
    fn every_guest_register_has_a_slot_of_its_own_one_word_apart() {
        let measured = i32::try_from(word_bytes());
        assert!(
            measured.is_ok(),
            "one machine word does not fit the displacement it is counted in",
        );
        let Ok(stride) = measured else { return };
        let mut walked = 0_usize;
        let mut seen: Vec<i32> = Vec::new();
        for guest in GuestRegister::EVERY {
            let addressed = slot(Slot { guest });
            assert!(
                addressed.is_ok(),
                "{guest:?} was refused a slot of the file it indexes",
            );
            let Ok(memory) = addressed else { return };
            assert_eq!(
                memory.base,
                register_file(),
                "{guest:?} was addressed through something other than the \
                 file",
            );
            assert!(
                !seen.contains(&memory.displacement),
                "{guest:?} shares the byte {} with another register",
                memory.displacement,
            );
            assert_eq!(
                Some(memory.displacement),
                i32::from(guest.number()).checked_mul(stride),
                "{guest:?} sits at a byte no stride of one word reaches",
            );
            seen.push(memory.displacement);
            walked = walked.saturating_add(1);
        }
        assert_eq!(
            walked,
            GuestRegister::EVERY.len(),
            "the file was not walked whole",
        );
    }

    /// The register a row forms an address in costs a row nothing to write.
    ///
    /// It is written by every row that reaches the guest's memory and read by
    /// none of them afterwards. While it was a register this platform obliges
    /// a body to hand back, each of those rows carried a push and a pop for a
    /// value nothing read — one hundred and eighty-eight thousand pairs in
    /// the image this was measured on — so the statement that has to stay
    /// true is that the register is one a call may destroy, and that no guest
    /// register is ever seated in it.
    #[test]
    fn the_register_a_row_forms_an_address_in_costs_nothing_to_write() {
        assert_eq!(
            address_scratch().survival(),
            Survival::Volatile,
            "{:?} forms addresses and owes a caller its old value back",
            address_scratch(),
        );
        for held in HELD {
            assert_ne!(
                held,
                address_scratch(),
                "{held:?} both holds a guest register and forms addresses",
            );
        }
    }

    /// No register a guest register may be held in carries a role.
    #[test]
    fn no_held_register_carries_a_role() {
        for held in HELD {
            for role in [register_file(), linear_memory(), host_stack()] {
                assert_ne!(
                    held, role,
                    "{held:?} both holds a guest register and carries a role",
                );
            }
        }
    }

    /// The volatile registers a guest register may be held in come first.
    ///
    /// A record that needs few of them buys no saves at its opening, and that
    /// only holds while the order is this one.
    #[test]
    fn the_held_registers_that_cost_nothing_to_take_come_first() {
        let mut preserved = false;
        for held in HELD {
            match held.survival() {
                Survival::Volatile => assert!(
                    !preserved,
                    "{held:?} costs nothing to take and sits after one that \
                     does",
                ),
                Survival::Preserved => preserved = true,
            }
        }
    }
}
