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

use ::core::mem;

use ::num_enum::{IntoPrimitive, TryFromPrimitive};
use ::polyasm_format::register::Register as GuestRegister;
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::SignedPrimitive,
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

/// How many bytes one machine word of this processor occupies.
///
/// Read off the type that is one, so the number is the language's own answer
/// and not a figure standing beside it.
#[inline]
#[must_use]
pub(crate) const fn word_bytes() -> usize {
    mem::size_of::<u64>()
}

/// How many bytes one vector register of this processor occupies.
#[inline]
#[must_use]
pub(crate) const fn vector_bytes() -> usize {
    mem::size_of::<u128>()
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
}

/// How the memory field of an operand byte is read.
#[derive(Copy, Clone, Debug, PartialEq, Eq, IntoPrimitive)]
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

/// The bytes into which one record's instructions are written.
///
/// It holds a caller's slice and how much of it is spent, because a machine
/// can be hardware and hardware has no heap: every answer is written into
/// what the caller lent and its length is returned.
///
/// Both slots are public and there is no `fn new`, so a site that stands one
/// up writes the two names and cannot hand the length where the bytes belong.
#[derive(Debug)]
pub(crate) struct Assembler<'bytes> {
    /// The bytes being written into.
    pub(crate) into: &'bytes mut [u8],
    /// How many of them are spent.
    pub(crate) written: usize,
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
    #[inline]
    pub(crate) fn modrm(&mut self, operand: ModRm) -> Result<()> {
        self.byte(Byte {
            value: operand.byte(),
        })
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
    #[inline]
    pub(crate) fn pending(&mut self) -> Result<Transfer> {
        let patch = self.written;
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
