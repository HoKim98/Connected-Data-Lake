//! Which register an operand names, as a closed name rather than an integer.
//!
//! A register operand is two facts: which file it indexes and which slot of
//! that file. [`Bank`] answers the first and this answers the second, and
//! each travels as a name, so a `PackedU6` shift amount stays an amount and
//! an integer load reads the integer file.
//!
//! # The shift amount sits outside the register array
//!
//! The registry declares `PackedU6` as two integer slots and an unsigned
//! immediate, and [`crate::signature`] hands the amount over as
//! `(unsigned)`, the field the row's own immediate column declares. An
//! amount is a count and names zero files, so a register allocator reading the
//! slots keeps alive exactly the operands that are registers. Six rows carry
//! that schema.
//!
//! # Why a closed name instead of a number
//!
//! The specification declares thirty-two registers, and it declares them
//! three times over: [`crate::consts::REGISTER_SET_WIDTH`] is the width of a
//! bank, [`crate::consts::PACKED_REGISTER_BITS`] is five, and
//! [`crate::consts::PACKED_REGISTER_MASK`] leaves those same five bits.
//!
//! So the set is named. [`Register::named`] is the one way in from a number
//! and answers an absent register for a number the specification leaves
//! unnamed, which puts the check at the boundary where a wire byte is read.
//! [`Register::number`] is the one way out. These two alone make and read
//! one, so a register in hand is a register the format declares.
//!
//! # Why one set serves every bank
//!
//! The bank belongs to the opcode rather than to the number. A slot's file is
//! declared in the registry's own bank column, per slot, so naming the file in
//! the number as well would be a second statement of that column, right only
//! while the two agree. `R3` is the third slot of whatever file names it.
//!
//! # Where the file is carried instead
//!
//! [`Banked`] is a register and the file it indexes, and the file is in the
//! **type**. That is what a row's operand struct carries, and it is written
//! from the registry's own column rather than beside it: the registry spells
//! `Fadd32`'s banks as `[Float Float Float]`, [`crate::signature`] is handed
//! those tokens, and [`crate::bank_file`] turns the slot's token into the
//! type the field takes. So `Fadd32 { lhs: .. }` takes a floating-point
//! register, `Xadd32 { lhs: .. }` takes an integer one, both come from one
//! schema, and an integer register written into the first is a mismatch the
//! compiler names at that field.
//!
//! A `bank` field beside a `register` field is checked by whoever remembers
//! to check it, and an integer load reading the integer file with a
//! floating-point register's number is exactly the slip a loose pair lets
//! through; the type closes it.
//!
//! [`Bank`]: crate::bank::Bank

use crate::{
    bank::{Bank, File},
    consts::{
        PACKED_REGISTER_BITS, PACKED_REGISTERS, PACKED_SHIFT_AMOUNT_MASK,
    },
};

/// Declares the register file the specification names.
///
/// One statement makes the closed set, the way out to a number, and the way
/// in from one. Written as a macro so the three stay together: a name added to
/// the set answers [`Register::number`] and is accepted by [`Register::named`]
/// in the same edit, where three hand-written lists would drift by exactly the
/// name somebody added to one of them.
#[rustc_macro_transparency = "semiopaque"]
pub(crate) macro register_file {
    ($($name:ident = $number:literal),+ $(,)?) => {
        /// One register operand's name, in whatever file names it.
        ///
        /// The file is [`Bank`] and this deliberately leaves it out: a row
        /// holds its registers beside the opcode's own [`Banks`], which
        /// answers what each slot indexes, so pairing them here would be a
        /// second statement of the registry's answer. [`Banked`] is the pair
        /// for a reader that holds one operand alone.
        ///
        /// [`Banks`]: crate::bank::Banks
        #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[repr(u8)]
        pub enum Register {
            $(
                /// One register the specification names.
                $name = $number,
            )+
        }

        impl Register {
            /// How many registers one bank names.
            ///
            /// Counted from the names themselves, so it is the set's own
            /// size: the width [`crate::consts::REGISTER_SET_WIDTH`] states
            /// for the specification.
            pub const WIDTH: usize = [$($number),+].len();

            /// Answers this register's number, for a reader that indexes a
            /// file.
            ///
            /// The one way out. A machine indexing its own file needs the
            /// number, and taking it through a named accessor is what keeps
            /// the trip out visible: a bare integer that came from here shows
            /// where it came from.
            #[inline]
            #[must_use]
            pub const fn number(self) -> u8 {
                match self {
                    $(Self::$name => $number,)+
                }
            }

            /// Names the register one number spells, and an absent register
            /// for a number outside the register range.
            ///
            /// The one way in. Partial, because the specification declares a
            /// bank of [`crate::consts::REGISTER_SET_WIDTH`] registers and a
            /// wire byte spells two hundred and fifty-six values: the rest
            /// name zero registers in every bank, and a reader handed one has
            /// read a step every producer left unwritten.
            #[inline]
            #[must_use]
            pub const fn named(number: u8) -> Option<Self> {
                match number {
                    $($number => Some(Self::$name),)+
                    _ => None,
                }
            }

            /// Every register the specification names, in its own order.
            ///
            /// Written from the same list, so a name added to the file is in
            /// here in the same edit. It is what lets a set of registers be
            /// walked while every reader counts zero times from zero to a width.
            pub const EVERY: [Self; Self::WIDTH] = [$(Self::$name),+];

            /// The set holding this register alone.
            ///
            /// The one place a register becomes a bit. The shift is written
            /// against the register's own declared number, so a file widened
            /// past what the word holds stops the build at this expression
            /// rather than dropping the register out of every set silently.
            #[inline]
            #[must_use]
            pub const fn alone(self) -> RegisterSet {
                match self {
                    $(Self::$name => RegisterSet(1_u32 << $number),)+
                }
            }
        }
    },
}

register_file! {
    R0 = 0,
    R1 = 1,
    R2 = 2,
    R3 = 3,
    R4 = 4,
    R5 = 5,
    R6 = 6,
    R7 = 7,
    R8 = 8,
    R9 = 9,
    R10 = 10,
    R11 = 11,
    R12 = 12,
    R13 = 13,
    R14 = 14,
    R15 = 15,
    R16 = 16,
    R17 = 17,
    R18 = 18,
    R19 = 19,
    R20 = 20,
    R21 = 21,
    R22 = 22,
    R23 = 23,
    R24 = 24,
    R25 = 25,
    R26 = 26,
    R27 = 27,
    R28 = 28,
    R29 = 29,
    R30 = 30,
    R31 = 31,
}

/// Answers the halfword a `PackedRegisters` operand spells.
///
/// Three registers, [`PACKED_REGISTER_BITS`] apart, the first in the lowest
/// bits: the one writer of the layout every reader shifts by
/// [`PACKED_REGISTER_BITS`] and masks with
/// [`crate::consts::PACKED_REGISTER_MASK`]. A register number fits its five
/// bits by construction, so the answer is total.
#[inline]
#[must_use]
pub const fn packed_registers(registers: [Register; PACKED_REGISTERS]) -> u16 {
    let [first, second, third] = registers;
    u16::from(first.number())
        | (u16::from(second.number()) << PACKED_REGISTER_BITS)
        | (u16::from(third.number()) << (2 * PACKED_REGISTER_BITS))
}

/// Answers the halfword a `PackedU6` operand spells, and an absent halfword for
/// an amount wider than its six bits.
///
/// The two registers stand where [`packed_registers`] puts its first two, and
/// the amount takes the bits its third register takes there, held to
/// [`PACKED_SHIFT_AMOUNT_MASK`].
#[inline]
#[must_use]
pub const fn packed_amount(
    into: Register,
    from: Register,
    by: u8,
) -> Option<u16> {
    let by = u16::from(by);
    if by > PACKED_SHIFT_AMOUNT_MASK {
        return None;
    }
    Some(
        u16::from(into.number())
            | (u16::from(from.number()) << PACKED_REGISTER_BITS)
            | (by << (2 * PACKED_REGISTER_BITS)),
    )
}

impl ::core::fmt::Display for Register {
    /// Writes the register's number, the spelling a command line names it
    /// by.
    #[inline]
    fn fmt(
        &self,
        formatter: &mut ::core::fmt::Formatter<'_>,
    ) -> ::core::fmt::Result {
        ::core::fmt::Display::fmt(&self.number(), formatter)
    }
}

/// A set of registers of one file, as names rather than loose bits.
///
/// # Where it travels
///
/// The registers that address a promoted cell and the bank a frame preserves
/// are both sets, and the wire spells the preserved bank as one word. A set
/// carries "bit `n` names register `n`" in its type, so a count, a byte
/// length, a displacement or a mask stays out of the place a set is wanted.
///
/// # Why one word rather than one name per bit
///
/// The file is exactly as wide as the word, so [`RegisterSet::from_word`] is
/// total — every bit pattern the wire spells names a set of registers this
/// file declares.
///
/// # Why the empty set has its own name
///
/// The empty set is a set rather than an absence, and it is spelled
/// [`RegisterSet::EMPTY`]. A reader that means "an absent set" writes
/// `Option<RegisterSet>`, which is the one spelling of absence this crate
/// admits.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct RegisterSet(u32);

impl RegisterSet {
    /// The set holding every register the file names.
    ///
    /// Folded out of [`Register::EVERY`] rather than written as a word, so it
    /// is the file's own answer rather than a second statement of its width.
    pub const ALL: Self = {
        let mut set = Self::EMPTY;
        let mut at = 0;
        while at < Register::WIDTH {
            set = set.with(Register::EVERY[at]);
            at += 1;
        }
        set
    };
    /// The set holding zero registers.
    pub const EMPTY: Self = Self(0);

    /// Answers whether this set holds the named register.
    #[inline]
    #[must_use]
    pub const fn contains(self, register: Register) -> bool {
        self.0 & register.alone().0 == register.alone().0
    }

    /// The set this one is, with the named register added.
    #[inline]
    #[must_use]
    pub const fn with(self, register: Register) -> Self {
        Self(self.0 | register.alone().0)
    }

    /// The set this one is, with the named register removed.
    #[inline]
    #[must_use]
    pub const fn without(self, register: Register) -> Self {
        Self(self.0 & !register.alone().0)
    }

    /// The set holding what both this one and the other one hold.
    #[inline]
    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// The set holding what either this one or the other one holds.
    #[inline]
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Answers whether this set holds zero registers.
    #[inline]
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == Self::EMPTY.0
    }

    /// How many registers this set holds.
    #[inline]
    #[must_use]
    pub const fn count(self) -> u32 {
        self.0.count_ones()
    }

    /// Names the set one wire word spells.
    ///
    /// The one way in from a number. Total, because the file is as wide as
    /// the word: every bit pattern here names a register the format declares.
    #[inline]
    #[must_use]
    pub const fn from_word(word: u32) -> Self {
        Self(word)
    }

    /// The wire word this set spells.
    ///
    /// The one way out to a number, for the two places the format itself
    /// stores a set: the preserved bank a frame carries, and whatever a stage
    /// above hands back through the same field.
    #[inline]
    #[must_use]
    pub const fn word(self) -> u32 {
        self.0
    }

    /// Walks the registers this set holds, in the file's own order.
    #[inline]
    pub fn iter(self) -> impl Iterator<Item = Register> {
        Register::EVERY
            .into_iter()
            .filter(move |register| self.contains(*register))
    }
}

/// One register operand, carrying the file it names in its own type.
///
/// **This is what every register operand of every registry row is.** A row's
/// operand struct is written from [`crate::signature`], which is handed the
/// row's own bank declaration, so `Fadd32`'s `lhs` is a `Banked<FloatFile>`
/// and `Xadd32`'s is a `Banked<IntegerFile>` — two types, from one schema,
/// written by one statement.
///
/// # Why the file is a field rather than a phantom
///
/// A [`PhantomData`] would leave the file to inference, and inference always
/// agrees: a caller writing `Fadd32 { lhs: some_integer_register.into() }`
/// would hear silence, because the one party that objects is the call it is
/// already writing. A unit-struct field is **named at the site**, so the site
/// says which file it means and a site that means the wrong one is a mismatch
/// the compiler points at, by field, by name.
///
/// It costs zero bytes: [`FloatFile`], [`IntegerFile`] and [`VectorFile`] are
/// zero-sized, so this is one byte, the same as the number alone.
///
/// # What the compiler stops
///
/// `Fadd32` is a floating-point add and its operands are floating-point
/// registers, so each of its slots names [`FloatFile`]:
///
/// ```text
/// Fadd32 {
///     into: Banked { register: Register::R0, file: FloatFile },
///     lhs: Banked { register: Register::R1, file: FloatFile },
///     rhs: Banked { register: Register::R2, file: FloatFile },
/// }
/// ```
///
/// The same row with `file: IntegerFile` in one slot differs in one token,
/// and the compiler stops it with `E0308`, mismatched types.
///
/// [`FloatFile`]: crate::bank::FloatFile
/// [`IntegerFile`]: crate::bank::IntegerFile
/// [`PhantomData`]: core::marker::PhantomData
/// [`VectorFile`]: crate::bank::VectorFile
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Banked<Which: File> {
    /// The slot of the file this operand indexes.
    pub register: Register,

    /// The file it indexes, named where the operand is written.
    pub file: Which,
}

impl<Which: File> Banked<Which> {
    /// The operand one number names, in the file the type says.
    ///
    /// For a **derived** writer only — a decoder assembling a row out of the
    /// registry's own tokens, where the field type already carries the file
    /// and spelling it again would be the second statement this crate keeps
    /// removing. A hand-written site writes the struct literal and names the
    /// file, which is what makes a site that means the wrong one stop the
    /// build at that field.
    #[inline]
    #[must_use]
    pub const fn holding(register: Register) -> Self {
        Self {
            register,
            file: Which::FILE,
        }
    }

    /// Answers which file this operand indexes, as a value.
    ///
    /// The way back to [`Bank`] for a reader that compares files at run time —
    /// a machine choosing which of its physical files to index. It is the
    /// file's own answer rather than a second table, so a `Banked<FloatFile>`
    /// answers the floating file however it is passed around.
    #[inline]
    #[must_use]
    pub const fn bank(self) -> Bank {
        Which::BANK
    }
}
