//! Which register an operand names, as a closed name and never an integer.
//!
//! A register operand is two facts: which file it indexes and which slot of
//! that file. [`Bank`] answers the first and this answers the second, and
//! neither travels as a bare integer. A bare integer says nothing about
//! either, and the cost of that silence is paid twice in this tree: a
//! `PackedU6` shift amount was read out of a step's register array as
//! "register sixty-three", and an integer load took the number of a
//! floating-point register and read the integer file with it.
//!
//! # The shift amount is out of the register array
//!
//! The first of those two was a disagreement inside this crate. The registry
//! declares `PackedU6` as two integer slots and an unsigned immediate, and
//! [`crate::bank`]'s own judge holds it to naming no third register — while
//! [`crate::signature`] handed the amount over as `(register 2)`, the slot
//! the decoders deposited it in. Two statements, and one of them was already
//! wrong: an amount is a count, it names no file, and a register allocator
//! reading the slots keeps a value alive for an operand that is not one.
//!
//! The signature says `(unsigned)` now, which is the field the row's own
//! immediate column declares. Six rows carry that schema and every one of
//! them was the same silence.
//!
//! # Why a closed name and not a number
//!
//! A newtype over one wire byte stood here and it accepted two hundred and
//! fifty-six values. The specification declares thirty-two, and it declares
//! them three times over: [`crate::consts::REGISTER_SET_WIDTH`] is the width
//! of a bank, [`crate::consts::PACKED_REGISTER_BITS`] is five, and
//! [`crate::consts::PACKED_REGISTER_MASK`] leaves those same five bits. Two
//! hundred and twenty-four of the byte's values name no register in any bank,
//! and a newtype held every one of them without a word — which is what let
//! "register sixty-three" travel as a register at all.
//!
//! So the set is named. [`Register::named`] is the only way in from a number
//! and answers nothing for a number the specification does not name, which
//! moves the refusal to the boundary where a wire byte is read rather than
//! leaving it to each reader. [`Register::number`] is the only way out.
//! Nothing else makes one, so a register in hand is a register the format
//! declares.
//!
//! # Why one set and not one per bank
//!
//! The bank belongs to the opcode and not to the number. A slot's file is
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
//! Nothing was gained by the pair being loose. A `bank` field beside a
//! `register` field is checked by whoever remembers to check it, and the
//! second of the two silences above — an integer load reading the integer
//! file with a floating-point register's number — is exactly what nobody
//! remembered.
//!
//! [`Bank`]: crate::bank::Bank

use crate::{
    bank::{Bank, File},
    consts::REGISTER_SET_WIDTH,
};

/// Declares the register file the specification names.
///
/// One statement makes the closed set, the way out to a number, and the way
/// in from one. Written as a macro so the three cannot part: a name added to
/// the set answers [`Register::number`] and is accepted by [`Register::named`]
/// in the same edit, where three hand-written lists would drift by exactly the
/// name somebody added to one of them.
macro_rules! register_file {
    ($($name:ident = $number:literal),+ $(,)?) => {
        /// One register operand's name, in whatever file names it.
        ///
        /// The file is [`Bank`] and this is deliberately without one: a row
        /// holds its registers beside the opcode's own [`Banks`], which
        /// answers what each slot indexes, so pairing them here would be a
        /// second statement of the registry's answer. [`Banked`] is the pair
        /// for a reader that holds one operand alone.
        ///
        /// [`Banks`]: crate::bank::Banks
        #[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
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
            /// size and not a number beside it. The judge below holds it to
            /// [`REGISTER_SET_WIDTH`], which is the specification's
            /// statement of the same width, and the two are independent.
            pub const WIDTH: usize = [$($number),+].len();

            /// Answers this register's number, for a reader that indexes a
            /// file.
            ///
            /// The one way out. A machine indexing its own file needs the
            /// number, and taking it through a named accessor is what keeps
            /// the trip out visible: a bare integer that came from here can
            /// be seen to have come from here.
            #[inline]
            #[must_use]
            pub const fn number(self) -> u8 {
                match self {
                    $(Self::$name => $number,)+
                }
            }

            /// Names the register one number spells, and nothing for a
            /// number that names none.
            ///
            /// The one way in. Partial, because the specification declares a
            /// bank of [`REGISTER_SET_WIDTH`] registers and a wire byte
            /// spells two hundred and fifty-six values: the rest name no
            /// register in any bank, and a reader handed one has read a step
            /// nobody wrote.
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
            /// walked without any reader counting from zero to a width.
            pub const EVERY: [Self; Self::WIDTH] = [$(Self::$name),+];

            /// The set holding this register and no other.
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
    };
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

/// The named set is the width the specification declares.
///
/// Two statements of one number, held against each other at compile time: the
/// names above are this file's, [`REGISTER_SET_WIDTH`] is
/// [`crate::consts`]'s, and a bank widened in one and not the other stops the
/// build here rather than letting a decoder refuse a register the format
/// declares.
const _: () = assert!(
    Register::WIDTH == REGISTER_SET_WIDTH,
    "the named register file is not the width the specification declares",
);

/// A set of registers of one file, as names and never as loose bits.
///
/// # What stood here
///
/// Two fields of one walk's answer — the registers that address a promoted
/// cell and the bank a frame preserves — travelled as bare `u32`, with "bit
/// `n` names register `n`" written in prose beside each. Prose is not a type:
/// the same `u32` accepts a count, a byte length, a displacement and a mask,
/// and every one of those type-checks where a set is wanted. The wire spells
/// the preserved bank as one of those words too, so the number crossed three
/// boundaries with nothing but its field name to say what it was.
///
/// # Why one word and not one name per bit
///
/// The file is exactly as wide as the word, which the judge below holds, so
/// [`RegisterSet::from_word`] is total and needs no refusal — every bit
/// pattern the wire can spell names a set of registers this file declares. A
/// file narrowed past the word would leave bits naming no register, and the
/// judge stops the build there rather than letting a decoder read a register
/// the format does not have.
///
/// # Why no `Default`
///
/// The empty set is a set and not an absence, and it is spelled
/// [`RegisterSet::EMPTY`]. A reader that means "no set at all" writes
/// `Option<RegisterSet>`, which is the one spelling of absence this crate
/// admits.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct RegisterSet(u32);

impl RegisterSet {
    /// The set holding every register the file names.
    ///
    /// Folded out of [`Register::EVERY`] rather than written as a word, so it
    /// is the file's own answer and not a second statement of its width.
    pub const ALL: Self = {
        let mut set = Self::EMPTY;
        let mut at = 0;
        while at < Register::WIDTH {
            set = set.with(Register::EVERY[at]);
            at += 1;
        }
        set
    };
    /// The set holding no register.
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

    /// Answers whether this set holds no register at all.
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
    /// The one way in from a number. Total, because the judge below holds the
    /// file to the width of the word: there is no bit pattern here that names
    /// a register the format does not declare.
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

/// The named file is exactly as wide as the word a set travels in.
///
/// What makes [`RegisterSet::from_word`] total. Narrow the file and some bit
/// of the word names no register, so a word off the wire would carry a
/// register the format does not declare and nothing downstream would refuse
/// it; widen it and [`Register::alone`] stops compiling first. Either way the
/// build says so here.
const _: () = assert!(
    RegisterSet::ALL.count() == u32::BITS,
    "the named register file is not as wide as the word a set travels in",
);

/// One register operand, carrying the file it names in its own type.
///
/// **This is what every register operand of every registry row is.** A row's
/// operand struct is written from [`crate::signature`], which is handed the
/// row's own bank declaration, so `Fadd32`'s `lhs` is a `Banked<FloatFile>`
/// and `Xadd32`'s is a `Banked<IntegerFile>` — two types, from one schema,
/// written by one statement.
///
/// # Why the file is a field and not a phantom
///
/// A [`PhantomData`] would leave the file to inference, and inference always
/// agrees: a caller writing `Fadd32 { lhs: some_integer_register.into() }`
/// would be told nothing, because the only thing that could object is the
/// call it is already writing. A unit-struct field has to be **named at the
/// site**, so the site says which file it means and a site that means the
/// wrong one is a mismatch the compiler points at, by field, by name.
///
/// It costs nothing: [`FloatFile`], [`IntegerFile`] and [`VectorFile`] are
/// zero-sized, so this is one byte, the same as the number alone.
///
/// # What the compiler refuses
///
/// `Fadd32` is a floating-point add and its operands are floating-point
/// registers, so this is a program:
///
/// ```
/// use ::polyasm_format::{
///     bank::FloatFile,
///     operands::Fadd32,
///     register::{Banked, Register},
/// };
///
/// let step = Fadd32 {
///     into: Banked { register: Register::R0, file: FloatFile },
///     lhs: Banked { register: Register::R1, file: FloatFile },
///     rhs: Banked { register: Register::R2, file: FloatFile },
/// };
/// assert_eq!(step.lhs.register, Register::R1);
/// ```
///
/// and the same row with an integer register in it is not:
///
/// ```compile_fail,E0308
/// use ::polyasm_format::{
///     bank::{FloatFile, IntegerFile},
///     operands::Fadd32,
///     register::{Banked, Register},
/// };
///
/// let step = Fadd32 {
///     into: Banked { register: Register::R0, file: FloatFile },
///     lhs: Banked { register: Register::R1, file: IntegerFile },
///     rhs: Banked { register: Register::R2, file: FloatFile },
/// };
/// assert_eq!(step.lhs.register, Register::R1);
/// ```
///
/// The two differ in one token. That is the whole of the claim, and it is
/// held by something that runs rather than by this paragraph: the second
/// block is compiled by `cargo test` and the test fails if it *builds*.
///
/// The refusal is pinned to `E0308`, mismatched types, so the block cannot
/// start passing for some other reason — a renamed import or a field that
/// stopped existing would refuse it too, and a canary that accepts any
/// refusal is a canary that stops testing the thing it was written for.
///
/// [`FloatFile`]: crate::bank::FloatFile
/// [`IntegerFile`]: crate::bank::IntegerFile
/// [`PhantomData`]: core::marker::PhantomData
/// [`VectorFile`]: crate::bank::VectorFile
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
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
    /// The way back to [`Bank`] for a reader that has to compare files at run
    /// time — a machine choosing which of its physical files to index. It is
    /// the file's own answer and not a second table, so a `Banked<FloatFile>`
    /// cannot answer the integer file however it is passed around.
    #[inline]
    #[must_use]
    pub const fn bank(self) -> Bank {
        Which::BANK
    }
}

#[cfg(test)]
mod tests {
    use super::{Register, RegisterSet};
    use crate::consts::{PACKED_REGISTER_MASK, REGISTER_SET_WIDTH};

    /// Every register has a bit of its own and the set answers for it.
    ///
    /// Both sides are counted. A set built one register at a time must hold
    /// exactly the registers put into it and refuse every other, so the
    /// denominator is the whole file walked against the whole file: for each
    /// of the [`REGISTER_SET_WIDTH`] singletons, one register is held and the
    /// remaining `REGISTER_SET_WIDTH - 1` are refused. A bit shared by two
    /// names would leave a register held that was never added.
    #[test]
    fn one_register_is_one_bit_and_the_set_answers_for_it() {
        let mut held = 0_usize;
        let mut refused = 0_usize;
        for register in Register::EVERY {
            let set = RegisterSet::EMPTY.with(register);
            assert_eq!(
                (set.count(), set.is_empty()),
                (1, false),
                "a set of one register does not hold exactly one",
            );
            for other in Register::EVERY {
                if set.contains(other) {
                    held += 1;
                    assert_eq!(
                        other, register,
                        "a set holds a register that was never added",
                    );
                } else {
                    refused += 1;
                }
            }
        }

        assert_eq!(
            (held, refused),
            (
                REGISTER_SET_WIDTH,
                REGISTER_SET_WIDTH * (REGISTER_SET_WIDTH - 1),
            ),
            "the singletons do not part the file one register at a time",
        );
    }

    /// A set walks out exactly what was put in, and the word round-trips.
    ///
    /// The walk is over every prefix of the file, so the denominator is the
    /// whole file's worth of sets and every one of them is checked three ways
    /// — what it counts, what it walks, and what it spells on the wire. A
    /// negative canary sits beside each: the register just past the prefix is
    /// held by nothing, and removing a held one leaves it refused.
    #[test]
    fn a_set_walks_and_spells_exactly_the_registers_put_in() {
        let mut set = RegisterSet::EMPTY;
        let mut added = 0_u32;
        let mut absent = 0_usize;
        assert!(set.is_empty(), "the empty set holds a register");

        for register in Register::EVERY {
            assert!(
                !set.contains(register),
                "a register is held before it is added",
            );
            absent += 1;
            set = set.with(register);
            added += 1;

            assert_eq!(set.count(), added, "a set miscounts what it holds");
            assert_eq!(
                set.iter().count(),
                usize::try_from(added).unwrap_or_default(),
                "a set walks a different number than it counts",
            );
            assert_eq!(
                RegisterSet::from_word(set.word()),
                set,
                "a set does not survive the word it spells",
            );
            assert!(
                !set.without(register).contains(register),
                "a removed register is still held",
            );
        }

        assert_eq!(
            (set, added, absent),
            (RegisterSet::ALL, u32::BITS, REGISTER_SET_WIDTH,),
            "adding every register does not build the whole file",
        );
        let mut walked = 0_usize;
        for (named, declared) in set.iter().zip(Register::EVERY) {
            assert_eq!(
                named, declared,
                "the whole file does not walk in the file's own order",
            );
            walked += 1;
        }
        assert_eq!(
            walked, REGISTER_SET_WIDTH,
            "the whole file does not walk every register it holds",
        );
    }

    /// Every number the specification names is named, and no other is.
    ///
    /// The walk is the whole of a wire byte, so both sides are counted: the
    /// numbers that answer a register are the denominator this set is held
    /// to, and the numbers that answer none are the ones a newtype accepted
    /// in silence. A set that named every byte would turn this red by
    /// refusing nothing, and a set short of the specification's width would
    /// turn it red by refusing a register the format declares.
    #[test]
    fn the_named_registers_are_the_width_the_specification_declares() {
        let mut named = 0_usize;
        let mut refused = 0_usize;
        for number in 0..=u8::MAX {
            match Register::named(number) {
                Some(register) => {
                    named += 1;
                    assert_eq!(
                        register.number(),
                        number,
                        "a register does not answer the number that named it",
                    );
                }
                None => refused += 1,
            }
        }

        assert_eq!(
            (named, refused, named + refused),
            (
                REGISTER_SET_WIDTH,
                usize::from(u8::MAX) + 1 - REGISTER_SET_WIDTH,
                usize::from(u8::MAX) + 1,
            ),
            "the named set is not the specification's bank width",
        );
    }

    /// The names are exactly what a packed operand's field can spell.
    ///
    /// [`PACKED_REGISTER_MASK`] is the specification's other statement of the
    /// same set — the five bits a packed operand and a guarded address word
    /// both leave for a register — and it knows nothing about the names
    /// above. A number the mask leaves that no name answers would be a
    /// register the wire can spell and this file cannot hold.
    #[test]
    fn every_number_the_packed_field_leaves_is_a_named_register() {
        let mask = usize::from(PACKED_REGISTER_MASK);
        let mut spelled = 0_usize;
        for number in 0..=u8::MAX {
            if usize::from(number) & mask != usize::from(number) {
                continue;
            }

            spelled += 1;
            assert!(
                Register::named(number).is_some(),
                "the packed field spells {number}, which names no register",
            );
        }

        assert_eq!(
            spelled, REGISTER_SET_WIDTH,
            "the packed field does not spell one whole bank",
        );
    }
}
