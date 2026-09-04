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
//! declared in the registry's own bank column, per slot, and a row's operand
//! struct is written from its **operand schema** — which is shared across
//! banks, since `Fadd32` and `Xadd32` both carry `ThreeRegisters`. A type per
//! bank would therefore have to be chosen per slot at the point the operand
//! struct is written, and the schema that writes it does not know the bank.
//! Naming the file in the number as well would be a second statement of the
//! registry's own column, right only while the two agree.
//!
//! [`Banked`] is the pair for a reader holding one operand alone, and it is
//! the one place a number and a file travel together.
//!
//! [`Bank`]: crate::bank::Bank

use crate::{bank::Bank, consts::REGISTER_SET_WIDTH};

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

/// One register operand, with the file it names.
///
/// What a reader holding a single operand needs, where a reader walking a
/// whole row reads the numbers beside the opcode's [`Banks`] instead. The
/// pair exists so a number and a file cross a boundary together: passing them
/// as two arguments lets a caller hand over an integer register's number with
/// a floating-point file beside it, and nothing in the signature objects.
///
/// [`Banks`]: crate::bank::Banks
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Banked {
    /// The file this operand indexes.
    pub bank: Bank,

    /// The slot of that file.
    pub register: Register,
}

#[cfg(test)]
mod tests {
    use super::Register;
    use crate::consts::{PACKED_REGISTER_MASK, REGISTER_SET_WIDTH};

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
