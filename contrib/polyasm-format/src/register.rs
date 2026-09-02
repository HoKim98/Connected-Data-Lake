//! Which register an operand names, as a number that says it is one.
//!
//! A register operand is two facts: which file it indexes and which slot of
//! that file. [`Bank`] answers the first and this answers the second, and
//! neither travels as a bare integer. A bare integer says nothing about
//! either, and the cost of that silence is paid twice in this tree: a
//! `PackedU6` shift amount is read out of a step's register array as
//! "register sixty-three", and an integer load took the number of a
//! floating-point register and read the integer file with it.
//!
//! The number is a newtype and never an enum. The wire spells a register in
//! one byte, so the set has two hundred and fifty-six members, and an
//! enumeration of them would be a table nobody can read against the
//! instruction that uses it. A newtype gives what an enum is wanted for,
//! since only this type makes one and nothing else is accepted where one is
//! asked for, and the number stays a number.
//!
//! [`Bank`]: crate::bank::Bank

use crate::{bank::Bank, consts::STEP_REGISTERS};

/// Answers the numbers one step's register slots hold.
///
/// The one named way out of the type for a whole step. A machine indexes its
/// own file with numbers, so the trip out is real; naming it here means every
/// such trip reads the same and a reader can find them all by finding the
/// callers of this. A slot no schema names holds [`Register::ZERO`], and what
/// says which slots are live is the opcode's own banks.
#[inline]
pub const fn numbers(
    registers: [Register; STEP_REGISTERS],
) -> [u8; STEP_REGISTERS] {
    let mut answer = [0_u8; STEP_REGISTERS];
    let mut at = 0;
    while at < STEP_REGISTERS {
        answer[at] = registers[at].number();
        at += 1;
    }
    answer
}

/// Names the registers one array of numbers holds.
///
/// The way in, for a decoder that has read register bytes off the wire. Every
/// byte names a register, so this is total for the same reason
/// [`Register::new`] is.
#[inline]
pub const fn named(
    numbers: [u8; STEP_REGISTERS],
) -> [Register; STEP_REGISTERS] {
    let mut answer = [Register::ZERO; STEP_REGISTERS];
    let mut at = 0;
    while at < STEP_REGISTERS {
        answer[at] = Register::new(numbers[at]);
        at += 1;
    }
    answer
}

/// One register operand's number, in whatever file names it.
///
/// The file is [`Bank`] and this is deliberately without one: a step holds
/// its numbers in an array and the opcode's own [`Banks`] answers what each
/// slot indexes, so pairing them here would be a second statement of the
/// registry's answer. [`Banked`] is the pair for a reader that holds one
/// operand alone.
///
/// [`Banks`]: crate::bank::Banks
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Register(u8);

impl Register {
    /// The number a slot no schema names holds.
    ///
    /// A step keeps its registers in a fixed array and most schemas name
    /// fewer than the array holds, so the rest need some value. Register zero
    /// is that value and carries no special meaning: it is a register a
    /// spelling may name, and what says which slots are live is the opcode's
    /// own [`Banks`], never this fill and never the array's length.
    ///
    /// [`Banks`]: crate::bank::Banks
    pub const ZERO: Self = Self(0);

    /// Names the register one wire byte spells.
    ///
    /// Total, because the wire spells a register in exactly one byte and
    /// every byte names one. What a register has to be below is the count of
    /// registers the record declared, which is a fact about the record and
    /// never about the number, so it is checked where a record is in hand and
    /// answering a failure here would be inventing one.
    #[inline]
    pub const fn new(number: u8) -> Self {
        Self(number)
    }

    /// Answers this register's number, for a reader that indexes a file.
    ///
    /// The one way out. A machine indexing its own file needs the number, and
    /// taking it through a named accessor is what keeps the trip out visible:
    /// a bare integer that came from here can be seen to have come from here.
    #[inline]
    pub const fn number(self) -> u8 {
        self.0
    }
}

/// One register operand, with the file it names.
///
/// What a reader holding a single operand needs, where a reader walking a
/// whole step reads the numbers beside the opcode's [`Banks`] instead. The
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

impl Banked {
    /// Names one operand by its file and its number.
    #[inline]
    pub const fn new(bank: Bank, register: Register) -> Self {
        Self { bank, register }
    }
}
