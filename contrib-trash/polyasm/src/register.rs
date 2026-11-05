//! Which virtual register an operand names, and only that.
//!
//! A `.poly` operand slot is sixteen bits wide. [`Register`] holds a register
//! and only a register, so an argument count, an arity or an immediate stays
//! in its own typed field.
//!
//! # A struct over a closed boundary
//!
//! [`polyasm_format::Register`] is an enum, because a machine bank names a
//! fixed thirty-two slots. A `.poly` function declares its own register table
//! with a `u16` count, so a function names up to `u16::MAX` registers, and
//! this type closes the boundary instead: one way in, one way out, and zero
//! arithmetic in between.
//!
//! # Absence
//!
//! An absent operand is [`None`]. The reserved wire spelling is
//! [`polyasm_format::record::NO_REGISTER`], and this type answers `None` for
//! exactly that number and a register for every other. The `None` comes from
//! the representation itself: the stored form is the complement of the
//! number, the complement of the reserved spelling is zero, and zero is the
//! niche [`Option`] occupies. `Option<Register>` stays two bytes, so the
//! instruction record keeps its fixed width.
//!
//! [`polyasm_format::Register`]: ::polyasm_format::Register
//! [`polyasm_format::record::NO_REGISTER`]: ::polyasm_format::record::NO_REGISTER

use core::num::NonZeroU16;

/// One virtual register of a `.poly` function's own register table.
///
/// Holds the complement of the register's number, so the one number a
/// function leaves unnamed is the one bit pattern this type leaves unheld.
/// [`Register::named`] builds every register and this module alone reads the
/// field, so a register in hand is a number some function declares.
///
/// A `.poly` function has exactly one register table, and the operand's
/// declared [`ValueType`] comes from that table.
///
/// [`ValueType`]: crate::ValueType
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Register(NonZeroU16);

impl Register {
    /// Names the register one number spells, and an empty answer for the
    /// number outside the register range.
    ///
    /// The one way in. Partial, because a fixed-width operand slot spells
    /// every sixteen-bit number and one of them is the reserved spelling for
    /// an absent operand: a caller handed that number reads an empty slot.
    ///
    /// The `None` is the complement being zero, so the reserved number has
    /// one statement, the format's own.
    #[inline]
    #[must_use]
    pub const fn named(number: u16) -> Option<Self> {
        match NonZeroU16::new(!number) {
            Some(stored) => Some(Self(stored)),
            None => None,
        }
    }

    /// Answers this register's number, for a reader that indexes a table.
    ///
    /// The one way out. A reader looking the operand's type up in the
    /// function's register table takes the number through this named
    /// accessor, so every trip out stays visible.
    #[inline]
    #[must_use]
    pub const fn number(self) -> u16 {
        !self.0.get()
    }

    /// Spells one operand slot for the wire, for a named register and an empty
    /// slot alike.
    ///
    /// The encoder's counterpart to [`Register::named`], kept beside it so the
    /// round trip is one item's two halves: a slot written by this and read
    /// by [`Register::named`] answers what was written.
    #[inline]
    #[must_use]
    pub const fn spelling(operand: Option<Self>) -> u16 {
        match operand {
            Some(register) => register.number(),
            None => ::polyasm_format::record::NO_REGISTER,
        }
    }
}
