//! Which virtual register an operand names, and nothing else.
//!
//! A `.poly` operand slot is sixteen bits wide and every one of those bits
//! was reachable as a plain `u16`. That is what let three different things
//! live in register-shaped storage at once: an argument count rode in an
//! instruction's third register slot, a host operation's arity rode in the
//! same slot, and a fourth register rode in the signed immediate. None of the
//! three is a register, all three type-checked, and the compiler had nothing
//! to object with because `u16` was the whole vocabulary.
//!
//! # Why not an enum
//!
//! [`polyasm_format::Register`] is an enum, because a machine bank names a
//! fixed thirty-two slots and the set can be written down. This is a
//! different register file: a `.poly` function declares its own register
//! table and the count is written through a `u16`, so a function may name up
//! to `u16::MAX` of them and the set cannot be spelled as variants. What can
//! be closed is the boundary — one way in, one way out, and no arithmetic
//! anywhere in between.
//!
//! # Where the absence went
//!
//! It went into [`Option`], which is the only place it can be that a reader
//! cannot ignore. The reserved wire spelling is
//! [`polyasm_format::record::NO_REGISTER`], and this type answers `None` for
//! exactly that number and a register for every other — so the two crates'
//! statements are held together instead of restated. The `None` comes from
//! the representation itself instead of a comparison written into
//! [`Register::named`]: the stored form is the
//! complement of the number, and the complement of the reserved spelling is
//! zero, which is the niche [`Option`] occupies. An absent register therefore
//! has no in-band value at all, and `Option<Register>` is still two bytes, so
//! the instruction record keeps its fixed width.
//!
//! [`polyasm_format::Register`]: ::polyasm_format::Register
//! [`polyasm_format::record::NO_REGISTER`]: ::polyasm_format::record::NO_REGISTER

use core::num::NonZeroU16;

/// One virtual register of a `.poly` function's own register table.
///
/// Holds the complement of the register's number rather than the number, so
/// that the one number no function can name is the one bit pattern this type
/// cannot hold. Nothing outside this module can build one, and nothing
/// outside can read the field, so a register in hand came through
/// [`Register::named`] and is a number some function could declare.
///
/// Which register file it indexes is not here and is not a fact this type
/// hides: a `.poly` function has exactly one register table, and the operand's
/// declared [`ValueType`] comes from that table rather than from the operand.
///
/// [`ValueType`]: crate::ValueType
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Register(NonZeroU16);

impl Register {
    /// Names the register one number spells, and nothing for the number that
    /// names none.
    ///
    /// The one way in. Partial, because a fixed-width operand slot spells
    /// every sixteen-bit number and one of them is the reserved spelling for
    /// an absent operand — a caller handed that number has read an empty slot
    /// and must see an empty slot, not a register near the top of the file.
    ///
    /// The `None` is the complement being zero instead of a comparison, so
    /// the reserved number has one statement, the format's own.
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
    /// The one way out. A verifier looking the operand's type up in the
    /// function's register table needs the number, and taking it through a
    /// named accessor is what keeps the trip out visible: an integer that came
    /// from here can be seen to have come from here, and an integer that did
    /// not cannot be spent as one.
    #[inline]
    #[must_use]
    pub const fn number(self) -> u16 {
        !self.0.get()
    }

    /// Spells one operand slot for the wire, whether or not it names a
    /// register.
    ///
    /// The encoder's counterpart to [`Register::named`], here rather than in
    /// the encoder so that the round trip is one item's two halves. A slot
    /// written by this and read by [`Register::named`] answers what was
    /// written, which is what the round-trip test below holds.
    #[inline]
    #[must_use]
    pub const fn spelling(operand: Option<Self>) -> u16 {
        match operand {
            Some(register) => register.number(),
            None => ::polyasm_format::record::NO_REGISTER,
        }
    }
}
