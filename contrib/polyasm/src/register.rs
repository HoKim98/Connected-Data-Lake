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
//! [`polyasm_format::record::NO_REGISTER`], and this type refuses exactly
//! that number and every other number it accepts — so the two crates'
//! statements are held together rather than restated. The refusal is not a
//! comparison written into [`Register::named`]: the stored form is the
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
    /// The refusal is the complement being zero and not a comparison, so
    /// there is no second statement of the reserved number here to drift from
    /// the format's own.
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

#[cfg(test)]
mod tests {
    use core::mem::size_of;

    use polyasm_format::record::NO_REGISTER;

    use crate::register::Register;

    /// Exactly one sixteen-bit number names no register, and it is the one the
    /// format reserves.
    ///
    /// Both sides are counted and the denominator is the whole of a slot, so
    /// the test says what was refused and out of how many. A type that named
    /// every number would turn this red by refusing nothing — which is what
    /// the plain `u16` did, in silence, for every one of the sixty-five
    /// thousand five hundred and thirty-six. A type that refused a second
    /// number would turn it red by rejecting a register a function can
    /// declare.
    #[test]
    fn the_only_number_that_names_no_register_is_the_reserved_spelling() {
        let mut named = 0_usize;
        let mut refused = 0_usize;
        for number in 0..=u16::MAX {
            match Register::named(number) {
                Some(register) => {
                    named += 1;
                    assert_eq!(
                        register.number(),
                        number,
                        "a register does not answer the number that named it",
                    );
                }
                None => {
                    refused += 1;
                    assert_eq!(
                        number, NO_REGISTER,
                        "a number other than the reserved spelling names no \
                         register",
                    );
                }
            }
        }

        assert_eq!(
            (named, refused, named + refused),
            (usize::from(u16::MAX), 1, usize::from(u16::MAX) + 1),
            "the named set is not every number but the reserved spelling",
        );
    }

    /// An absent operand and a named one both round-trip through the wire
    /// spelling.
    ///
    /// The negative half is the one that matters: [`Register::spelling`]
    /// answers the reserved number for `None`, and reading that number back
    /// has to answer `None` again rather than a register. A spelling that
    /// answered anything else would encode an empty slot as an occupied one,
    /// which no later pass could tell from a program that meant it.
    #[test]
    fn an_absent_operand_and_a_named_one_both_survive_the_wire_spelling() {
        assert_eq!(Register::spelling(None), NO_REGISTER);
        assert_eq!(Register::named(Register::spelling(None)), None);

        let mut checked = 0_usize;
        for number in 0..=u16::MAX {
            let Some(register) = Register::named(number) else {
                continue;
            };
            checked += 1;
            assert_eq!(
                Register::spelling(Some(register)),
                number,
                "a named register does not spell the number that named it",
            );
        }

        assert_eq!(
            checked,
            usize::from(u16::MAX),
            "the round trip did not cover every register a slot can name",
        );
    }

    /// An absent register costs no width.
    ///
    /// The reserved spelling was in band so that the instruction record could
    /// stay a fixed sixteen bytes with no per-opcode operand count. Moving the
    /// absence into [`Option`] would undo that if it cost a byte, so the
    /// niche is checked here rather than assumed: this is the property that
    /// lets the record keep its width while the slot stops accepting things
    /// that are not registers.
    #[test]
    fn an_absent_register_is_carried_in_the_niche_and_not_beside_it() {
        assert_eq!(
            (size_of::<Option<Register>>(), size_of::<Register>()),
            (size_of::<u16>(), size_of::<u16>()),
            "an operand slot is wider than the number it carries",
        );
    }
}
