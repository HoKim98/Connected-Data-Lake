//! One row's work written as other rows'.
//!
//! Two relations live here, and they are the same hole seen twice: **the
//! registry says what a row *is* and never that another row does the same
//! work.** Every stage that rewrites a program needs that, so every stage
//! wrote it down.
//!
//! # A constant folded back into a register
//!
//! `Xadd32U8` adds a byte-wide constant and `Xadd32` adds a register. A pass
//! that has put the constant in a register wants the second row, and a pass
//! that has proved a register holds a constant wants the first. Neither
//! direction is stated anywhere, so `polytime-backend-jit` carried
//! `widened()` — **forty-eight opcode names**, thirty sources paired with
//! eighteen destinations, written by hand beside a registry that knows every
//! one of them.
//!
//! The cost of a hand table is not that it is long. It is that nothing holds
//! it to the thing it describes: a row added at one width and not the other
//! leaves the table short, and the pass simply stops folding for that row
//! with nothing said.
//!
//! # A fused row written as the two it fuses
//!
//! `Xmadd32` multiplies and adds. A machine with no fused multiply-add has to
//! write `XMul32` and then `Xadd32`, and **which two rows those are was
//! stated nowhere** — so the machine that needed them held a struct of its
//! own to carry the pair. That struct's fields had to be named for a reason
//! worth repeating: both are `Opcode`, so writing the multiply where the add
//! goes is a swap the compiler cannot see.
//!
//! Stating the relation here removes the struct and the swap together.
//!
//! # Why this is not the schema's job
//!
//! `Xadd32U8` and `Xband32S8` carry one schema, one bank list and one width
//! between them, and they fold to different rows. The relation is not a
//! property of the shape a row is decoded in; it is a property of what the
//! row *does*, which is why it is declared row by row and judged against
//! everything the registry already states about both ends.

use crate::executable::Opcode;

/// The two rows one fused row does the work of.
///
/// **Both fields are an [`Opcode`]**, so the names are the whole of what
/// keeps them apart: a consumer that wrote the multiply into the accumulate
/// slot would build a program that compiles, runs, and answers a different
/// number. That is the shape [`crate::operands`] exists to remove from
/// emission, and it is removed here for the same reason.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Fused {
    /// The row that computes the product.
    pub computes: Opcode,

    /// The row that adds the product to what was already there.
    pub accumulates: Opcode,
}

/// States which immediate-carrying rows fold to which register-carrying ones.
///
/// Written once per pair, and both readings come out of it, so a relation
/// that held one way and not the other cannot be spelled. The judges beside
/// this hold every pair to what the registry already says about both ends.
macro_rules! folds {
    ($($immediate:ident => $register:ident;)+) => {
        /// Answers the row that does this row's work with a register where
        /// this one carries a constant, and nothing for a row that carries
        /// no constant or has no such twin.
        ///
        /// Thirty rows answer. The `_ => None` closes a match over five
        /// hundred and twenty-nine variants that cannot be spelled out; what
        /// makes the absence a statement is
        /// [`every_folding_row_reads_at_the_width_its_twin_does`], which
        /// walks the whole tag space and holds the set against the
        /// declarations both ends carry.
        ///
        /// [`every_folding_row_reads_at_the_width_its_twin_does`]:
        ///     #method.every_folding_row_reads_at_the_width_its_twin_does
        #[inline]
        #[must_use]
        pub const fn register_form(opcode: Opcode) -> Option<Opcode> {
            match opcode {
                $(Opcode::$immediate => Some(Opcode::$register),)+
                _ => None,
            }
        }
    };
}

folds! {
    Xadd32U8 => Xadd32;
    Xadd32U32 => Xadd32;
    Xadd64U8 => Xadd64;
    Xadd64U32 => Xadd64;

    Xsub32U8 => Xsub32;
    Xsub32U32 => Xsub32;
    Xsub64U8 => Xsub64;
    Xsub64U32 => Xsub64;

    Xmul32S8 => XMul32;
    Xmul32S32 => XMul32;
    Xmul64S8 => XMul64;
    Xmul64S32 => XMul64;

    Xband32S8 => XBand32;
    Xband32S32 => XBand32;
    Xband64S8 => XBand64;
    Xband64S32 => XBand64;

    Xbor32S8 => XBor32;
    Xbor32S32 => XBor32;
    Xbor64S8 => XBor64;
    Xbor64S32 => XBor64;

    Xbxor32S8 => XBxor32;
    Xbxor32S32 => XBxor32;
    Xbxor64S8 => XBxor64;
    Xbxor64S32 => XBxor64;

    Xshl32U6 => Xshl32;
    Xshr32SU6 => Xshr32S;
    Xshr32UU6 => Xshr32U;
    Xshl64U6 => Xshl64;
    Xshr64SU6 => Xshr64S;
    Xshr64UU6 => Xshr64U;
}

/// Answers the two rows one fused row does the work of, and nothing for a row
/// that fuses none.
///
/// Two rows answer. A machine with a fused multiply-add of its own ignores
/// this and writes the one instruction; a machine without one writes both,
/// in the order the fields name.
#[inline]
#[must_use]
pub const fn fused(opcode: Opcode) -> Option<Fused> {
    match opcode {
        Opcode::Xmadd32 => Some(Fused {
            computes: Opcode::XMul32,
            accumulates: Opcode::Xadd32,
        }),
        Opcode::Xmadd64 => Some(Fused {
            computes: Opcode::XMul64,
            accumulates: Opcode::Xadd64,
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use super::*;
    use crate::width::width;

    /// Every opcode the registry names, in tag order.
    fn every_opcode() -> Vec<Opcode> {
        (0..=u16::MAX).filter_map(Opcode::from_tag).collect()
    }

    /// A folding row and its twin read their operands at one width.
    ///
    /// The check that catches the way a hand-written pair goes wrong: a
    /// width slipping. `Xadd32U8` folded to `Xadd64` is a relation every
    /// count still accepts and every program it rewrites answers differently
    /// above bit thirty-one.
    ///
    /// Held alongside the two halves of the fold itself — the row that
    /// carries the constant declares an immediate and the row it folds to
    /// declares none — so a pair written the wrong way round fails as well.
    #[test]
    fn every_folding_row_reads_at_the_width_its_twin_does() {
        let mut walked = 0;
        for opcode in every_opcode() {
            let Some(register) = register_form(opcode) else {
                continue;
            };
            walked += 1;

            assert_eq!(
                width(opcode),
                width(register),
                "{opcode:?} folds to a row reading another width",
            );
            assert!(
                opcode.immediate().is_some(),
                "{opcode:?} folds to a register form and carries no constant",
            );
            assert_eq!(
                register.immediate(),
                None,
                "{opcode:?} folds to {register:?}, which carries a constant \
                 of its own",
            );
            assert_eq!(
                register_form(register),
                None,
                "{register:?} is a register form and folds again",
            );
        }

        assert_eq!(
            walked, 30,
            "the rows that fold are not the thirty the hand table held",
        );
    }

    /// The rows folded to are eighteen, and each is reached by more than one.
    ///
    /// The other half of the hand table's shape: thirty sources and eighteen
    /// destinations. Counted from the relation rather than written down, so
    /// a family that gained a third constant width moves this number instead
    /// of going unnoticed.
    #[test]
    fn the_rows_folded_to_are_eighteen() {
        let mut destinations: Vec<Opcode> = every_opcode()
            .into_iter()
            .filter_map(register_form)
            .collect();
        destinations.sort_unstable();
        destinations.dedup();

        assert_eq!(
            destinations.len(),
            18,
            "the rows folded to are not the eighteen the hand table held",
        );
    }

    /// A fused row and the two it fuses read one width.
    ///
    /// The same check as the fold's, for the same reason: both fields are an
    /// `Opcode`, and a sixty-four-bit multiply written under a thirty-two-bit
    /// row is a silent wrong answer.
    #[test]
    fn a_fused_row_and_the_rows_it_fuses_read_one_width() {
        let mut walked = 0;
        for opcode in every_opcode() {
            let Some(pair) = fused(opcode) else {
                continue;
            };
            walked += 1;

            assert_eq!(width(opcode), width(pair.computes), "{opcode:?}");
            assert_eq!(width(opcode), width(pair.accumulates), "{opcode:?}");
            assert_ne!(
                pair.computes, pair.accumulates,
                "{opcode:?} fuses one row with itself",
            );
            assert_eq!(
                fused(pair.computes),
                None,
                "{opcode:?} fuses a row that is itself fused",
            );
        }

        assert_eq!(walked, 2, "the fused rows are not the two");
    }

    /// The two relations name different rows.
    ///
    /// A row that both folded and fused would be one a pass could rewrite two
    /// ways with nothing saying which, and the answer would be whichever the
    /// pass asked first.
    #[test]
    fn no_row_both_folds_and_fuses() {
        let both: Vec<Opcode> = every_opcode()
            .into_iter()
            .filter(|opcode| {
                register_form(*opcode).is_some() && fused(*opcode).is_some()
            })
            .collect();

        assert!(both.is_empty(), "{both:?} answer to both relations");
    }
}
