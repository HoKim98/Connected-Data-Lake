//! Which rows refuse rather than answer, and on what.
//!
//! Almost every row of the registry writes a value for every input it can be
//! given. Eleven do not: they have inputs for which there is no answer, and
//! what they do instead is stop the guest. **That is a property of the
//! instruction**, so it is declared beside the registry rather than found out
//! by each stage that has to know.
//!
//! # What this closes
//!
//! `polytime-backend-jit` carried three tables of row names — `writes_first`,
//! `combines` and `combines_constant`, seventy-four names between them — and
//! not one of those names ever left the crate. Every one of them describes a
//! shape [`crate::executable::Opcode::operand_layout`] and
//! [`crate::bank::banks`] already state, so the schema could have answered
//! all three. It could not, for exactly one reason: `Xadd32UoverflowTrap` and
//! `Xadd64UoverflowTrap` carry `PackedRegisters` and three integer slots,
//! which is `Xadd32`'s own declaration, and they do not answer where `Xadd32`
//! does. A reading off the schema would have called them plain sums.
//!
//! Two rows kept seventy-four names alive, and the names cost what a hand
//! table always costs: `VectorBitmask8X256` and `VectorBitmask8X512` are in
//! none of them, so a lowering refused two rows of a family whose narrow
//! spelling it writes. That refusal is not the table's value. It is the
//! table's price.
//!
//! # What is *not* here
//!
//! **A guarded or zero-based access refuses an address outside the memory it
//! is held to.** That is [`crate::access::AddressFamily`]'s answer and
//! stating it again here would be a second table of the same fact. This
//! module is about rows whose *operands* have no answer, not rows whose
//! *address* may have none.
//!
//! **An indirect transfer may reach nowhere.** Which rows transfer is
//! [`crate::transfer`]'s answer, and whether a particular target resolves is
//! a property of the image and not of the row.
//!
//! So a row answers here when the arithmetic it names has no result for some
//! operand it can be handed, or when refusing is the whole of what it does.

use crate::executable::Opcode;

/// What one row refuses on.
///
/// A closed name and not a `bool`, because a consumer does different work for
/// each: a row that always refuses is written as a refusal and nothing else,
/// a row that refuses on overflow needs the check written around the sum it
/// otherwise computes, and a row that refuses on a zero divisor needs it
/// written around the divisor before the division runs at all. A flag would
/// have every consumer read the opcode again to find out which.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Fault {
    /// The row refuses at the place it is written, for every input.
    ///
    /// It computes nothing and there is nothing to check: the refusal *is*
    /// the instruction. `Trap` is the row, and [`crate::signature`] hands it
    /// the counter it sits at so the refusal names its own site.
    Always,

    /// The row refuses when the sum does not fit the width it writes.
    ///
    /// The operands are unsigned and the check is on the carry out of the top
    /// bit, which is [`crate::width::width`]'s answer for the row: the
    /// thirty-two-bit spelling refuses on a carry out of bit thirty-one and
    /// the sixty-four-bit spelling on a carry out of bit sixty-three.
    Overflow,

    /// The row refuses when the value it divides by is zero.
    ///
    /// [`crate::width::Width::divisor`] is the reading of that operand, and
    /// it answers absence for the divisor this refuses on — read at the row's
    /// own width, so a sixty-four-bit register whose low word is empty is a
    /// zero divisor to the thirty-two-bit spelling and a good one to the
    /// sixty-four-bit spelling.
    Zero,
}

/// Why a guest was stopped, as the guest is shown it.
///
/// **The number every machine invents.** A machine that refuses writes a trap
/// and hands the guest a code for the reason, and until this existed the code
/// was a bare `u32` chosen at each site: this tree passes `0`, `1`, `3`, `7`
/// and `9` from different places, one crate names `1` in a constant of its
/// own called `REFUSAL` — *"one rather than zero so that a refusal is
/// distinguishable from a trap whose code is never written"* — and the other
/// four are spelled as literals with nothing saying what they mean.
///
/// So a guest reading a trap code is reading a number whose meaning depends
/// on which machine compiled it, and no judge in this tree could hold any of
/// them to anything. Spec numbers are this crate's, and this is the number.
///
/// # Why this is not [`Fault`]
///
/// [`Fault`] says what a **row** refuses on and answers for eleven rows; its
/// judges hold it to exactly those. This says why the **guest** stopped, and
/// the two are not the same set: a machine that cannot spell a site refuses
/// there too, and no row is refusing when it does.
///
/// [`Fault::refusal`] is the bridge, so a machine that has a row's fault does
/// not choose a code and a machine that refused a site of its own has one
/// name to reach for.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u32)]
pub enum Refusal {
    /// The guest ran a row whose whole meaning is to stop.
    ///
    /// Zero because a trap the guest wrote itself is the reason a trap code
    /// is read at all, and because the crate that named `REFUSAL` chose one
    /// *"rather than zero so that a refusal is distinguishable from a trap
    /// whose code is never written"* — which is this value, stated instead of
    /// left as the absence it was being told apart from.
    Trap = 0,

    /// The machine could not spell the site and refused it.
    ///
    /// One, which is the number the tree already runs on: it is the value of
    /// `polytime-backend-jit`'s `REFUSAL`, so every image already compiled
    /// keeps the meaning it was compiled with.
    Unsupported = 1,

    /// A sum left the width the row writes.
    ///
    /// [`Fault::Overflow`]'s reason, seen from the guest's side.
    Overflow = 2,

    /// A division was asked for by zero.
    ///
    /// [`Fault::Zero`]'s reason, seen from the guest's side.
    Zero = 3,
}

impl Refusal {
    /// Answers the code the guest is shown for this reason.
    ///
    /// An exhaustive match and not a read of the `repr`, for
    /// [`crate::executable::Opcode::tag`]'s reason: a variant given a new
    /// number changes this and [`Refusal::from_code`] together, where a cast
    /// would keep answering the number from before the renumbering.
    #[inline]
    #[must_use]
    pub const fn code(self) -> u32 {
        match self {
            Self::Trap => 0,
            Self::Unsupported => 1,
            Self::Overflow => 2,
            Self::Zero => 3,
        }
    }

    /// Answers which reason one code names, or `None` for a code that names
    /// none.
    ///
    /// The absence is the point: a guest handed a number outside this set was
    /// stopped for a reason nothing in this format states, and a reader that
    /// mapped it to some default would be inventing the reason it reports.
    #[inline]
    #[must_use]
    pub const fn from_code(code: u32) -> Option<Self> {
        match code {
            0 => Some(Self::Trap),
            1 => Some(Self::Unsupported),
            2 => Some(Self::Overflow),
            3 => Some(Self::Zero),
            _ => None,
        }
    }
}

impl Fault {
    /// Answers the reason a guest is shown when this row refuses.
    ///
    /// The bridge from what a row states to what a guest reads, so no machine
    /// picks a number. A machine holding an opcode asks [`fault`] and then
    /// this; a machine refusing a site of its own reaches for
    /// [`Refusal::Unsupported`], which no row answers.
    #[inline]
    #[must_use]
    pub const fn refusal(self) -> Refusal {
        match self {
            Self::Always => Refusal::Trap,
            Self::Overflow => Refusal::Overflow,
            Self::Zero => Refusal::Zero,
        }
    }
}

/// Answers what one row refuses on, or `None` for a row that answers for
/// every operand it can be handed.
///
/// Eleven rows answer. Every other row of the registry writes a value
/// whatever it is given, which is what makes the absence here a statement a
/// consumer may act on rather than a gap it has to guard against.
///
/// The `_ => None` closes a match over five hundred and twenty-nine variants
/// that cannot be spelled out. What makes it a statement is the judge below:
/// it walks the whole tag space and holds each answer to the declarations the
/// registry already carries, so a row added into one of these families
/// without an answer here is named there.
#[inline]
#[must_use]
pub const fn fault(opcode: Opcode) -> Option<Fault> {
    Some(match opcode {
        Opcode::Trap => Fault::Always,

        Opcode::Xadd32UoverflowTrap | Opcode::Xadd64UoverflowTrap => {
            Fault::Overflow
        }

        Opcode::XDiv32S
        | Opcode::XDiv32U
        | Opcode::XDiv64S
        | Opcode::XDiv64U
        | Opcode::XRem32S
        | Opcode::XRem32U
        | Opcode::XRem64S
        | Opcode::XRem64U => Fault::Zero,

        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use super::*;
    use crate::{
        executable::OperandLayout,
        width::{Width, width},
    };

    /// Every opcode the registry names, in tag order.
    fn every_opcode() -> Vec<Opcode> {
        (0..=u16::MAX).filter_map(Opcode::from_tag).collect()
    }

    /// The rows that refuse are these eleven and no others.
    ///
    /// The count is the band. A row that grew an answer here without meaning
    /// to, and a family that gained a spelling nobody declared, are the same
    /// failure from two sides and both land on this line.
    #[test]
    fn eleven_rows_refuse_and_every_other_row_answers() {
        let refusing: Vec<Opcode> = every_opcode()
            .into_iter()
            .filter(|opcode| fault(*opcode).is_some())
            .collect();

        assert_eq!(
            refusing.len(),
            11,
            "the registry holds a number of refusing rows this module does \
             not expect: {refusing:?}",
        );
        for opcode in [Opcode::Xadd32, Opcode::Xmov, Opcode::Nop] {
            assert_eq!(
                fault(opcode),
                None,
                "{opcode:?} answers for every operand and states a refusal",
            );
        }
    }

    /// The row that always refuses is the row whose schema is its own site.
    ///
    /// Read off [`OperandLayout::Site`] and not off a name. That schema
    /// carries one row and exists because a refusal has to know the counter
    /// it sits at, so "the schema is `Site`" and "the row refuses for every
    /// input" are the same claim written twice — and this is where they are
    /// held to each other.
    #[test]
    fn the_row_that_always_refuses_is_the_one_that_names_its_site() {
        let always: Vec<Opcode> = every_opcode()
            .into_iter()
            .filter(|opcode| fault(*opcode) == Some(Fault::Always))
            .collect();
        let sited: Vec<Opcode> = every_opcode()
            .into_iter()
            .filter(|opcode| {
                matches!(opcode.operand_layout(), OperandLayout::Site)
            })
            .collect();

        assert_eq!(
            always, sited,
            "the rows that refuse for every input are not the rows whose \
             schema hands them their own counter",
        );
    }

    /// A row that refuses on arithmetic reads its operands at a stated width,
    /// and the two spellings of each are one low and one whole.
    ///
    /// The check that catches a family gaining a third spelling. Both
    /// refusing families are the registry's ordinary pair — a thirty-two-bit
    /// row and a sixty-four-bit one — and what the refusal means depends on
    /// that width in both cases: a carry out of the top bit for the overflow,
    /// and an empty divisor read at the row's width for the zero. A row that
    /// refuses and states no width would leave a consumer choosing one.
    #[test]
    fn every_arithmetic_refusal_states_the_width_it_refuses_at() {
        for expected in [Fault::Overflow, Fault::Zero] {
            let refusing: Vec<Opcode> = every_opcode()
                .into_iter()
                .filter(|opcode| fault(*opcode) == Some(expected))
                .collect();
            let low = refusing
                .iter()
                .filter(|opcode| width(**opcode) == Some(Width::Low))
                .count();
            let whole = refusing
                .iter()
                .filter(|opcode| width(**opcode) == Some(Width::Whole))
                .count();

            assert_eq!(
                low + whole,
                refusing.len(),
                "a row refusing on {expected:?} states no operand width",
            );
            assert_eq!(
                low, whole,
                "the rows refusing on {expected:?} are not one spelling per \
                 width",
            );
        }
    }

    /// A refusing row is decoded exactly as the row beside it that does not
    /// refuse.
    ///
    /// The sentence this module exists for. `Xadd32UoverflowTrap` carries
    /// `Xadd32`'s schema, `Xadd32`'s bank list and `Xadd32`'s immediate
    /// column, and reads its operands at `Xadd32`'s width — every declaration
    /// the registry makes about the two is the same one. A consumer reading
    /// any of them and calling the row a plain sum is reading correctly and
    /// answering wrongly, and this is the only declaration that parts them.
    ///
    /// Held as an assertion and not as prose, so a schema change that made
    /// the trapping rows decodable apart from the plain ones would say so
    /// here rather than leave this module standing for a reason that had
    /// gone.
    #[test]
    fn a_trapping_sum_is_declared_exactly_as_the_plain_sum_beside_it() {
        for (trapping, plain) in [
            (Opcode::Xadd32UoverflowTrap, Opcode::Xadd32),
            (Opcode::Xadd64UoverflowTrap, Opcode::Xadd64),
        ] {
            assert_eq!(
                trapping.operand_layout(),
                plain.operand_layout(),
                "{trapping:?} is decoded by a schema {plain:?} is not",
            );
            assert_eq!(trapping.banks(), plain.banks(), "{trapping:?}");
            assert_eq!(
                trapping.immediate(),
                plain.immediate(),
                "{trapping:?}",
            );
            assert_eq!(width(trapping), width(plain), "{trapping:?}");
            assert_eq!(trapping.access(), plain.access(), "{trapping:?}");

            assert_eq!(fault(trapping), Some(Fault::Overflow));
            assert_eq!(
                fault(plain),
                None,
                "{plain:?} refuses, so nothing parts it from {trapping:?}",
            );
        }
    }

    /// Every reason a guest is shown round-trips through its code.
    ///
    /// The pair of readings held against each other, and the absence held
    /// too: a code outside the set answers `None` rather than some nearest
    /// reason, because a guest handed such a number was stopped for something
    /// this format does not state and reporting a guess would be inventing
    /// it.
    ///
    /// The set is walked rather than listed. A reason added without a code,
    /// or two reasons given one code, fails here.
    #[test]
    fn every_reason_a_guest_is_shown_answers_to_its_own_code() {
        let reasons: Vec<Refusal> = (0..=u32::from(u8::MAX))
            .filter_map(Refusal::from_code)
            .collect();

        assert_eq!(
            reasons.len(),
            4,
            "the reasons a guest may be shown are not the set this module \
             states: {reasons:?}",
        );
        for reason in reasons {
            assert_eq!(
                Refusal::from_code(reason.code()),
                Some(reason),
                "{reason:?} does not answer to its own code",
            );
        }
        assert_eq!(
            Refusal::Unsupported.code(),
            1,
            "the code a machine writes for a site it cannot spell moved, so \
             every image already compiled now means something else",
        );
    }

    /// Every row that refuses names a reason, and no two rows disagree.
    ///
    /// The bridge from [`Fault`] to [`Refusal`] walked over the registry
    /// rather than over the three variants, so a row is what is checked and
    /// not a hand-written pairing. `Refusal::Unsupported` is reached by no
    /// row at all, which is the whole reason it is a separate name: a machine
    /// refusing a site it cannot spell is not a row refusing.
    #[test]
    fn every_refusing_row_names_a_reason_and_no_row_is_unsupported() {
        let mut walked = 0;
        for opcode in every_opcode() {
            let Some(fault) = fault(opcode) else {
                continue;
            };
            walked += 1;

            assert_ne!(
                fault.refusal(),
                Refusal::Unsupported,
                "{opcode:?} refuses as a site a machine cannot spell, which \
                 is not a thing a row can be",
            );
            assert_eq!(
                Refusal::from_code(fault.refusal().code()),
                Some(fault.refusal()),
                "{opcode:?} names a reason with no code",
            );
        }

        assert_eq!(walked, 11, "the refusing rows are not the eleven");
    }

    /// A row that touches memory states its refusals through its address
    /// family and never here.
    ///
    /// The boundary this module holds. Two hundred and six rows access memory
    /// and every one of them can refuse an address; saying so here would be a
    /// second table of [`crate::access::AddressFamily`], and the two would
    /// part the first time a family was added.
    #[test]
    fn no_accessing_row_states_a_refusal_here() {
        let both: Vec<Opcode> = every_opcode()
            .into_iter()
            .filter(|opcode| {
                opcode.access().is_some() && fault(*opcode).is_some()
            })
            .collect();

        assert!(
            both.is_empty(),
            "{} rows state a refusal here and another through their address \
             family: {both:?}",
            both.len(),
        );
    }
}
