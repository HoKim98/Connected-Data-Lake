//! Which rows stop the guest instead of answering, and on what.
//!
//! Almost every row of the registry writes a value for every input it is
//! given. Eleven rows have inputs with an absent answer, and on those inputs
//! they stop the guest. **That is a property of the instruction**, so it is
//! declared beside the registry, and every stage that needs it reads it here.
//!
//! `Xadd32UoverflowTrap` and `Xadd64UoverflowTrap` carry `PackedRegisters`
//! and three integer slots, which is `Xadd32`'s own declaration, and they stop
//! where `Xadd32` answers. So the schema of
//! [`crate::executable::Opcode::operand_layout`] and [`crate::bank::banks`]
//! states every shape a lowering reads, and this module states the one fact
//! the shape leaves open: which rows stop.
//!
//! # Neighbouring answers
//!
//! **A guarded or zero-based access stops on an address outside the memory
//! it is held to.** That is [`crate::access::AddressFamily`]'s answer, and
//! this module covers rows whose *operands* have an absent answer.
//!
//! **An indirect transfer reaches zero steps at times.** Which rows transfer is
//! [`crate::transfer`]'s answer, and whether a particular target resolves is
//! a property of the image.
//!
//! So a row answers here when the arithmetic it names has an absent result for
//! some operand it is handed, or when stopping is the whole of what it does.

use crate::executable::Opcode;

/// What one row stops on.
///
/// A closed name instead of a `bool`, because a consumer does different work
/// for each: a row that always stops is written as a stop alone, a
/// row that stops on overflow needs the check written around the sum it
/// otherwise computes, and a row that stops on a zero divisor needs it
/// written around the divisor before the division runs at all. Each consumer
/// reads which one from this name alone.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Fault {
    /// The row stops at the place it is written, for every input.
    ///
    /// It computes zero values and checks zero conditions: the stop *is* the
    /// instruction. `Trap` is the row, and [`crate::signature`] hands it the
    /// counter it sits at so the stop names its own site.
    Always,

    /// The row stops when the sum leaves the width it writes.
    ///
    /// The operands are unsigned and the check is on the carry out of the top
    /// bit, which is [`crate::width::width`]'s answer for the row: the
    /// thirty-two-bit spelling stops on a carry out of bit thirty-one and the
    /// sixty-four-bit spelling on a carry out of bit sixty-three.
    Overflow,

    /// The row stops when the value it divides by is zero.
    ///
    /// [`crate::width::Width::divisor`] is the reading of that operand, and
    /// it answers absence for the divisor this stops on — read at the row's
    /// own width, so a sixty-four-bit register whose low word is empty is a
    /// zero divisor to the thirty-two-bit spelling and a good one to the
    /// sixty-four-bit spelling.
    Zero,
}

/// Why a guest was stopped, as the guest is shown it.
///
/// **One number for every machine.** A machine that stops a guest writes a
/// trap and hands the guest a code for the reason, and every machine takes
/// that code from this enum, so a guest reading a trap code reads the same
/// meaning whichever machine compiled it.
///
/// # Beside [`Fault`]
///
/// [`Fault`] says what a **row** stops on and answers for eleven rows. This
/// says why the **guest** stopped, which is a wider set: a machine that has
/// zero spellings for a site stops there too, with zero rows stopping.
///
/// [`Fault::reason`] is the bridge, so a machine holding a row's fault takes
/// its code from the row, and a machine stopping at a site of its own has
/// one name to reach for.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u32)]
pub enum Reason {
    /// The guest ran a row whose whole meaning is to stop.
    ///
    /// Zero, because a trap the guest wrote itself is the reason a trap code
    /// is read at all.
    Trap = 0,

    /// The machine has zero spellings for the site and stopped there.
    ///
    /// One, the value every compiled image carries for this reason.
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

impl Reason {
    /// Answers the code the guest is shown for this reason.
    ///
    /// An exhaustive match instead of a read of the `repr`, for
    /// [`crate::executable::Opcode::tag`]'s reason: a variant given a new
    /// number changes this and [`Reason::from_code`] together.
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

    /// Answers which reason one code names, or `None` for a code outside the
    /// reasons.
    ///
    /// The absence is the point: a guest handed a number outside this set was
    /// stopped for a reason this format leaves unstated, and a reader reports
    /// exactly that.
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
    /// Answers the reason a guest is shown when this row stops.
    ///
    /// The bridge from what a row states to what a guest reads, so every
    /// machine takes the number from here. A machine holding an opcode asks
    /// [`fault`] and then this; a machine stopping at a site of its own
    /// reaches for [`Reason::Unsupported`], which every row leaves unanswered.
    #[inline]
    #[must_use]
    pub const fn reason(self) -> Reason {
        match self {
            Self::Always => Reason::Trap,
            Self::Overflow => Reason::Overflow,
            Self::Zero => Reason::Zero,
        }
    }
}

/// Answers what one row stops on, or `None` for a row that answers for every
/// operand it is handed.
///
/// Eleven rows answer. Every other row of the registry writes a value
/// whatever it is given, which makes the absence here a statement a consumer
/// acts on directly.
///
/// The `_ => None` closes a match over the rest of the registry.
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
