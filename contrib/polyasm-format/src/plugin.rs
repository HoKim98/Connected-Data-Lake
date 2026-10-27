//! Which plugin a guard is.
//!
//! A guard names itself so a stop says which guard stopped, and a machine
//! names the plugins its emission stands on so a chain missing one stops
//! where it is assembled. Both questions take the same answer, and it lives
//! here because `polyasm-format` is where the names this bytecode's tooling
//! agrees on are declared.
//!
//! It is an enum rather than a string, so every plugin a machine asks for is a
//! name the compiler checks.

/// A guard, by the role it fills.
///
/// One variant per role and zero per crate, because a machine requires a
/// question answered and stays indifferent to which code answers it. Two
/// implementations of bounds checking are the same requirement.
///
/// `#[repr(u8)]` because a role travels beside bytecode, and the three
/// conversions come from `num_enum` rather than from a `match` written here:
/// [`Into`] leaves the enum, [`TryFrom`] enters it and answers the byte that
/// lies outside the roles, and `unsafe_from_unchecked` enters it where the
/// caller proves the byte comes from this type. A `match` written by hand
/// beside the numbers is a second answer that drifts from the first.
#[derive(
    Copy,
    Clone,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    ::num_enum::IntoPrimitive,
    ::num_enum::TryFromPrimitive,
    ::num_enum::UnsafeFromPrimitive,
)]
#[repr(u8)]
pub enum Role {
    /// Establishes that every access a body makes lands inside a window the
    /// body is lent.
    Bounds,

    /// Counts what a body would cost, in the currency the machine that asked
    /// for it declares.
    Cost,

    /// Spends a budget as a body retires its steps and stops it when the
    /// budget is gone.
    Fuel,

    /// Establishes that every loop in a body ends.
    Loops,

    /// The identity: the link a chain has when it is assembled from zero links.
    ///
    /// Named, so a chain that prints its links shows the
    /// identity instead of showing a gap, and so a name stays total.
    Noop,

    /// Establishes the declared signal relations of a body.
    Signal,
}

impl Role {
    /// Answers this role as the word a stop prints.
    ///
    /// Lowercase and one word, matching how each plugin crate is named after
    /// the role it fills.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bounds => "bounds",
            Self::Cost => "cost",
            Self::Fuel => "fuel",
            Self::Loops => "loops",
            Self::Noop => "noop",
            Self::Signal => "signal",
        }
    }
}

impl ::core::fmt::Display for Role {
    /// Prints the word a stop names, so a message reads the same whether it
    /// took this role or the string it answers.
    #[inline]
    fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
        f.write_str(self.as_str())
    }
}
