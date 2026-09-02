//! Which plugin a guard is.
//!
//! A guard names itself so a refusal can say which one refused, and a machine
//! names the plugins its emission stands on so a chain missing one is refused
//! where it is assembled. Both questions take the same answer, and it lives
//! here because `polyasm-format` is where the names this bytecode's tooling
//! agrees on are declared.
//!
//! It is an enum and never a string. A string lets a machine ask for a plugin
//! spelled a way no plugin answers to, and the mistake surfaces as "nothing
//! is proven" at run time, where a name the compiler rejects belongs.

/// A guard, by the role it fills.
///
/// One variant per role and none per crate, because a machine requires a
/// question answered and stays indifferent to which code answers it. Two
/// implementations of bounds checking are the same requirement.
///
/// `#[repr(u8)]` because a role travels beside bytecode, and the three
/// conversions come from `num_enum` rather than from a `match` written here:
/// [`Into`] leaves the enum, [`TryFrom`] enters it and answers the byte that
/// names no role, and `unsafe_from_unchecked` enters it where the caller
/// already proved the byte came from this type. A `match` written by hand
/// beside the numbers is a second answer that drifts from the first.
#[derive(
    Copy,
    Clone,
    Debug,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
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

    /// Spends a budget as a body retires its steps and refuses it when the
    /// budget is gone.
    Fuel,

    /// Establishes that every loop in a body ends.
    Loops,

    /// The identity: the link a chain has when it is assembled from nothing.
    ///
    /// Named, so a chain that prints its links shows the
    /// identity instead of showing a gap, and so a name stays total.
    Noop,
}

impl Role {
    /// Answers this role as the word a refusal prints.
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
        }
    }
}

impl ::core::fmt::Display for Role {
    /// Prints the word a refusal names, so a message reads the same whether it
    /// took this role or the string it answers.
    #[inline]
    fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
        f.write_str(self.as_str())
    }
}
