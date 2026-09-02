//! Every spelling choice this machine lets a caller make.
//!
//! A directive names what is to happen, never how it is written down, so
//! every place PolyASM offers more than one instruction for the same
//! directive is a choice this machine makes rather than one the backend
//! makes. Those choices are fields here, so a caller reads the policy off the
//! machine it built rather than off whichever spelling was compiled in.

/// The policy one emission is asked for.
#[derive(Copy, Clone, Debug, ::clap::Args)]
pub struct PulleyMachineOptions {
    /// Whether a constant is written in the narrowest instruction that holds
    /// it.
    ///
    /// PolyASM spells the same value five ways, and the four narrow ones sign
    /// extend. Turning this off writes every constant wide, which is what a
    /// caller comparing two emissions of one body wants.
    #[arg(
        long = "polytime-pulley-narrow-constants",
        env = "POLYTIME_PULLEY_NARROW_CONSTANTS",
        default_value = "true",
        action = ::clap::ArgAction::Set
    )]
    pub narrow_constants: bool,

    /// Whether a reservation of nothing is written at all.
    ///
    /// A frame that reserves no slack still opens and closes, because the
    /// frame pointer is what a body reads to find its caller; but the
    /// `StackAlloc32` and `StackFree32` that would move the stack by zero
    /// bytes are two fetches with no effect. Turning this off writes them, so
    /// a caller comparing two emissions sees the pair the directive names
    /// rather than the pair that survives.
    #[arg(
        long = "polytime-pulley-elide-empty-reservations",
        env = "POLYTIME_PULLEY_ELIDE_EMPTY_RESERVATIONS",
        default_value = "true",
        action = ::clap::ArgAction::Set
    )]
    pub elide_empty_reservations: bool,

    /// Whether a constant of zero or one is written as its own instruction.
    ///
    /// `Xzero` and `Xone` carry no immediate at all, so the two commonest
    /// constants cost a register operand and nothing else.
    #[arg(
        long = "polytime-pulley-special-constants",
        env = "POLYTIME_PULLEY_SPECIAL_CONSTANTS",
        default_value = "true",
        action = ::clap::ArgAction::Set
    )]
    pub special_constants: bool,
}

impl Default for PulleyMachineOptions {
    #[inline]
    fn default() -> Self {
        Self {
            elide_empty_reservations: true,
            narrow_constants: true,
            special_constants: true,
        }
    }
}

impl PulleyMachineOptions {
    /// The policy that takes no spelling choice it does not have to.
    ///
    /// Every constant is written wide and every reservation is written even
    /// where it moves nothing, so what comes out is the longest spelling of
    /// the same body and a caller comparing against it sees exactly what each
    /// choice removed.
    #[inline]
    pub const fn plain() -> Self {
        Self {
            elide_empty_reservations: false,
            narrow_constants: false,
            special_constants: false,
        }
    }
}
