//! Every choice this machine lets a caller make.
//!
//! Two kinds of decision live here and nothing else does. A directive names
//! what is to happen and never how it is written down, so every place PolyASM
//! offers more than one instruction for the same directive is a choice this
//! machine makes rather than one the backend makes. And a container has a
//! shape the instructions in it do not decide -- what a run enters, how much
//! memory it declares, how each record is laid out.
//!
//! They are one struct because they are one machine's policy. The emitting
//! half is built from it and the container half reads it back off the machine
//! that was built, so the two cannot be handed different answers to the same
//! question.
//!
//! What a body may assume about an address is deliberately not here. That is
//! the machine's answer, carried in
//! [`::polytime_core::capability::Capabilities`], and an option here that
//! disagreed with it would be a second opinion about the same target.
//!
//! The one framing figure the specification leaves to a producer -- how far
//! into an instruction's advance its operands sit -- is not here either. The
//! emitter reads it off the width of a wire tag, so an option that disagreed
//! with it would produce a body whose program counters and whose branch
//! distances were measured against different pitches. It is
//! [`crate::consts::OPERAND_OFFSET`].
//!
//! Nothing here is a name or a path: a machine may not allocate, so every
//! option is a number or a flag and the few names the format needs are
//! synthesised from ordinals.

use ::clap::Parser;
use ::std::string::String;

use crate::consts::{ENTRY_RECORD, MEMORY_PAGES, RECORD_ALIGNMENT};

/// The policy one PolyASM emission is written under.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Parser)]
#[command(next_help_heading = "Polytime PolyASM machine")]
pub struct PolyasmMachineOptions {
    /// Whether a reservation of nothing is written at all.
    ///
    /// A frame that reserves no slack still opens and closes, because the
    /// frame pointer is what a body reads to find its caller; but the
    /// `StackAlloc32` and `StackFree32` that would move the stack by zero
    /// bytes are two fetches with no effect. Turning this off writes them, so
    /// a caller comparing two emissions sees the pair the directive names
    /// rather than the pair that survives.
    #[arg(
        long = "machine-polyasm-elide-empty-reservations",
        env = "POLYTIME_MACHINE_POLYASM_ELIDE_EMPTY_RESERVATIONS",
        default_value = "true",
        action = ::clap::ArgAction::Set
    )]
    pub elide_empty_reservations: bool,

    /// The record a run of the emitted container begins at.
    ///
    /// The container header carries it and the linker checks it against the
    /// executable section, so the two are written from this one figure rather
    /// than from two that could disagree.
    #[arg(
        long = "machine-polyasm-entry",
        env = "POLYTIME_MACHINE_POLYASM_ENTRY",
        default_value_t = ENTRY_RECORD
    )]
    pub entry: u32,

    /// Guest memory pages the emitted container declares.
    #[arg(
        long = "machine-polyasm-memory-pages",
        env = "POLYTIME_MACHINE_POLYASM_MEMORY_PAGES",
        default_value_t = MEMORY_PAGES
    )]
    pub memory_pages: u32,

    /// Whether a constant is written in the narrowest instruction that holds
    /// it.
    ///
    /// PolyASM spells the same value five ways, and the four narrow ones sign
    /// extend. Turning this off writes every constant wide, which is what a
    /// caller comparing two emissions of one body wants.
    #[arg(
        long = "machine-polyasm-narrow-constants",
        env = "POLYTIME_MACHINE_POLYASM_NARROW_CONSTANTS",
        default_value = "true",
        action = ::clap::ArgAction::Set
    )]
    pub narrow_constants: bool,

    /// Byte alignment every emitted record is given.
    #[arg(
        long = "machine-polyasm-record-align",
        env = "POLYTIME_MACHINE_POLYASM_RECORD_ALIGN",
        default_value_t = RECORD_ALIGNMENT
    )]
    pub record_align: u32,

    /// Whether a constant of zero or one is written as its own instruction.
    ///
    /// `Xzero` and `Xone` carry no immediate at all, so the two commonest
    /// constants cost a register operand and nothing else.
    #[arg(
        long = "machine-polyasm-special-constants",
        env = "POLYTIME_MACHINE_POLYASM_SPECIAL_CONSTANTS",
        default_value = "true",
        action = ::clap::ArgAction::Set
    )]
    pub special_constants: bool,
}

impl Default for PolyasmMachineOptions {
    /// Answers what the environment says, which is what the command line
    /// would have answered had it been given nothing.
    #[inline]
    fn default() -> Self {
        Self::from_env()
    }
}

impl PolyasmMachineOptions {
    /// Reads every option from the environment alone.
    #[inline]
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "polyasm_machine_from_env",
        level = tracing::Level::INFO,
        skip(),
    ))]
    pub fn from_env() -> Self {
        Self::parse_from([env!("CARGO_PKG_NAME")])
    }

    /// The policy every constant in this crate spells.
    ///
    /// A `const` twin of [`Default`], because a machine is built in a `const
    /// fn` and reading the environment is not one. A test or a caller that
    /// wants the compiled-in answer rather than the deployed one names this.
    #[inline]
    pub const fn fixed() -> Self {
        Self {
            elide_empty_reservations: true,
            entry: ENTRY_RECORD,
            memory_pages: MEMORY_PAGES,
            narrow_constants: true,
            record_align: RECORD_ALIGNMENT,
            special_constants: true,
        }
    }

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
            ..Self::fixed()
        }
    }
}
