//! Every choice this machine lets a caller make.
//!
//! eBPF is the target whose limits are not all in its instruction set: the
//! kernel verifier caps how many instructions a program may hold and how
//! large a stack frame can be, and neither cap has a field in
//! [`::polytime_core::capability::Capabilities`]. They are stated here so a
//! caller sets them explicitly and a refusal names a number the caller chose,
//! rather than one compiled in.

use ::clap::Parser;
use ::std::string::String;

/// The policy one eBPF emission is asked for.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Parser)]
#[command(next_help_heading = "Polytime eBPF machine")]
pub struct BpfMachineOptions {
    /// How many instructions one program may hold before it is refused.
    ///
    /// The kernel verifier walks every reachable path and gives up at a
    /// complexity budget; one million instructions is the ceiling it enforces
    /// on a privileged program. A machine that emitted past it would produce
    /// a program the loader rejects, so it is refused here where the refusal
    /// can say which record overran. That is why the default is a number and
    /// not an absence: the kernel enforces it whether or not anyone states
    /// it, so the number is the answer.
    ///
    /// It is still an [`Option`] because this policy is what
    /// `polytime-machine-ubpf` hands the shared emitter, and a userspace run
    /// has no verifier and therefore no ceiling at all. `None` is that run.
    /// It stood as a plain `u32` and the userspace machine filled the absence
    /// with `u32::MAX`, which is a ceiling nothing reaches written where no
    /// ceiling is meant.
    #[arg(
        long = "machine-ebpf-instruction-limit",
        env = "POLYTIME_MACHINE_EBPF_INSTRUCTION_LIMIT",
        default_value = crate::consts::INSTRUCTION_LIMIT_TEXT,
    )]
    pub instruction_limit: Option<u32>,

    /// Whether a signed divide or remainder can be spelled at all.
    ///
    /// Base eBPF has only an unsigned divide, so a signed one has to be
    /// synthesised or refused. Leaving this off is what makes
    /// [`::polytime_core::capability::Instructions::integer_divide`] answer
    /// `false`, which is the honest answer for a machine that cannot spell
    /// every divide PolyASM names.
    #[arg(
        long = "machine-ebpf-signed-division",
        env = "POLYTIME_MACHINE_EBPF_SIGNED_DIVISION",
        default_value_t = crate::consts::SIGNED_DIVISION,
        action = ::clap::ArgAction::Set
    )]
    pub signed_division: bool,

    /// How many bytes of stack frame a record may reserve.
    ///
    /// The verifier fixes this at five hundred and twelve and gives a program
    /// no other memory it may address freely, so a reservation past it is
    /// refused rather than emitted.
    #[arg(
        long = "machine-ebpf-stack-bytes",
        env = "POLYTIME_MACHINE_EBPF_STACK_BYTES",
        default_value_t = crate::consts::MAX_STACK_BYTES
    )]
    pub stack_bytes: u32,

    /// Whether a comparison is materialised as a three-instruction run.
    ///
    /// eBPF has no instruction that writes a comparison into a register: a
    /// compare is only ever a branch. A PolyASM `Xeq64` and its kin therefore
    /// become a move of one, a conditional skip and a move of zero. Turning
    /// this off refuses those directives instead, which is what a caller
    /// wanting to see exactly which of them a body contains asks for.
    #[arg(
        long = "machine-ebpf-synthesise-compares",
        env = "POLYTIME_MACHINE_EBPF_SYNTHESISE_COMPARES",
        default_value_t = crate::consts::SYNTHESISE_COMPARES,
        action = ::clap::ArgAction::Set
    )]
    pub synthesise_compares: bool,
}

impl Default for BpfMachineOptions {
    /// Answers what the environment says, which is what the command line
    /// would have answered had it been given nothing.
    #[inline]
    fn default() -> Self {
        Self::from_env()
    }
}

impl BpfMachineOptions {
    /// Reads every option from the environment alone.
    #[inline]
    #[::tracing::instrument(
        name = "ebpf_machine_from_env",
        level = tracing::Level::INFO,
        skip(),
    )]
    pub fn from_env() -> Self {
        Self::parse_from([env!("CARGO_PKG_NAME")])
    }

    /// The policy that spells only what eBPF has an instruction for.
    ///
    /// Nothing is synthesised and no divide is claimed, so what comes out is
    /// exactly the directives eBPF answers one-for-one and a refusal for
    /// every other.
    #[inline]
    pub const fn literal() -> Self {
        Self {
            instruction_limit: Some(crate::consts::INSTRUCTION_LIMIT),
            signed_division: crate::consts::SIGNED_DIVISION,
            stack_bytes: crate::consts::MAX_STACK_BYTES,
            synthesise_compares: false,
        }
    }
}
