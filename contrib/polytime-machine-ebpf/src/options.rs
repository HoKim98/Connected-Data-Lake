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

    /// Whether a byte swap is the one word that reverses on every kernel.
    ///
    /// `bswap` reverses the bytes it is handed whatever order the kernel
    /// reads numbers in, which is what PolyASM's `Bswap16`, `Bswap32` and
    /// `Bswap64` mean. It arrived in the fourth instruction set revision,
    /// so leaving this off spells the byte-order conversion that is a
    /// reversal on the target this machine writes for — `be` where that
    /// target reads numbers little-endian and `le` where it reads them
    /// big-endian — which every revision runs and which answers the same
    /// sixty-four bits.
    ///
    /// The choice is the same shape as [`Self::signed_division`]: which
    /// revision the kernel implements, answered by the caller because this
    /// crate cannot see it.
    #[arg(
        long = "machine-ebpf-byte-swap",
        env = "POLYTIME_MACHINE_EBPF_BYTE_SWAP",
        default_value_t = crate::consts::BYTE_SWAP,
        action = ::clap::ArgAction::Set
    )]
    pub byte_swap: bool,

    /// Whether a signed narrow load is the one word that widens it.
    ///
    /// `BPF_MEMSX` reads one, two or four bytes and fills the register above
    /// them with their own top bit, which is what a signed narrow load means.
    /// It arrived in the fourth instruction set revision, so leaving this off
    /// spells the same answer as the plain load and the shift pair that
    /// follows it, at three words instead of one, and a kernel of any
    /// revision runs it.
    ///
    /// The choice is the same shape as [`Self::signed_division`]: which
    /// revision the thing underneath implements, answered by the caller
    /// because this crate cannot see it. It changes no answer, only how many
    /// words the answer takes.
    #[arg(
        long = "machine-ebpf-sign-extending-loads",
        env = "POLYTIME_MACHINE_EBPF_SIGN_EXTENDING_LOADS",
        default_value_t = crate::consts::SIGN_EXTENDING_LOADS,
        action = ::clap::ArgAction::Set
    )]
    pub sign_extending_loads: bool,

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

    /// Whether a comparison is materialised as a branch-and-move run.
    ///
    /// eBPF has no instruction that writes a comparison into a register: a
    /// compare is only ever a branch. A PolyASM `Xeq64` and its kin therefore
    /// become a conditional branch between moves of zero and one. Turning this
    /// off refuses those directives instead, which is what a caller wanting to
    /// see exactly which of them a body contains asks for.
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
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "ebpf_machine_from_env",
        level = tracing::Level::INFO,
        skip(),
    ))]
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
            byte_swap: crate::consts::BYTE_SWAP,
            sign_extending_loads: crate::consts::SIGN_EXTENDING_LOADS,
            signed_division: crate::consts::SIGNED_DIVISION,
            stack_bytes: crate::consts::MAX_STACK_BYTES,
            synthesise_compares: false,
        }
    }
}
