//! Every choice this machine lets a caller make.
//!
//! Every field here is a number the kernel verifier would have fixed and a
//! userspace run does not have to. That is the whole of the difference
//! between the two machines that share this instruction set, and it is
//! deliberately gathered in one struct so a caller can see what it is buying
//! by running in its own process rather than in the kernel.

use ::clap::Parser;
use ::std::string::String;

/// The policy one userspace BPF machine is built with.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Parser)]
#[command(next_help_heading = "Polytime userspace BPF machine")]
pub struct UbpfMachineOptions {
    /// Whether a byte swap is the one word that reverses on every runtime.
    ///
    /// On here and off for the kernel machine, for the reason
    /// [`Self::signed_division`] is: the question is which instruction set
    /// revision the runtime implements, and this runtime is [`crate::run`],
    /// which reads `bswap`.
    ///
    /// Turning it off spells the byte-order conversion that reverses on this
    /// host instead, which answers the same number here and a different one
    /// on a host that reads numbers the other way round. That is what makes
    /// it unlike [`Self::sign_extending_loads`], whose two spellings are one
    /// answer at two lengths.
    #[arg(
        long = "machine-ubpf-byte-swap",
        env = "POLYTIME_MACHINE_UBPF_BYTE_SWAP",
        default_value_t = crate::consts::BYTE_SWAP,
        action = ::clap::ArgAction::Set
    )]
    pub byte_swap: bool,

    /// How many bytes of frame one record reserves.
    ///
    /// The kernel's frame is five hundred and twelve bytes because the
    /// verifier says so, not because the instruction set does. A run in this
    /// process reserves what a caller asks for, which is what lets a body the
    /// kernel would refuse be placed here instead.
    #[arg(
        long = "machine-ubpf-frame-bytes",
        env = "POLYTIME_MACHINE_UBPF_FRAME_BYTES",
        default_value_t = crate::consts::FRAME_BYTES
    )]
    pub frame_bytes: u32,

    /// Whether a signed narrow load is the one word that widens it.
    ///
    /// On here and off for the kernel machine, for the reason
    /// [`Self::signed_division`] is: the question is which instruction set
    /// revision the runtime implements, and this runtime is
    /// [`crate::run`], which reads `BPF_MEMSX`.
    ///
    /// Turning it off spells the same load as three words rather than one and
    /// answers the same number, so it is the one option here whose effect a
    /// run cannot observe except by counting.
    #[arg(
        long = "machine-ubpf-sign-extending-loads",
        env = "POLYTIME_MACHINE_UBPF_SIGN_EXTENDING_LOADS",
        default_value_t = crate::consts::SIGN_EXTENDING_LOADS,
        action = ::clap::ArgAction::Set
    )]
    pub sign_extending_loads: bool,

    /// Whether a signed divide or remainder can be spelled.
    ///
    /// It is on here and off for the kernel machine, because the choice is
    /// about which instruction set revision the runtime implements and this
    /// runtime is the one in this crate. That makes it the one honest place
    /// where the two machines answer differently about the same instruction.
    #[arg(
        long = "machine-ubpf-signed-division",
        env = "POLYTIME_MACHINE_UBPF_SIGNED_DIVISION",
        default_value_t = crate::consts::SIGNED_DIVISION,
        action = ::clap::ArgAction::Set
    )]
    pub signed_division: bool,
}

impl Default for UbpfMachineOptions {
    /// Answers what the environment says, which is what the command line
    /// would have answered had it been given nothing.
    #[inline]
    fn default() -> Self {
        Self::from_env()
    }
}

impl UbpfMachineOptions {
    /// Reads every option from the environment alone.
    #[inline]
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "ubpf_machine_from_env",
        level = tracing::Level::INFO,
        skip(),
    ))]
    pub fn from_env() -> Self {
        Self::parse_from([env!("CARGO_PKG_NAME")])
    }

    /// The policy that holds a userspace run to what the kernel would allow.
    ///
    /// Every number is the kernel's, so a body that this answers `Ok` for is
    /// a body kernel eBPF would also take. It exists so that the difference
    /// between the two machines can be measured:
    /// emit a record under this and under [`Self::default`] and what changed
    /// is exactly what the verifier costs.
    #[inline]
    pub const fn as_the_kernel_would() -> Self {
        Self {
            byte_swap: ::polytime_machine_ebpf::consts::BYTE_SWAP,
            frame_bytes: ::polytime_machine_ebpf::MAX_STACK_BYTES,
            sign_extending_loads:
                ::polytime_machine_ebpf::consts::SIGN_EXTENDING_LOADS,
            signed_division: ::polytime_machine_ebpf::consts::SIGNED_DIVISION,
        }
    }

    /// Answers the emission policy these choices ask the shared emitter for.
    ///
    /// This is the seam the whole crate turns on. The instruction set is one
    /// crate's, so emission is one crate's too, and what this machine does is
    /// hand that emitter a different set of numbers. Nothing else about the
    /// lowering differs.
    #[inline]
    pub const fn emission(&self) -> ::polytime_machine_ebpf::BpfMachineOptions {
        ::polytime_machine_ebpf::BpfMachineOptions {
            byte_swap: self.byte_swap,
            sign_extending_loads: self.sign_extending_loads,
            signed_division: self.signed_division,
            stack_bytes: self.frame_bytes,
            synthesise_compares: true,
        }
    }
}
