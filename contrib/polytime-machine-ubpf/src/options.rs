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
    /// Whether a body's loops must be shown to end before it is admitted.
    ///
    /// Off. There is no verifier above this machine, so nothing has to be
    /// proved before a body runs and a loop that never ends is stopped by
    /// [`Self::step_limit`] instead. Naming it on is what
    /// [`Self::as_the_kernel_would`] does, and with this field stated the
    /// difference between the two machines that share this instruction set is
    /// carried entirely by
    /// [`::polytime_core::capability::Capabilities`] -- nothing downstream
    /// branches on which machine it is looking at.
    #[arg(
        long = "machine-ubpf-bounded-loops",
        env = "POLYTIME_MACHINE_UBPF_BOUNDED_LOOPS",
        default_value_t = crate::consts::BOUNDED_LOOPS,
        action = ::clap::ArgAction::Set
    )]
    pub bounded_loops: bool,

    /// How deep a run may call before it is given up on.
    ///
    /// The kernel refuses a program that could reach past eight frames. A
    /// userspace run has no such proof to satisfy, so this is a runaway guard
    /// rather than a limit on what may be written, and a caller that knows
    /// its recursion may raise it.
    #[arg(
        long = "machine-ubpf-call-depth-limit",
        env = "POLYTIME_MACHINE_UBPF_CALL_DEPTH_LIMIT",
        default_value_t = crate::consts::CALL_DEPTH_LIMIT
    )]
    pub call_depth_limit: u32,

    /// How many instructions one program may hold, where a caller caps it.
    ///
    /// Absent by default, and absent is not "a ceiling nothing reaches": it is
    /// this machine stating no ceiling at all, which is the honest answer when
    /// there is no verifier to have a complexity budget. It is an `Option` for
    /// that reason and because
    /// [`::polytime_core::capability::Capabilities::instruction_limit`] is
    /// one, so the two claims stay distinguishable all the way to a placement.
    #[arg(
        long = "machine-ubpf-instruction-limit",
        env = "POLYTIME_MACHINE_UBPF_INSTRUCTION_LIMIT"
    )]
    pub instruction_limit: Option<u32>,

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

    /// Whether a signed divide or remainder may be spelled.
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

    /// How many steps one run may retire before it is given up on.
    ///
    /// Nothing proves a userspace program ends, so a run that does not is
    /// stopped here. This bounds a run and never an emission: a program may
    /// hold as many instructions as it likes.
    #[arg(
        long = "machine-ubpf-step-limit",
        env = "POLYTIME_MACHINE_UBPF_STEP_LIMIT",
        default_value_t = crate::consts::STEP_LIMIT
    )]
    pub step_limit: u64,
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
    /// between the two machines can be measured rather than argued about:
    /// emit a record under this and under [`Self::default`] and what changed
    /// is exactly what the verifier costs.
    #[inline]
    pub const fn as_the_kernel_would() -> Self {
        Self {
            bounded_loops: ::polytime_machine_ebpf::consts::BOUNDED_LOOPS,
            call_depth_limit: ::polytime_machine_ebpf::CALL_DEPTH_LIMIT,
            frame_bytes: ::polytime_machine_ebpf::MAX_STACK_BYTES,
            instruction_limit: Some(
                ::polytime_machine_ebpf::consts::INSTRUCTION_LIMIT,
            ),
            signed_division: false,
            step_limit: crate::consts::STEP_LIMIT,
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
            instruction_limit: match self.instruction_limit {
                Some(limit) => limit,
                None => u32::MAX,
            },
            signed_division: self.signed_division,
            stack_bytes: self.frame_bytes,
            synthesise_compares: true,
        }
    }
}
