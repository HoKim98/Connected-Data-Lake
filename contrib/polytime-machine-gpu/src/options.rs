//! Every choice this machine lets a caller make.
//!
//! Three of these fields are the ones PolyASM cannot carry. A record says
//! what one thread does; how many threads take it, whether they agree at a
//! branch, and how far an atomic's ordering has to reach are decisions
//! nothing upstream of a machine has anywhere to put. They are options here
//! so that the decision is visible and a caller owns it, rather than being
//! compiled in and pretended to be a property of the program.

use ::alloc::string::String;
#[cfg(feature = "clap")]
use ::clap::Parser;

/// The policy one PTX emission is asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "clap", derive(Parser))]
#[cfg_attr(
    feature = "clap",
    command(next_help_heading = "Polytime GPU machine")
)]
pub struct GpuMachineOptions {
    /// Whether a branch is written as if the lanes of a warp may disagree.
    ///
    /// A transfer every lane agrees on is `bra.uni` and costs one instruction;
    /// one they may disagree on is `bra` and costs a reconvergence. Nothing in
    /// a PolyASM step says which it is (a step is written for one thread and
    /// says nothing about the others), so a machine must assume the expensive
    /// one. Turning this off writes the uniform form, which is correct only
    /// where a caller has proved it, and that it must be a caller's claim is
    /// the finding rather than the inconvenience.
    #[cfg_attr(feature = "clap", arg(
        long = "machine-gpu-divergent-branches",
        env = "POLYTIME_MACHINE_GPU_DIVERGENT_BRANCHES",
        default_value_t = crate::consts::DIVERGENT_BRANCHES,
        action = ::clap::ArgAction::Set
    ))]
    pub divergent_branches: bool,

    /// How many bytes of per-thread frame one body reserves.
    ///
    /// A `.local` array is per-thread, so this is spent once for every
    /// resident thread rather than once for the launch. A body that reserves
    /// more than this is refused here, where the refusal can say the number.
    #[cfg_attr(feature = "clap", arg(
        long = "machine-gpu-frame-bytes",
        env = "POLYTIME_MACHINE_GPU_FRAME_BYTES",
        default_value_t = crate::consts::FRAME_BYTES
    ))]
    pub frame_bytes: u32,

    /// The name every emitted body and the entry that reaches them carries.
    #[cfg_attr(feature = "clap", arg(
        long = "machine-gpu-module-prefix",
        env = "POLYTIME_MACHINE_GPU_MODULE_PREFIX",
        default_value = crate::consts::MODULE_PREFIX
    ))]
    pub module_prefix: String,

    /// How far an atomic step's ordering reaches.
    ///
    /// PTX names a scope on every atomic and every fence (`cta`, `gpu` or
    /// `sys`), and the difference between them is most of what an atomic
    /// costs. [`::polytime_core::capability::Ordering`] says whether
    /// fences are needed and never how far they must reach, and a PolyASM
    /// atomic carries no scope either, so this is a caller's answer to a
    /// question the program never asked.
    #[cfg_attr(feature = "clap", arg(
        long = "machine-gpu-scope",
        env = "POLYTIME_MACHINE_GPU_SCOPE",
        default_value = crate::consts::SCOPE
    ))]
    pub scope: String,

    /// The architecture the emitted image names.
    #[cfg_attr(feature = "clap", arg(
        long = "machine-gpu-target",
        env = "POLYTIME_MACHINE_GPU_TARGET",
        default_value = crate::consts::TARGET
    ))]
    pub target: String,

    /// How many threads one launched block holds.
    ///
    /// It reaches the emitted PTX as a `.maxntid` directive, which is what
    /// lets the assembler budget registers. It comes from here because it
    /// comes from nowhere else: a record does not carry it.
    #[cfg_attr(feature = "clap", arg(
        long = "machine-gpu-threads",
        env = "POLYTIME_MACHINE_GPU_THREADS",
        default_value_t = crate::consts::THREADS
    ))]
    pub threads: u32,
}

impl Default for GpuMachineOptions {
    /// Uses the deterministic policy defined by this architecture.
    #[inline]
    fn default() -> Self {
        Self {
            divergent_branches: crate::consts::DIVERGENT_BRANCHES,
            frame_bytes: crate::consts::FRAME_BYTES,
            module_prefix: crate::consts::MODULE_PREFIX.into(),
            scope: crate::consts::SCOPE.into(),
            target: crate::consts::TARGET.into(),
            threads: crate::consts::THREADS,
        }
    }
}

impl GpuMachineOptions {
    /// Reads every option from the environment alone.
    #[cfg(feature = "clap")]
    #[inline]
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "gpu_machine_from_env",
        level = tracing::Level::INFO,
        skip(),
    ))]
    pub fn from_env() -> Self {
        Self::parse_from([env!("CARGO_PKG_NAME")])
    }
}
