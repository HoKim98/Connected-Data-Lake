//! Every choice this execution environment lets a caller make.
//!
//! What a body is *shaped* into before anything reaches it is not decided
//! here: those flags belong to `polytime-analysis`, which owns the passes,
//! and they are flattened in so a caller names one policy rather than two.
//! What is decided here is what stepping itself is allowed to do -- how far a
//! run may go and where the guest's stack stands -- because those are the
//! interpreter's alone and no compiling backend has them.
//!
//! There is deliberately no triple here. A backend is hardware-neutral and an
//! interpreting one emits for nothing at all, so there is no target for it to
//! name.

use alloc::string::String;

use ::polytime_analysis::options::ShapeOptions;

/// The policy one interpreted run is asked for.
#[derive(Clone, Debug, ::clap::Args)]
pub struct PulleyOptions {
    /// How many steps one run may take before it is stopped.
    ///
    /// A guest loop that never leaves is a guest loop, not a fault, so an
    /// interpreter that refuses to run forever needs a number to stop at.
    /// Zero runs until the body returns, which is what a caller stepping a
    /// body it wrote itself wants.
    #[arg(
        long = "polytime-pulley-step-limit",
        env = "POLYTIME_PULLEY_STEP_LIMIT",
        default_value_t = 1_000_000
    )]
    pub step_limit: u64,

    /// Where the guest's stack pointer stands when a run begins.
    ///
    /// The stack grows down from here, so this is an offset into the linear
    /// memory the caller lent. Zero stands it at the top of that memory,
    /// which is what a caller who has no opinion means.
    #[arg(
        long = "polytime-pulley-stack-top",
        env = "POLYTIME_PULLEY_STACK_TOP",
        default_value_t = 0
    )]
    pub stack_top: u64,

    /// What every pass is asked to do to a body before it is stepped.
    #[command(flatten)]
    pub shape: ShapeOptions,
}

impl Default for PulleyOptions {
    #[inline]
    fn default() -> Self {
        Self {
            shape: ShapeOptions::default(),
            stack_top: 0,
            step_limit: 1_000_000,
        }
    }
}

impl PulleyOptions {
    /// The policy that shapes nothing, for a caller stepping what it wrote.
    ///
    /// A body arrives at the stepper exactly as the container carried it, so
    /// a test that names a step by its position names the position it wrote.
    #[inline]
    pub fn unshaped() -> Self {
        Self {
            shape: ShapeOptions::inert(),
            ..Self::default()
        }
    }
}
