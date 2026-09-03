//! Every choice this execution environment lets a caller make.
//!
//! What a body is *shaped* into before anything reaches it is not decided here:
//! those flags belong to `polytime-analysis`, which owns the passes, and they
//! are flattened in so a caller names one policy rather than two. What is
//! decided here is what stepping itself is allowed to do (how far a run may go
//! and where the guest's stack stands), because those are the interpreter's
//! alone and no compiling backend has them.
//!
//! There is deliberately no triple here. A backend is hardware-neutral and an
//! interpreting one emits for nothing at all, so there is no target for it to
//! name.

use ::polytime_backend_jit::analysis::options::ShapeOptions;

/// The policy one interpreted run is asked for.
#[derive(Clone, Debug, ::clap::Args)]
pub struct PulleyOptions {
    /// Where the guest's stack pointer stands when a run begins.
    ///
    /// The stack grows down from here, so this is an offset into the linear
    /// memory the caller lent. A caller with no opinion names none, and the
    /// stack then stands at the end of that memory; absence is the absence
    /// itself, because zero is an offset the caller
    /// could mean.
    #[arg(
        long = "polytime-pulley-stack-top",
        env = "POLYTIME_PULLEY_STACK_TOP"
    )]
    pub stack_top: Option<u64>,

    /// What every pass is asked to do to a body before it is stepped.
    #[command(flatten)]
    pub shape: ShapeOptions,
}

impl Default for PulleyOptions {
    #[inline]
    fn default() -> Self {
        Self {
            shape: ShapeOptions::default(),
            stack_top: None,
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
