//! Every choice this execution environment lets a caller make.
//!
//! What a body is *shaped* into belongs to
//! [`::polytime_backend_jit::analysis`], which owns the passes, and those flags
//! are flattened in so a caller names one policy. What is decided here is
//! what stepping itself does (where the guest's stack stands), because that
//! is the interpreter's alone.
//!
//! The options name zero triples. A backend is hardware-neutral and an
//! interpreting one emits for zero targets, so the target stays with the
//! machine.

use ::polytime_backend_jit::analysis::options::ShapeOptions;

/// The policy one interpreted run is asked for.
#[derive(Clone, Debug, Default, ::clap::Args)]
pub struct PulleyOptions {
    /// Where the guest's stack pointer stands when a run begins.
    ///
    /// The stack grows down from here, so this is an offset into the linear
    /// memory the caller lent. A caller that leaves it unset puts the stack
    /// at the end of that memory; `None` spells the unset case, because zero
    /// is itself an offset a caller names.
    #[arg(
        long = "polytime-pulley-stack-top",
        env = "POLYTIME_PULLEY_STACK_TOP"
    )]
    pub stack_top: Option<u64>,

    /// What every pass is asked to do to a body before it is stepped.
    #[command(flatten)]
    pub shape: ShapeOptions,
}

impl PulleyOptions {
    /// The policy that keeps every body as written, for a caller stepping
    /// what it wrote.
    ///
    /// A body arrives at the stepper exactly as the container carried it, so
    /// a caller that names a step by its position names the position it wrote.
    #[inline]
    pub fn unshaped() -> Self {
        Self {
            shape: ShapeOptions::inert(),
            ..Self::default()
        }
    }
}
