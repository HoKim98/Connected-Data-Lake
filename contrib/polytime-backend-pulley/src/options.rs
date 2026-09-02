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
    /// How many steps one run may take before it is stopped, where a caller
    /// bounds it.
    ///
    /// Absent by default, and absent is a run with no ceiling at all rather
    /// than a run under a ceiling nothing reaches. A million stood here and
    /// is the second: it is this crate's policy written as a number, and a
    /// caller who wanted an unbounded run had no way to ask for one, because
    /// every number is the number it says (zero included: a run allowed no
    /// steps takes none) and no number spells absence. `None` spells it, and
    /// the comparison it stands in disappears when nothing is named.
    ///
    /// A guest loop that never leaves is a guest loop and not a fault, so
    /// bounding a run is a caller's decision about this run and never a
    /// property of the body or of this backend.
    #[arg(
        long = "polytime-pulley-step-limit",
        env = "POLYTIME_PULLEY_STEP_LIMIT"
    )]
    pub step_limit: Option<u64>,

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
            step_limit: None,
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
