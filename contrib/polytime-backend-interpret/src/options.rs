//! Every choice this backend lets a caller make.
//!
//! What a pass does to a body is
//! [`::polytime_backend_jit::analysis::ShapeOptions`]' to decide and is
//! flattened in here rather than restated, so two backends in one binary name
//! the same flag for the same decision. What is left is this backend's alone,
//! and both of what is left are bounds a caller may set on one run and states
//! nothing about by default. An interpreter that steps a body forever is a
//! thing a caller may want and a thing it may want stopped, and only the
//! caller knows which, so neither bound is a number this crate picks.

extern crate alloc;

use alloc::string::{String, ToString};

use ::polytime_backend_jit::analysis::ShapeOptions;

use crate::consts::{HOST_ARGUMENTS, NAME};

/// The policy one interpreted run is asked for.
#[derive(Clone, Debug, ::clap::Args)]
pub struct InterpretOptions {
    /// What the passes are asked to decide before anything is stepped.
    #[command(flatten)]
    pub shape: ShapeOptions,

    /// Names how this backend reaches a body.
    #[arg(
        long = "polytime-interpret-name",
        env = "POLYTIME_INTERPRET_NAME",
        default_value = NAME
    )]
    pub name: String,

    /// How many steps one run may take before it is refused, where a caller
    /// bounds it.
    ///
    /// Absent by default. Sixteen million stood here, and a run under a
    /// ceiling that large and a run under no ceiling at all are different
    /// runs: one pays a comparison every step and answers a refusal at a
    /// number this crate picked, and the other steps until the body leaves.
    /// A number cannot spell the second, so absence does.
    ///
    /// A compiled body that loops forever is the guest's problem and the
    /// operating system's; an interpreted one is this process's, because the
    /// loop is this loop. That is a reason for a caller to name a bound and
    /// not a reason for this crate to name one on its behalf.
    #[arg(
        long = "polytime-interpret-step-limit",
        env = "POLYTIME_INTERPRET_STEP_LIMIT"
    )]
    pub step_limit: Option<u64>,

    /// How deep a call may go before it is refused, where a caller bounds it.
    ///
    /// Absent by default. It is a policy this crate has no part in, and the
    /// reason is worth stating: a thousand and twenty-four stood here on the
    /// ground that
    /// the frames are this process's and a runaway recursion would take the
    /// interpreter's own stack down with it. **That ground is not true.**
    /// [`crate::step::run`] holds its frames in a `Vec` it pushes onto and
    /// walks one loop; entering a record is an assignment and not a call, so
    /// no depth of guest recursion reaches this process's stack at all. What
    /// an unbounded recursion costs here is heap, which is answered where the
    /// allocation is, so nothing about this machine fixes a depth and a
    /// caller that wants one names it.
    #[arg(
        long = "polytime-interpret-call-depth-limit",
        env = "POLYTIME_INTERPRET_CALL_DEPTH_LIMIT"
    )]
    pub call_depth_limit: Option<u32>,

    /// How many registers one host call is handed.
    ///
    /// The PolyASM calling convention passes integer arguments in the lowest
    /// registers, so a host call reads this many of them and writes its
    /// answers back over the same ones.
    #[arg(
        long = "polytime-interpret-host-arguments",
        env = "POLYTIME_INTERPRET_HOST_ARGUMENTS",
        default_value_t = HOST_ARGUMENTS
    )]
    pub host_arguments: u32,
}

impl Default for InterpretOptions {
    #[inline]
    fn default() -> Self {
        Self {
            shape: ShapeOptions::default(),
            name: NAME.to_string(),
            step_limit: None,
            call_depth_limit: None,
            host_arguments: HOST_ARGUMENTS,
        }
    }
}
