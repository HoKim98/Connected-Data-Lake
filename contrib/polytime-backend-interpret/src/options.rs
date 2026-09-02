//! Every choice this backend lets a caller make.
//!
//! What a pass does to a body is [`::polytime_analysis::ShapeOptions`]' to
//! decide and is flattened in here rather than restated, so two backends in
//! one binary name the same flag for the same decision. What is left is this
//! backend's alone, and one of it is not a preference but a safety: an
//! interpreter that steps a body forever is the one failure a compiler cannot
//! have, so a run is bounded and the bound is the caller's to state.

extern crate alloc;

use alloc::string::{String, ToString};

use ::polytime_analysis::ShapeOptions;

use crate::consts::{HOST_ARGUMENTS, MAX_CALL_DEPTH, MAX_STEPS, NAME};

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

    /// How many steps one run may take before it is refused.
    ///
    /// A compiled body that loops forever is the guest's problem and the
    /// operating system's; an interpreted one is this process's, because the
    /// loop is this loop. The bound is what turns that into a refusal a caller
    /// can see.
    #[arg(
        long = "polytime-interpret-step-limit",
        env = "POLYTIME_INTERPRET_STEP_LIMIT",
        default_value_t = MAX_STEPS
    )]
    pub step_limit: u64,

    /// How deep a call may go before it is refused.
    #[arg(
        long = "polytime-interpret-call-depth-limit",
        env = "POLYTIME_INTERPRET_CALL_DEPTH_LIMIT",
        default_value_t = MAX_CALL_DEPTH
    )]
    pub call_depth_limit: u32,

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
            step_limit: MAX_STEPS,
            call_depth_limit: MAX_CALL_DEPTH,
            host_arguments: HOST_ARGUMENTS,
        }
    }
}
