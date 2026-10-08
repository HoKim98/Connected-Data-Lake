//! Every choice this backend lets a caller make.
//!
//! What a pass does to a body is [`crate::analysis::ShapeOptions`]' to
//! decide and is flattened in here rather than restated, so two backends in
//! one binary name the same flag for the same decision. What is left is this
//! backend's alone: when it reaches a body, and the few things a walk needs
//! that PolyASM leaves to the compiler.

extern crate alloc;

use alloc::string::{String, ToString};

use crate::{analysis::ShapeOptions, consts::NAME};

/// The policy one compilation is asked for.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(::clap::Args))]
pub struct JitOptions {
    /// What the passes are asked to decide before anything is directed.
    #[cfg_attr(feature = "clap", command(flatten))]
    pub shape: ShapeOptions,

    /// Names how this backend reaches a body.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-jit-name",
            env = "POLYTIME_JIT_NAME",
            default_value = NAME
        )
    )]
    pub name: String,

    /// Whether the record a program names its entry is opened at load.
    ///
    /// Opening it costs one compilation that nothing has asked for yet, and
    /// saves the first entry the wait. Everything past it is still opened
    /// only when something enters it.
    #[cfg_attr(feature = "clap", arg(
        long = "polytime-jit-open-entry-at-load",
        env = "POLYTIME_JIT_OPEN_ENTRY_AT_LOAD",
        default_value_t = false,
        action = ::clap::ArgAction::Set
    ))]
    pub open_entry_at_load: bool,
}

impl Default for JitOptions {
    #[inline]
    fn default() -> Self {
        Self {
            shape: ShapeOptions::default(),
            name: NAME.to_string(),
            open_entry_at_load: false,
        }
    }
}
