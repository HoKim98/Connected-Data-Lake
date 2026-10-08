//! Every choice this backend lets a caller make.
//!
//! What a pass does to a body is
//! [`::polytime_backend_jit::analysis::ShapeOptions`]' to decide and is
//! flattened in here rather than restated, so two backends in one binary name
//! the same flag for the same decision. What is left is this backend's alone.
//!
//! Every ceiling stays outside them. How many steps a run takes and how deep a
//! call goes are checks, so they belong to a
//! [`::polytime_core::plugin::Plugin`], which a measurement leaves unassembled;
//! a backend that carried one would carry a check into every run.

extern crate alloc;

use alloc::string::{String, ToString};

use ::polytime_backend_jit::analysis::ShapeOptions;

use crate::consts::{HOST_ARGUMENTS, NAME};

/// The policy one interpreted run is asked for.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(::clap::Args))]
pub struct InterpretOptions {
    /// What the passes are asked to decide before anything is stepped.
    #[cfg_attr(feature = "clap", command(flatten))]
    pub shape: ShapeOptions,

    /// Names how this backend reaches a body.
    #[cfg_attr(feature = "clap", arg(
        long = "polytime-interpret-name",
        env = "POLYTIME_INTERPRET_NAME",
        default_value = NAME
    ))]
    pub name: String,

    /// How many registers one host call is handed.
    ///
    /// The PolyASM calling convention passes integer arguments in the lowest
    /// registers, so a host call reads this many of them and writes its
    /// answers back over the same ones.
    #[cfg_attr(feature = "clap", arg(
        long = "polytime-interpret-host-arguments",
        env = "POLYTIME_INTERPRET_HOST_ARGUMENTS",
        default_value_t = HOST_ARGUMENTS
    ))]
    pub host_arguments: u32,
}

impl Default for InterpretOptions {
    #[inline]
    fn default() -> Self {
        Self {
            shape: ShapeOptions::default(),
            name: NAME.to_string(),
            host_arguments: HOST_ARGUMENTS,
        }
    }
}
