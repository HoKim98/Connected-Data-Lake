//! Build-stage options every PolyASM image is compiled and linked under.
//!
//! These are decisions the build makes on the guest's behalf:
//! a guest that named its own heap would fix a runtime geometry its compiler
//! is the one answerable for. One struct carries them so the AOT linker and
//! the JIT read the same declaration rather than each reading an environment
//! of its own.

extern crate alloc;

use alloc::{string::String, vec::Vec};

pub use crate::consts::{
    Boundary, HEAP_BASE_SYMBOL, HEAP_END_SYMBOL, HeapExtent, boundary,
    heap_bytes, heap_grain,
};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", command(next_help_heading = "PolyASM build"))]
pub struct BuildOptions {
    /// Whether Cranelift's IR checks run over every lowered body.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polyasm-ir-checks",
            env = "POLYASM_IR_CHECKS",
            default_value_t = false,
            action = ::clap::ArgAction::Set,
            num_args = 0..=1,
            require_equals = true,
            default_missing_value = "true",
            value_parser = ::clap::builder::BoolishValueParser::new(),
        )
    )]
    pub ir_checks: bool,

    /// Arguments a JIT-executed image is entered with.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polyasm-jit-arg",
            env = "POLYASM_JIT_ARGS",
            value_delimiter = ' '
        )
    )]
    pub jit_args: Vec<String>,
}
