//! Build-stage options every PolyASM image is compiled and linked under.
//!
//! These are decisions the build makes, not ones a guest may make for itself:
//! a guest that named its own heap would fix a runtime geometry its compiler
//! is the one answerable for. One struct carries them so the AOT linker and
//! the JIT read the same declaration rather than each reading an environment
//! of its own.

extern crate alloc;

use alloc::{string::String, vec::Vec};

/// How many bytes of fixed heap an image is linked with when nothing says.
pub const DEFAULT_HEAP_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", command(next_help_heading = "PolyASM build"))]
pub struct BuildOptions {
    /// The fixed guest heap an image is linked with, in bytes.
    ///
    /// Absent means the build named none, which is the only way an image's
    /// own declaration is allowed to answer instead. A guest may not choose
    /// a geometry the build did name.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polyasm-heap-bytes",
            env = "POLYASM_HEAP_BYTES",
            value_parser = ::clap::value_parser!(u64).range(1..),
        )
    )]
    pub heap_bytes: Option<u64>,

    /// Whether the Cranelift verifier runs over every lowered body.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polyasm-verify",
            env = "POLYASM_VERIFY",
            default_value_t = false,
            action = ::clap::ArgAction::Set,
            num_args = 0..=1,
            require_equals = true,
            default_missing_value = "true",
            value_parser = ::clap::builder::BoolishValueParser::new(),
        )
    )]
    pub verify: bool,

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

impl Default for BuildOptions {
    fn default() -> Self {
        Self {
            heap_bytes: None,
            verify: false,
            jit_args: Vec::new(),
        }
    }
}

#[cfg(feature = "clap")]
impl BuildOptions {
    pub fn from_env() -> Self {
        <Self as ::clap::Parser>::parse_from([env!("CARGO_PKG_NAME")])
    }
}
