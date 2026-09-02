//! Every tuning choice the ahead-of-time backend makes, named once.

use ::clap::{ArgAction, Parser};
use ::polytime_backend_jit::analysis::ShapeOptions;

use crate::consts;

/// What the ahead-of-time backend is allowed to decide for itself.
#[derive(Clone, Debug, Parser)]
#[command(name = "polytime-backend-aot")]
pub struct AotBackendOptions {
    /// Records one image may carry.
    #[arg(
        long = "aot-record-capacity",
        env = "POLYTIME_AOT_RECORD_CAPACITY",
        default_value_t = consts::RECORD_CAPACITY
    )]
    pub record_capacity: u32,

    /// Bytes of scratch one record's just-in-time compilation is given.
    #[arg(
        long = "aot-record-scratch",
        env = "POLYTIME_AOT_RECORD_SCRATCH",
        default_value_t = consts::RECORD_SCRATCH
    )]
    pub record_scratch: usize,

    /// Byte alignment each record's compiled body is placed at.
    #[arg(
        long = "aot-code-align",
        env = "POLYTIME_AOT_CODE_ALIGN",
        default_value_t = consts::CODE_ALIGN
    )]
    pub code_align: u32,

    /// Whether a call naming a record in this image is bound directly.
    ///
    /// This is the one thing an ahead-of-time image knows that a
    /// just-in-time one cannot: every callee is already compiled, so the
    /// trampoline a lazy backend has to leave behind is unnecessary. Turning
    /// it off leaves every call site trampolined, which is what the
    /// just-in-time shape looks like.
    #[arg(
        long = "aot-bind-direct-calls",
        env = "POLYTIME_AOT_BIND_DIRECT_CALLS",
        action = ArgAction::Set,
        default_value_t = consts::BIND_DIRECT_CALLS
    )]
    pub bind_direct_calls: bool,

    /// Virtual bytes the body of an uncompiled record occupies.
    ///
    /// A record left out of one pass still has to be a record, so it is
    /// emitted as the one instruction that refuses to be entered. This is how
    /// wide that instruction is spelled.
    #[arg(
        long = "aot-stub-advance",
        env = "POLYTIME_AOT_STUB_ADVANCE",
        default_value_t = consts::STUB_ADVANCE
    )]
    pub stub_advance: u16,

    /// Version stamped into the emitted object.
    #[arg(
        long = "aot-object-version",
        env = "POLYTIME_AOT_OBJECT_VERSION",
        default_value_t = consts::OBJECT_VERSION
    )]
    pub object_version: u16,

    /// Names how this backend reaches a body, not what it reaches it on.
    ///
    /// A backend is hardware-neutral, so what is named here is the policy
    /// (every record before any is entered), and never a target.
    #[arg(
        long = "aot-name",
        env = "POLYTIME_AOT_NAME",
        default_value = consts::NAME
    )]
    pub name: String,

    /// Target triple the records are compiled for.
    #[arg(
        long = "aot-triple",
        env = "POLYTIME_AOT_TRIPLE",
        default_value = consts::TRIPLE
    )]
    pub triple: String,

    /// How the records are shaped before any of them is placed.
    ///
    /// A placement reads what each record demands, and what a record demands
    /// is read off the body the passes leave rather than off the image. So
    /// this backend states a shaping policy of its own: the lazy backend it
    /// is built on is a boundary and its policy is not this crate's to read.
    #[command(flatten)]
    pub shape: ShapeOptions,
}

impl Default for AotBackendOptions {
    /// Reads every default from the flag that declares it.
    #[inline]
    fn default() -> Self {
        Self::parse_from([env!("CARGO_PKG_NAME")])
    }
}
