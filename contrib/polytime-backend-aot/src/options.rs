//! Every tuning choice the ahead-of-time backend makes, named once.
//!
//! How a program is shaped is the lazy backend's policy and is read off it,
//! so every shaping flag stands there: a binary flattening both option sets
//! names each pass once.
//!
//! The flags are a `clap` argument group that a runner flattens into its own
//! top-level parser, and that parser alone reads the command line and the
//! environment. [`AotBackendOptions::default`] builds every value from
//! [`crate::consts`], so a library holding the defaults reads the declared
//! constants and the environment stays with the runner.

use ::alloc::string::{String, ToString};
use ::clap::{ArgAction, Args, ValueEnum, builder::FalseyValueParser};
use ::std::path::PathBuf;

use crate::consts;

/// What a compilation does at a record a walk stops.
///
/// The first stop a walk reports is the answer either way. The two values
/// differ in what that answer ends: one record, or the whole compilation.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum Stopping {
    /// The record stays out of the image, its first stop counts as its
    /// cause, and the compilation lays down every other record.
    ///
    /// Each record walks first against a counter, which spells zero
    /// instructions and admits every directive, and then against a throwaway
    /// machine where the caller lends one, so the kept machine receives the
    /// records that walk to their end.
    #[default]
    Fallback,
    /// The first stop ends the compilation, naming the record, the program
    /// counter, the step spelled there and the stop.
    Strict,
}

/// What the ahead-of-time backend decides for itself.
#[derive(Clone, Debug, Args)]
pub struct AotBackendOptions {
    /// The most records one image carries.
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
    /// An ahead-of-time image holds every callee compiled beside its caller,
    /// so a call binds straight to its callee and skips the trampoline a lazy
    /// backend leaves at each call site. Turning it off trampolines every
    /// call site, which is the just-in-time shape.
    #[arg(
        long = "aot-bind-direct-calls",
        env = "POLYTIME_AOT_BIND_DIRECT_CALLS",
        action = ArgAction::Set,
        default_value_t = consts::BIND_DIRECT_CALLS
    )]
    pub bind_direct_calls: bool,

    /// Virtual bytes the body of an uncompiled record occupies.
    ///
    /// A record left out of one pass keeps its place as a record, emitted as
    /// the one instruction that stops every entry, and this is the width of
    /// that instruction.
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

    /// Names how this backend reaches a body.
    ///
    /// A backend is hardware-neutral, so the name states the policy (every
    /// record before any is entered) and the target stays with the machine.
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

    /// What a compilation does at a record a walk stops.
    #[arg(
        long = "aot-stopping",
        env = "POLYTIME_AOT_STOPPING",
        value_enum,
        default_value_t = consts::STOPPING
    )]
    pub stopping: Stopping,

    /// Whether a lay reports how far it has got.
    ///
    /// Read as a flag that every value besides a false literal turns on, so
    /// setting the variable is what asks for the report.
    #[arg(
        long = "aot-progress",
        env = "POLYTIME_AOT_PROGRESS",
        action = ArgAction::SetTrue,
        value_parser = FalseyValueParser::new(),
        default_value_t = consts::PROGRESS
    )]
    pub progress: bool,

    /// The compiler driver that links every part a frontend translated into
    /// target code into one shared object.
    #[arg(
        long = "aot-linker",
        env = "POLYTIME_AOT_LINKER",
        default_value = consts::LINKER
    )]
    pub linker: String,

    /// The directory every linked object is kept in, under the stamp of its
    /// parts.
    #[arg(
        long = "aot-directory",
        env = "POLYTIME_AOT_DIRECTORY",
        default_value = consts::DIRECTORY
    )]
    pub directory: PathBuf,
}

impl Default for AotBackendOptions {
    /// Builds every value from the constant its flag names as its default.
    #[inline]
    fn default() -> Self {
        Self {
            record_capacity: consts::RECORD_CAPACITY,
            record_scratch: consts::RECORD_SCRATCH,
            code_align: consts::CODE_ALIGN,
            bind_direct_calls: consts::BIND_DIRECT_CALLS,
            stub_advance: consts::STUB_ADVANCE,
            object_version: consts::OBJECT_VERSION,
            name: consts::NAME.to_string(),
            triple: consts::TRIPLE.to_string(),
            stopping: consts::STOPPING,
            progress: consts::PROGRESS,
            linker: consts::LINKER.to_string(),
            directory: PathBuf::from(consts::DIRECTORY),
        }
    }
}
