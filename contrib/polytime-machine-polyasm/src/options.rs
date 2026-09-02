//! Every choice the container half lets a caller make.
//!
//! An encoder for the IR it is handed has fewer decisions than any other
//! machine, and that is the point: the operations, the registers and the
//! transfers all arrive already spelled in PolyASM, so nothing here selects
//! an instruction. What is left is the shape of the *container* the records
//! are wrapped in: what a run enters, how much memory it declares, and how
//! each record is laid out.
//!
//! What a body may assume about an address is deliberately not here. That is
//! the machine's answer, carried in
//! [`::polytime_core::capability::Capabilities`], and an option here that
//! disagreed with it would be a second opinion about the same target.
//!
//! The one framing figure the specification leaves to a producer -- how far
//! into an instruction's advance its operands sit -- is deliberately *not*
//! here. The emitter reads it off the width of a wire tag, so an option that
//! disagreed with it would produce a body whose program counters and whose
//! branch distances were measured against different pitches. It is
//! [`crate::consts::OPERAND_OFFSET`], and the only bodies this crate writes
//! at it are the ones it synthesises itself.
//!
//! Nothing here is a name or a path: a machine may not allocate, so every
//! option is a number and the few names the format needs are synthesised from
//! ordinals.

use ::clap::Parser;
use ::std::string::String;

use crate::consts::{ENTRY_RECORD, MEMORY_PAGES, RECORD_ALIGNMENT};

/// The policy one `.poly` container is written under.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Parser)]
#[command(next_help_heading = "Polytime PolyASM image")]
pub struct PolyasmImageOptions {
    /// The record a run of the emitted container begins at.
    ///
    /// The container header carries it and the linker checks it against the
    /// executable section, so the two are written from this one figure rather
    /// than from two that could disagree.
    #[arg(
        long = "machine-polyasm-entry",
        env = "POLYTIME_MACHINE_POLYASM_ENTRY",
        default_value_t = ENTRY_RECORD
    )]
    pub entry: u32,

    /// Guest memory pages the emitted container declares.
    #[arg(
        long = "machine-polyasm-memory-pages",
        env = "POLYTIME_MACHINE_POLYASM_MEMORY_PAGES",
        default_value_t = MEMORY_PAGES
    )]
    pub memory_pages: u32,

    /// Byte alignment every emitted record is given.
    #[arg(
        long = "machine-polyasm-record-align",
        env = "POLYTIME_MACHINE_POLYASM_RECORD_ALIGN",
        default_value_t = RECORD_ALIGNMENT
    )]
    pub record_align: u32,
}

impl Default for PolyasmImageOptions {
    /// Answers what the environment says, which is what the command line
    /// would have answered had it been given nothing.
    #[inline]
    fn default() -> Self {
        Self::from_env()
    }
}

impl PolyasmImageOptions {
    /// Reads every option from the environment alone.
    #[inline]
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "polyasm_image_from_env",
        level = tracing::Level::INFO,
        skip(),
    ))]
    pub fn from_env() -> Self {
        Self::parse_from([env!("CARGO_PKG_NAME")])
    }

    /// The policy every constant in this crate spells.
    ///
    /// A `const` twin of [`Default`], because a machine is built in a `const
    /// fn` and reading the environment is not one. A test or a caller that
    /// wants the compiled-in answer rather than the deployed one names this.
    #[inline]
    pub const fn fixed() -> Self {
        Self {
            entry: ENTRY_RECORD,
            memory_pages: MEMORY_PAGES,
            record_align: RECORD_ALIGNMENT,
        }
    }
}
