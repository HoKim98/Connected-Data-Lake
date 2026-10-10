//! Every tuning choice this frontend makes, named once.
//!
//! The figure a `.poly` reading takes from its caller is the extent the heap
//! boundary records are placed against, and the figure the target direction
//! takes is the pointer width the target reads, so each is named here with a
//! long flag and an environment variable. A runner flattens the frontend into
//! its top-level command line, and its clap parse fills the fields; a caller
//! without one holds the defaults, the unstated extent and the bytecode as
//! it is read.

use ::clap::{Args, Parser};
use ::polyasm_format::syscall::PointerWidth;

/// What the PolyASM frontend is told by its caller.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Parser)]
#[command(name = "polytime-frontend-polyasm")]
pub struct PolyasmFrontendOptions {
    /// The extent the heap boundary records are placed against.
    ///
    /// The caller states what it built the image against, the way a frontend
    /// that writes the container states the linear memory it asked for, and
    /// an image carrying a heap boundary record links only against a stated
    /// extent. `None` leaves the extent unstated, and an image free of
    /// boundary records links the same way under both answers.
    #[arg(long = "polyasm-heap-end", env = "POLYTIME_POLYASM_HEAP_END")]
    pub heap_end: Option<u64>,
}

/// How PolyASM IR is carried on into PolyASM bytecode: the last arrow of
/// `source -> PolyASM IR -> target`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Args)]
#[group(id = "polytime-frontend-polyasm-target")]
pub(crate) struct TargetOptions {
    /// The pointer width the target reads, absent where the bytecode is
    /// carried at the width it is read at.
    ///
    /// A width-unfixed image carries one port per width, and the target
    /// direction answers the port of this width; a fixed-width image answers
    /// itself.
    #[arg(
        id = "polyasm-target-width",
        long = "polyasm-target-width",
        env = "POLYTIME_POLYASM_TARGET_WIDTH",
        value_enum
    )]
    pub(crate) width: Option<PointerWidth>,
}
