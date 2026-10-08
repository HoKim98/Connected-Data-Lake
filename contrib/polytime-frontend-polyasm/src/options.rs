//! Every tuning choice this frontend makes, named once.
//!
//! The one figure a `.poly` reading takes from its caller is the extent the
//! heap boundary records are placed against, so it is named here with a long
//! flag and an environment variable. A runner flattens this struct into its
//! top-level command line, and its clap parse fills the field; a caller
//! without one holds [`PolyasmFrontendOptions::default`], the unstated
//! extent.

use ::clap::Parser;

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
