//! Every constant this program defines.
//!
//! The library beside it carries its own `consts.rs`, and this is the one
//! for the program: a binary is its own crate, so a constant the program
//! alone reads lives here, outside the library's surface.

/// The span identity this subscriber answers.
///
/// An emitter run is one module and one answer, so a span is entered and
/// left and holds no state.
pub const ONLY_SPAN: u64 = 1;
