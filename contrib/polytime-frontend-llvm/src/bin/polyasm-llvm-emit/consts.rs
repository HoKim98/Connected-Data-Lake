//! Every constant this program defines.
//!
//! The library beside it carries its own `consts.rs`, and this is the one
//! for the program: a binary is its own crate, so a constant only the
//! program uses belongs here. Publishing it through the library's surface
//! would put a value in that API which nothing in the library reads.

/// The span identity this subscriber answers, which it never looks up again.
///
/// Nothing here keeps span state: an emitter run is one module and one
/// answer, so a span is only ever entered and left, never queried.
pub const ONLY_SPAN: u64 = 1;
