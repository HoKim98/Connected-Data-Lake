//! Every `static` this crate defines.
//!
//! State that outlives a call is the thing hardest to reason about, so it is
//! gathered where it is counted. A crate with none keeps this module anyway:
//! an empty file states that the crate has none, and that is worth saying
//! explicitly rather than leaving a reader to search.
