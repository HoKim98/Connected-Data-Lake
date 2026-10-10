//! Every `static` this crate defines.
//!
//! Process-wide mutable state is the thing hardest to reason about, so it is
//! gathered where a reader counts it. A crate with zero such state keeps this
//! module anyway: an empty file states that the crate holds zero process-wide
//! state, and that is worth saying explicitly rather than leaving a reader to
//! search.
