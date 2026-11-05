//! Every `static` this crate defines.
//!
//! Process-wide mutable state is the thing hardest to reason about, so it is
//! gathered where a reader counts it. A crate that holds zero statics keeps
//! this module too: the empty file states that the crate holds zero
//! process-wide state, and a reader learns that here in one look.
