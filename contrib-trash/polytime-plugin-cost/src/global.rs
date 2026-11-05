//! Every `static` this crate defines.
//!
//! Process-wide mutable state is the thing hardest to reason about, so it is
//! gathered where a reader counts it. The list is empty: a price belongs to
//! the body being priced, so the check that prices it holds the total.
