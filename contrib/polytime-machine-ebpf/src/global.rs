//! Every `static` this crate defines.
//!
//! Process-wide mutable state is the thing hardest to reason about, so it is
//! gathered where it can be counted. This crate has none: a machine is built,
//! written into and dropped, and everything it holds is either a
//! const-generic array of its own or a slice the caller lent it. The module
//! exists so that a reader learns the absence here rather than by searching
//! for it.
