//! Every constant of this crate, each a budget of the walk of one relation.

/// The most nodes the decision diagram holds.
pub(crate) const NODES: usize = 1 << 18;

/// The most instructions the walk steps.
pub(crate) const STEPS: usize = 1 << 16;

/// The most words the decision diagram names: the parameters and every word of
/// fresh bits the walk reads.
pub(crate) const WORDS: usize = 64;
