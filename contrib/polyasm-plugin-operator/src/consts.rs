//! Every constant of this crate.

/// The namespace of this extension instruction set.
pub const NAMESPACE: &str = "operator";

/// The count of dense or repeated elements up to which a function of this set
/// walks them in the caller its fallback joins, where the call to a walk of its
/// own costs a large share of the walk.
pub(crate) const SHORT: usize = 16;
