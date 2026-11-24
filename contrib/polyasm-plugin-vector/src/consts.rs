//! Every constant of this crate.

/// The namespace of this extension instruction set.
pub const NAMESPACE: &str = "vector";

/// The count of elements of one block of a short map, which reads every
/// element of the block before it writes the first, so a machine takes the
/// block as one vector.
pub(crate) const BLOCK: usize = 8;

/// The count of elements up to which a map runs in the block from the first
/// element on and the block that ends on the last.
pub(crate) const SHORT: usize = 2 * BLOCK;
