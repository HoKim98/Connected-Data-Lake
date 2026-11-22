//! Every constant of this crate.

/// The namespace of this extension instruction set.
pub const NAMESPACE: &str = "matrix";

/// The bytes of one run of a dot product or a sum: four vectors of 32 bytes,
/// eight vectors of the vector set, each a chain of sums of its own.
pub(crate) const BLOCK: usize = 128;

/// The chains of runs of a dot product or a sum, each over every other run.
pub(crate) const CHAINS: usize = 2;

/// The bytes of a slice past which the reads of a sum stay unaligned: the
/// slices of one level-one data cache and less start on the bound of a vector.
pub(crate) const NEAR: usize = 32 * 1024;
