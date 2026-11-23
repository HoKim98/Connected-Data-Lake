//! Every constant of this crate.

/// The namespace of this extension instruction set.
pub const NAMESPACE: &str = "memory";

/// The bytes of one run of a search or a comparison, one bit each of the
/// mask the vector set answers for the run.
pub(crate) const RUN: usize = 64;

/// The bytes past each run of a search for a substring at which it fetches
/// a line of the cache.
pub(crate) const AHEAD: usize = 512;

/// The bytes of a haystack from which on a search for a substring fetches the
/// line past each of its runs.
pub(crate) const FETCHED: usize = 128 << 10;
