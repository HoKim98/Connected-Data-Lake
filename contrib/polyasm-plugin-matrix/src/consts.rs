//! Every constant of this crate.

/// The namespace of this extension instruction set.
pub const NAMESPACE: &str = "matrix";

/// The bytes of one chain of a run of a dot product or a sum: two vectors of
/// the vector set, each a chain of sums of its own.
pub(crate) const BLOCK: usize = 128;

/// The chains of runs of a dot product or a sum, each over every other run.
pub(crate) const CHAINS: usize = 2;

/// The vectors below which a dot product or a sum of a type of more than two
/// lanes runs as two chains of a pair of vectors a step, ahead of the wide
/// path: the dot rows of a hundred binary32 elements trailed BLAS on the wide
/// path.
pub(crate) const PAIRED: usize = 8;

/// The vectors of one span of `y` the rows of `axpys` add into, each held
/// in a register from the first row to the last.
pub(crate) const AXPYS: usize = 4;

/// The bytes of a slice from which on a dot product or a sum sums the
/// elements before the first vector of its slice on the bound of a vector
/// one by one, so every run reads whole vectors of the slice, and the two
/// ranges of the bytes of all its slices together for which it reads its runs
/// across lines, a slice on the bound of a vector from its second half vector
/// on.
pub(crate) const FAR: (usize, [::core::ops::Range<usize>; 2]) =
    (4096, [64 << 10..512 << 10, 2 << 20..4 << 20]);

/// The bytes of one line of the cache a dot product or a sum fetches.
pub(crate) const LINE: usize = 64;

/// The distance in bytes ahead of its loads at which a dot product fetches
/// each line of both slices through the fetch of the memory set from
/// [`DISTANT`] bytes of both slices together on, the bytes of the shorter slice
/// up to which it fetches, from which on it runs in chains of four times (the
/// eight-byte types) or twice the vectors with zero fetch, and the count of
/// slices it fetches.
pub(crate) const DOTTED: (usize, usize, usize) = (4096, 4 << 20, 2);

/// The distance in bytes ahead of its loads at which a sum fetches each line
/// of its slice through the fetch of the memory set from [`DISTANT`] bytes of
/// the slice on, the bytes of the slice up to which it fetches, from which on
/// it runs in chains of twice the vectors with zero fetch, and the count of
/// slices it fetches.
pub(crate) const SUMMED: (usize, usize, usize) = (8192, 24 << 20, 1);

/// The bytes of all the slices of a dot product or a sum together below which
/// it fetches the first line of each run it reads, so the misses of its loads
/// alone fill its lines.
pub(crate) const DISTANT: usize = 2 << 20;

/// The bytes of a slice of a dot product or a sum over which it fetches the
/// first line of each run it reads, as below [`DISTANT`] bytes.
pub(crate) const RESIDENT: ::core::ops::Range<usize> = 8 << 20..24 << 20;

/// The bytes of both slices of a dot product together over which it runs in
/// chains of four times (the eight-byte types) or twice the vectors with zero
/// fetch, as it runs from the bytes it fetches up to on.
pub(crate) const WIDE: ::core::ops::RangeInclusive<usize> =
    32 << 10..=512 << 10;

/// The bytes of the one slice of a sum past one MiB over which it reads its
/// runs of chains of `V` vectors with zero fetch.
pub(crate) const SOLE: ::core::ops::Range<usize> = (1 << 20) + 1..2 << 20;
