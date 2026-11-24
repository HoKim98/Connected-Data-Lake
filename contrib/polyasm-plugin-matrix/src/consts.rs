//! Every constant of this crate.

/// The namespace of this extension instruction set.
pub const NAMESPACE: &str = "matrix";

/// The bytes of one chain of a run of a dot product or a sum: two vectors of
/// the vector set, each a chain of sums of its own.
pub(crate) const BLOCK: usize = 128;

/// The chains of runs of a dot product or a sum, each over every other run.
pub(crate) const CHAINS: usize = 2;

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

/// The rows of one block of a product of two matrices, each row over the same
/// loads of the vectors of `b`.
pub(crate) const ROWS: usize = 8;

/// The vectors of the one row of `c` from which on a product of one row of
/// `a` sums each row of `b` into the row of `c` in memory, the rows of `c`
/// of fewer vectors summing in the vectors of a block, and the vectors from
/// which on it does so where `b` holds its rows one after the other.
pub(crate) const LINED: (usize, usize) = (16, 9);

/// The bytes of the run of two vectors of `b` over the depth of a product of
/// two matrices from which on a product of two blocks of eight rows or more
/// over a depth of [`DEEP`] rows at most copies each run into one panel.
pub(crate) const PACKED: usize = 8 << 10;

/// The rows of `b` of the panel of a product of two matrices, the deepest
/// product that copies its runs.
pub(crate) const DEEP: usize = 512;

/// The bytes of the one row of `c` up to which a product of one row of `a`
/// over the line path adds four rows of `b` into each vector of `c` a step,
/// the longer rows one row of `b` a step.
pub(crate) const FOURS: usize = 16 << 10;

/// The bytes of the run of four vectors of `b` over the depth of a product of
/// two matrices up to which the product takes its columns in runs of four
/// vectors over blocks of four rows of `a`.
pub(crate) const QUADS: usize = 64 << 10;

/// The depth of a product of two matrices up to which a product whose rows
/// fill whole blocks of [`ROWS`] rows takes its columns in runs of four
/// vectors.
pub(crate) const SHALLOW: usize = 32;

/// The rows of `b` ahead of each row of a one-row product in one chain at
/// which the product fetches the lines of its run of `b`.
pub(crate) const AHEAD: usize = 8;

/// The bytes of a slice of a dot product or a sum over which it fetches the
/// first line of each run it reads, as below [`DISTANT`] bytes.
pub(crate) const RESIDENT: ::core::ops::Range<usize> = 8 << 20..24 << 20;

/// The bytes of `a` of a product of one column from which each step of
/// four rows fetches the pair of the four rows past them.
pub(crate) const STRIDED: usize = 256 << 10;

/// The bytes of both slices of a dot product together over which it runs in
/// chains of four times (the eight-byte types) or twice the vectors with zero
/// fetch, as it runs from the bytes it fetches up to on.
pub(crate) const WIDE: ::core::ops::RangeInclusive<usize> =
    32 << 10..=512 << 10;

/// The bytes past each vector of a row of `b` a one-row product reads one
/// row a step at which it fetches the line through the fetch of the memory
/// set.
pub(crate) const STREAMED: usize = 8192;

/// The bytes of the one slice of a sum past one MiB over which it reads its
/// runs of chains of `V` vectors with zero fetch.
pub(crate) const SOLE: ::core::ops::Range<usize> = (1 << 20) + 1..2 << 20;

/// The bytes of the one column of `b` from which on a product of one column
/// of a type of eight lanes or fewer reads `b` from its first vector on its
/// bound, the elements before it in one vector.
pub(crate) const PEELED: usize = 512;

/// The vectors of a row of `c` from which on a product of a type of eight
/// lanes or fewer over `b` off the bound of a vector sums the columns before
/// the bound apart, so every other vector of `b` reads on its bound.
pub(crate) const BOUNDED: usize = 32;
