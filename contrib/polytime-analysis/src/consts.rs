//! Every constant this crate defines.
//!
//! Three unrelated groups meet here: the shape of the metrics header a
//! compilation writes into its own image, the fixed addresses and record
//! names every synthetic scenario is built from, and the sentinel the step
//! arrays use for "no index". Each is re-exported from the module that owns
//! its subject, so the public paths are unchanged.

/// The record name every scenario's helper allocator is published under.
///
/// A scenario is assembled from separately named records so a pass can be
/// pointed at one of them, and the allocator is the record the yield lane
/// calls into. The name is what the guest's relocation resolves against, so
/// it is spelled once here and shared by every scenario that installs an
/// allocator rather than being retyped per scenario.
pub const ALLOCATOR: &str = "shape/allocator";

/// The bytes the metric counts occupy in an image header.
///
/// Every count is a four-byte little-endian field, so the block is exactly
/// [`FIELDS`] times four. It is derived rather than written out so that
/// adding a count cannot leave the reader and the writer disagreeing about
/// how far to advance.
pub const BYTES: usize = FIELDS * 4;

/// The guest linear address every scenario writes its output to.
///
/// It sits a full 64 KiB page above [`SRC`], which is far enough that no
/// scenario's copy can have its source and destination ranges overlap, so a
/// measured copy is never quietly turned into an aliasing one. Fixing the
/// address also keeps two scenarios comparable: the addresses are not part of
/// what varies between them.
pub const DST: i64 = 65536;

/// The record name every scenario's empty allocator is published under.
///
/// This is the do-nothing counterpart to [`ALLOCATOR`]: same call shape, no
/// work in the body. Measuring against it is how the cost of the allocator
/// body is separated from the cost of reaching it.
pub const EMPTY: &str = "shape/allocator-empty";

/// The number of counts one image header carries.
///
/// A generator that answers only a length has nowhere to report what it
/// removed, so the counts travel in the emitted image's own header. Fourteen
/// is the number of counters the passes in this crate publish, and the reader
/// and the writer both size their block from this one declaration so a
/// mismatch is impossible.
pub const FIELDS: usize = 14;

/// The step index that names no step.
///
/// Steps are addressed by `u32` index into one flat array, so the sentinel
/// has to be a `u32` that no real index can take. `u32::MAX` is that value:
/// the array would have to hold 2^32 steps to reach it, which the container
/// limits already forbid. Using an in-band sentinel rather than `Option<u32>`
/// keeps a step edge four bytes wide.
pub const NO_STEP: u32 = u32::MAX;

/// The guest linear address every scenario reads its input from.
///
/// It is one 4 KiB page in, so the region never starts at zero -- a null
/// guest pointer stays distinguishable from a valid one -- and it is page
/// aligned, so a copy out of it is not measuring an unaligned head. Fixing
/// the address keeps scenarios comparable to each other.
pub const SRC: i64 = 4096;

/// The record name every scenario's trampoline is published under.
///
/// The trampoline is the indirect thunk a scenario calls through rather than
/// calling [`ALLOCATOR`] directly, which is what makes the call site
/// unresolvable at compile time. It is named separately so a pass can be
/// aimed at the thunk without touching the allocator behind it.
pub const TRAMPOLINE: &str = "shape/allocator-thunk";

/// The iteration count every thousandfold scenario runs its body for.
///
/// The paired scenarios in this crate come as a single-turn body and a
/// repeated one, and a thousand turns is what lifts the repeated body clear
/// of measurement noise while still finishing fast enough to run in a test.
/// Sharing one count keeps every pair scaled by the same factor, so the two
/// measurements divide cleanly.
pub const TURNS: u32 = 1000;
