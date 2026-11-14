//! Every constant of this crate.

/// The bytes between the [`Native`] words and the bits of the globals below
/// them: half a page of the host, which keeps the bits off the offsets in a
/// page of the frames right below the top of a stack on a page bound.
///
/// [`Native`]: crate::machine::Native
pub const GAP: u64 = 2048;

/// The bytes one page of linear memory spans.
pub const PAGE: u64 = 65536;
