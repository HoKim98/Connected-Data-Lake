//! Every constant this crate defines.
//!
//! Isolated here so that a value has one declaration and one place to read why
//! it holds. Each is re-exported from the module that owns its subject, so no
//! public path changes by living here.

/// How many bytes one byte-wide extension keeps.
///
/// The extension steps are named by the width they keep, and the widths are
/// read in a `match` where a pattern can only be a constant, so each width
/// has a name that says which unit it counts.
pub const BYTE_WIDTH: u32 = 1;

/// How many bytes one half-word extension keeps.
pub const HALF_WORD_WIDTH: u32 = 2;

/// How many bytes one word-wide extension keeps.
pub const WORD_WIDTH: u32 = 4;
