//! Every constant this crate defines.
//!
//! Isolated here so that a value the walk agrees on has one declaration and
//! one place to read why it holds.

/// The most jump-table arms one step's table is read for by default.
///
/// Two hundred and fifty-six. A table is the one operand whose length the
/// program decides, so it is read into a buffer the caller bounds, and a
/// ceiling that no real switch reaches is what keeps a proof from being
/// declined for the size of a buffer rather than for the shape of a body. A
/// table wider than this is not read further and the record is declined,
/// because an arm nobody looked at cannot be said to go forward.
pub const MAX_TABLE_ARMS: usize = 256;

/// Whether this check states anything at all by default.
///
/// True. A check that is assembled is a check that was asked for, so the
/// default is to answer; turning it off is how a caller asks what a build with
/// no proof does, which is what a benchmark gets for free by assembling no
/// plugin at all.
pub const PROVED: bool = true;
