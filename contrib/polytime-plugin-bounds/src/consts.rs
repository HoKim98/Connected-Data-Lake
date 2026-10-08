//! Every constant this crate defines.
//!
//! Isolated here so that a value has one declaration and one place to read why
//! it holds. Each is re-exported from the module that owns its subject, so no
//! public path changes by living here.

/// The widest access, in bytes, a bound test is built at by default.
///
/// A bound test compares a cell's last byte against a window's end, so the
/// ceiling is the widest cell the lowering knows how to place. Sixty-four
/// bytes is the widest vector cell PolyASM names, so a wider access is one
/// every machine in this project leaves unproduced, and the check stops it.
/// It is stated once here because the declaration and the constructor both
/// need it and one value keeps the parsed default equal to the constructed
/// one.
pub const DEFAULT_MAX_ACCESS_BYTES: u32 = 64;
