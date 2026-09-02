//! Every constant this crate defines.
//!
//! Isolated here so that a value has one declaration and one place to read why
//! it holds. Each is re-exported from the module that owns its subject, so no
//! public path changes by living here.

/// The widest access, in bytes, a bound test is built at by default.
///
/// A bound test compares a cell's last byte against a window's end, so the
/// ceiling is the widest cell the lowering knows how to place. Sixty-four
/// bytes is the widest vector cell PolyASM names, so a wider access is one no
/// machine in this project can produce and is refused rather than admitted
/// bare. It is stated once here because the declaration and the [`Default`]
/// impl both need it and a drift between them would make the parsed default
/// differ from the constructed one.
pub const DEFAULT_MAX_ACCESS_BYTES: u32 = 64;
