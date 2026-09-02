//! Every constant this crate defines.
//!
//! Isolated here so that a value has one declaration and one place to read why
//! it holds. Each is re-exported from the module that owns its subject, so no
//! public path changes by living here.

/// How many bits one byte holds.
///
/// Eight. It is named because a width in bytes becomes a width in bits at
/// several points in lowering, and a bare `8` beside a byte count reads as
/// either a scale or a width.
pub(crate) const BITS_PER_BYTE: usize = 8;

/// The widest value the lowering's range lattice can bound.
///
/// Sixty-four, because a `ValueRange` states its bounds as a pair of [`u64`]
/// and cannot describe a value wider than one. A wider PolyASM type is tracked
/// at this width, where the range spans everything and proves nothing, which
/// is the only sound answer a narrower lattice can give about a wider value.
pub(crate) const LATTICE_BITS: u8 = 64;
