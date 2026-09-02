//! Every constant this crate defines.
//!
//! The tuning an interpreted run is bounded by. Each is a default an option
//! points at, so a caller that wants another says so on the command line and
//! a refusal names a number the caller chose.

/// How many bytes one byte-wide memory access moves.
///
/// The access widths PolyASM names are counted in bytes, and this is the
/// narrowest of them. Named because the widths are read in a `match`, where
/// a pattern can only be a constant and a bare `1` would say nothing about
/// which unit it counts.
pub const BYTE_WIDTH: u32 = 1;

/// How many bytes one half-word memory access moves.
///
/// Two, for the same reason [`BYTE_WIDTH`] is one: the unit is bytes and the
/// pattern has to name it.
pub const HALF_WORD_WIDTH: u32 = 2;

/// How many registers one host call is handed by default.
///
/// Eight, which is what the PolyASM calling convention passes integer
/// arguments in. A host call reads that many of the lowest registers and
/// writes its answers back over them, which is the convention spelled rather
/// than a marshalling this crate invented.
pub const HOST_ARGUMENTS: u32 = 8;

/// The bits of a register a 32-bit step reads.
///
/// PolyASM's 32-bit steps take the low half of a 64-bit register and leave
/// the high half out of the operation entirely, so a comparison that is
/// spelled 32-bit masks both operands with this before it reads them.
pub const LOW_WORD_MASK: u64 = 0xffff_ffff;

/// How this backend names the way it reaches a body.
///
/// It steps one, which is the whole of the difference between it and every
/// other backend: nothing is opened, nothing is emitted, and the body is
/// performed where it stands.
pub const NAME: &str = "stepped";

/// How many arguments one host call may carry at once.
///
/// Sixteen, which is past what any calling convention in this tree passes in
/// registers. It bounds a buffer on the stack so that a host call allocates
/// nothing, and a request past it is refused rather than truncated.
pub const WIDEST_HOST_CALL: usize = 16;

/// How many bytes one word-wide memory access moves.
///
/// Four, which is the widest access that is still narrower than a register
/// and therefore the widest one a signed load has to widen.
pub const WORD_WIDTH: u32 = 4;
