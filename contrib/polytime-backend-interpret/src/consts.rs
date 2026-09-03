//! Every constant this crate defines.
//!
//! The tuning an interpreted run is bounded by. Each is a default an option
//! points at, so a caller that wants another says so on the command line and
//! a refusal names a number the caller chose.

/// Which slot of a memory access names the address it reaches.
///
/// The second, in every one of the three address families.
/// `polyasm_format::bank`'s
/// `an_access_names_its_value_in_the_file_the_value_belongs_to` is where that
/// is held true for all eighty-nine of them, and it is what makes this a
/// reading of the registry, and no number this crate settled on its own. A
/// guarded access names its bound and its guest address in the two slots after
/// this one; the base stays here, so a reader never has to know which family it
/// is holding to find it.
pub const ADDRESS_SLOT: usize = 1;

/// How many registers the widest call that carries its own arguments names.
///
/// Four, which is the widest `RegistersTarget` the format spells for a call.
/// It is a ceiling on a fixed array and not a count of anything: how many
/// registers one call names is read off that call's own operand schema, and
/// this only says how many the array holding them has room for.
pub const ARGUMENT_WINDOW: usize = 4;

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

/// Which slot of a memory access names the value it moves.
///
/// The first, and the file that value lives in is whichever
/// [`::polyasm_format::executable::Opcode::banks`] declares for that slot: an
/// integer access names the integer file there, a floating one the floating
/// file and a vector one the vector file. Reading this slot out of the integer
/// file unconditionally is what made every floating load write a whole number
/// into the register beside the one the guest meant, so the slot is named here
/// and the bank is asked of the registry.
pub const VALUE_SLOT: usize = 0;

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

/// Where a thirty-two bit float keeps its sign.
///
/// The top bit, which is what a negation flips and a magnitude clears. It is
/// spelled as a mask rather than reached through arithmetic because a sign is
/// one bit: flipping it is exact for every value a register can hold, and a
/// subtraction from zero answers the wrong thing at a negative zero and at
/// every NaN.
pub const NARROW_FLOAT_SIGN: u64 = 0x8000_0000;

/// Where a sixty-four bit float keeps its sign.
///
/// The wide counterpart of [`NARROW_FLOAT_SIGN`], for the same reason.
pub const WIDE_FLOAT_SIGN: u64 = 0x8000_0000_0000_0000;
