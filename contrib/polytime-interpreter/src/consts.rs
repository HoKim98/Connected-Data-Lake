//! Every constant this crate defines.
//!
//! Isolated here so that a value has one declaration and one place to read why
//! it holds. Each is re-exported from the module that owns its subject, so no
//! public path changes by living here.

/// Access widths of the ordinary `o32` suite, indexed by its local opcode.
///
/// Six loads then four stores, and every other addressing mode repeats the
/// same local order -- which is what lets one table serve all of them and why
/// the order is the encoding's rather than a choice made here. A width and its
/// position are the same fact, so writing the widths inline at the one use
/// would put the encoding's layout somewhere no other reader would look for
/// it.
pub(crate) const ACCESS_BYTES: [usize; 10] = [1, 1, 2, 2, 4, 8, 1, 2, 4, 8];

/// How many float-to-integer conversions one conversion group holds.
///
/// Eight, because the group is every combination of source width, destination
/// width and signedness: two by two by two. The trapping group and its
/// saturating twin are each this wide, so the figure is both the group's size
/// and the distance between the two groups' first opcodes.
pub(crate) const CONVERSIONS: u32 = 8;

/// The first opcode of the trapping float-to-integer group.
///
/// The group is [`CONVERSIONS`] wide and contiguous, so an opcode's offset
/// from here names the source width, the destination width and the signedness
/// together. The value is a position in the encoding, not a number chosen
/// here.
pub(crate) const FIRST_INTEGER_FROM_FLOAT: u32 = 70;

/// The first opcode of the saturating twin of that group.
///
/// Exactly [`CONVERSIONS`] past [`FIRST_INTEGER_FROM_FLOAT`], so the same
/// offset arithmetic serves both and a conversion differs from its twin only
/// in what it does out of range -- trap, or clamp.
pub(crate) const FIRST_SATURATING_FROM_FLOAT: u32 = 78;

/// The width that separates a single-precision float access from a
/// double-precision one.
///
/// Four bytes. A float access carries no bank or width in its operands, so the
/// byte count is the only thing that says which half of a register slot the
/// value occupies -- see the float load and store paths, which branch on
/// exactly this.
pub(crate) const FLOAT32_BYTES: usize = 4;
