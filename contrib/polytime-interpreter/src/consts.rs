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

/// How many opcodes one ordinary access block holds.
///
/// Ten: six loads then four stores. Every addressing mode repeats the same
/// block, so folding an ordinary access ordinal by this figure names its
/// position inside whichever mode it belongs to, and that position is what
/// [`ACCESS_BYTES`] is indexed by.
pub(crate) const ACCESS_GROUP: u32 = 10;

/// What separates a big-endian access ordinal from the ordinary local
/// position that extends the loaded value the same way.
///
/// The big-endian suite drops the two byte-wide accesses the ordinary suite
/// opens with, so its first opcode extends exactly like the third ordinary
/// one. Subtracting this reaches that ordinary position; it is a distance
/// between two encodings rather than an opcode of either.
pub(crate) const BIG_ENDIAN_LOCAL_BIAS: u32 = 11;

/// How many float-to-integer conversions one conversion group holds.
///
/// Eight, because the group is every combination of source width, destination
/// width and signedness: two by two by two. The trapping group and its
/// saturating twin are each this wide, so the figure is both the group's size
/// and the distance between the two groups' first opcodes.
pub(crate) const CONVERSIONS: u32 = 8;

/// How many registers an `epipe` host call reads as its arguments.
///
/// Three, which is the whole of that call's signature: it is served from the
/// register file directly rather than through the descriptor table, so the
/// count is stated here instead of being read back from a descriptor.
pub(crate) const EPIPE_ARGUMENTS: usize = 3;

/// The first primary ordinal of the ordinary access group.
///
/// The four addressing modes follow contiguously from here, each an
/// [`ACCESS_GROUP`]-wide block, so an access's distance from this ordinal
/// names its mode and its width together.
pub(crate) const FIRST_ACCESS: u32 = 128;

/// The first primary ordinal of the register-against-constant branch group.
///
/// The group is dense from here, so an ordinal's distance from this one names
/// the comparison and the immediate's width together. It is written here
/// rather than at the one use so that the dispatch that bounds the range and
/// the arithmetic that decodes it read the same number.
pub(crate) const FIRST_BRANCH_IMMEDIATE: u32 = 24;

/// The first primary ordinal of the direct call group.
///
/// A direct call's arity is its distance from here: the group runs from a
/// call passing nothing to one passing four arguments, so the ordinal and the
/// number of argument registers moved are the same fact.
pub(crate) const FIRST_CALL: u32 = 2;

/// The first secondary ordinal of the double-precision comparison group.
///
/// The four orderings repeat once per width, so this is where the
/// single-precision block ends and the double-precision one begins; a
/// comparison's distance from its own width's first ordinal names the
/// ordering.
pub(crate) const FIRST_DOUBLE_COMPARE: u32 = 54;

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

/// The first secondary ordinal of the single-precision comparison group.
///
/// Paired with [`FIRST_DOUBLE_COMPARE`]: the two blocks are adjacent and
/// equally wide, and an ordinal below the second belongs to the first.
pub(crate) const FIRST_SINGLE_COMPARE: u32 = 50;

/// The width that separates a single-precision float access from a
/// double-precision one.
///
/// Four bytes. A float access carries no bank or width in its operands, so the
/// byte count is the only thing that says which half of a register slot the
/// value occupies -- see the float load and store paths, which branch on
/// exactly this.
pub(crate) const FLOAT32_BYTES: usize = 4;

/// How many arguments one descriptor-driven host call may carry.
///
/// Eight, the width of the buffer they are marshalled into. A descriptor
/// declaring more is refused rather than truncated, so the ceiling and the
/// buffer are the same number in one place.
pub(crate) const HOST_CALL_ARGUMENTS: usize = 8;

/// The register a host call leaves its result in.
///
/// The first integer register, which is where the calling convention puts
/// every returned scalar; naming it here keeps the three host-call return
/// paths from each spelling the position separately.
pub(crate) const RESULT_REGISTER: u8 = 0;

/// How many callee-saved registers one frame instruction's mask can name.
///
/// Sixteen, one bit per register in the saved set, which is why the mask is
/// walked bit by bit and why a set bit's position is the only thing that
/// says which register a slot belongs to.
pub(crate) const SAVED_REGISTERS: usize = 16;

/// The first register of the callee-saved set.
///
/// A mask bit's position is added to this to name a register, so the base and
/// the mask width together are the whole of the correspondence between a
/// spill slot and the register it holds.
pub(crate) const SAVED_REGISTER_BASE: usize = 16;

/// How many bytes one callee-saved spill slot occupies.
///
/// A whole register, because the mask names registers rather than halves of
/// them: a narrower slot would restore a register from a neighbour's bytes.
pub(crate) const SAVED_SLOT_BYTES: usize = 8;
