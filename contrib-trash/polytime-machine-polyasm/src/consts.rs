//! Every constant this crate defines.
//!
//! A value has one declaration and one place to read why it holds. Nothing
//! about the PolyASM wire format is restated here: an opcode tag, an operand
//! schema, a section kind and a register-set width are `polyasm-format`'s to
//! define, and this module names only what encoding *policy* this machine
//! chose, which the specification leaves to the producer.

/// The first ASCII decimal digit.
///
/// A record's name is its ordinal spelled in decimal, and a digit's byte is
/// this plus its value.
pub(crate) const ASCII_DIGIT_ZERO: u8 = b'0';

/// The radix a record ordinal is spelled in.
///
/// Ten, by the definition of the notation rather than by any choice here.
pub(crate) const DECIMAL_RADIX: u32 = 10;

/// How many bytes a transfer's displacement operand occupies.
///
/// Four, written as the size of the type the displacement is spelled in so
/// that widening that type carries the patch site with it. A branch is
/// written before its target has an address and the displacement is filled in
/// once the record's instructions all have one, so the number the writer
/// reserves and the number the patch covers are one statement, one literal.
pub(crate) const DISPLACEMENT_BYTES: usize = ::core::mem::size_of::<i32>();

/// The record a container declares as its entry when nothing says otherwise.
///
/// Zero, because a machine is handed records by ordinal and the first one it
/// is asked to open is the one a run reaches first unless a caller says
/// otherwise. The linker stops with an error at a container whose entry
/// names no defined record, so this is a default, with no guess kept by the
/// encoder.
pub const ENTRY_RECORD: u32 = 0;

/// Guest memory bytes the emitted container declares.
///
/// One WebAssembly page, which is what a body that allocates nothing needs,
/// and the container header stops at zero. Anything larger is the guest's to
/// ask for through the option rather than something an encoder decides for
/// it. It is declared in bytes because the header is: there is one unit for
/// the size of a memory and no second one that has to agree with it.
pub const MEMORY_BYTES: u64 = 64 << 10;

/// How many operand bytes one instruction leaves for a distance to come.
///
/// Zero, for every instruction but a transfer. It is a count, and a writer
/// handed it writes the operand runs it was given and stops, where one handed
/// a transfer's four leaves that many zero bytes behind them for
/// [`crate::emit::PolyasmMachine`] to fill once the landing is known.
pub(crate) const NOTHING_RESERVED: usize = 0;

/// The source-record count the emitted container's header carries.
///
/// This machine writes bytecode from directives, with zero source units, so
/// the image carries an empty source table. The empty count is a value, so it
/// is a constant here.
pub(crate) const NO_SOURCES: u32 = 0;

/// The bytes one instruction's opcode tag occupies ahead of its operands.
///
/// `polyasm_format`'s instruction stream writes the opcode tag as a
/// little-endian `u16` and the operands directly after it, so every operand
/// offset and every advance this machine writes counts from here. It is an
/// encoding fact of the format, outside this machine's choices.
pub(crate) const OPCODE_TAG_BYTES: u16 = 2;

/// Virtual bytes between one instruction's start and its operands.
///
/// PolyASM frames each instruction independently and lets the producer say
/// how wide the opcode is; two bytes is that width, because a wire tag is a
/// `u16`. It is the same figure the emitting half writes and the same figure
/// the LLVM frontend writes, so a record encoded by a backend's directives,
/// one encoded by a frontend through [`crate::body`], and the stub this crate
/// synthesises for a record nothing opened all measure their program counters
/// in the same unit.
pub const OPERAND_OFFSET: u16 = 2;

/// Byte alignment every emitted record is given.
///
/// One, because PolyASM frames each instruction independently: a record needs
/// no alignment of its own and asking for one only pads the image.
pub const RECORD_ALIGNMENT: u32 = 1;

/// How many bytes one synthesised record name takes.
///
/// The prefix and every digit, always: a record name is fixed width because
/// the format demands that function names ascend strictly, and a variable
/// width spelling puts record ten before record two. Reading the width off
/// the two constants below is what keeps the buffer and the writer from
/// disagreeing.
pub const RECORD_NAME_BYTES: usize =
    RECORD_NAME_PREFIX_BYTES + RECORD_NAME_DIGITS;

/// How many digits a record ordinal's decimal spelling takes.
///
/// Ten, which is what `u32::MAX` needs, and every name uses all ten. The
/// padding carries meaning: the format stops at an image whose function names
/// leave ascending order, and a fixed width alone makes decimal order and
/// lexicographic order the same order.
pub(crate) const RECORD_NAME_DIGITS: usize = 10;

/// The byte one synthesised record name begins with.
///
/// A letter, because a name whose first byte is a digit reads as a number
/// wherever the name is read back, and `r` for the thing being named: this
/// crate calls a body a record everywhere else. The wire format asks only
/// that the names ascend, which the ten padded digits after this answer.
pub(crate) const RECORD_NAME_PREFIX: u8 = b'r';

/// How many bytes stand before a record name's digits.
///
/// One, for [`RECORD_NAME_PREFIX`]. Named so that the digit loop reads as an
/// offset past the prefix, with no bare one in an addition.
pub(crate) const RECORD_NAME_PREFIX_BYTES: usize = 1;

/// Registers a PolyASM operand byte names.
///
/// PolyASM spells a register set as one machine word of bits, so the file is
/// exactly that word wide; the width is imported rather than restated.
pub(crate) const REGISTER_LIMIT: usize =
    ::polytime_core::portable::abi::REGISTER_SET_WIDTH;

/// The byte every high byte of a negative immediate carries.
///
/// All ones, which is what two's complement puts above the sign of a value
/// that is widened. Narrowing an immediate is lossless exactly when every
/// byte past the width already reads as the sign, so this is the byte those
/// bytes are compared against, a pattern rather than a bound.
pub(crate) const SIGN_EXTENSION_BYTE: u8 = 0xff;

/// The operand bytes the widest instruction this machine writes occupies.
///
/// Operands are spelled into one stack buffer and then copied into the
/// caller's arena, so the buffer is at least as wide as the widest
/// [`::polyasm_format::executable::OperandLayout`] this machine emits.
/// Twenty-four bytes covers that widest schema; sizing it as a constant
/// rather than per instruction is what keeps the emitter free of a heap,
/// which matters because a machine is hardware as often as software and
/// hardware has none.
///
/// Public because [`crate::select::encode`] is: its buffer parameter is an
/// array of exactly this length, and a caller outside this crate names the
/// number to call the encoder at all, rather than writing the operand bytes
/// itself, which is the second reading of the wire format this crate exists
/// to prevent.
pub const SCRATCH: usize = 24;

/// The widest operand run a packet row spells.
///
/// Seven: a range names three registers and a four-byte length, and every
/// other packet schema spells fewer.
pub const PACKET_ROW_BYTES: usize = 7;

/// The integer registers of the machine [`crate::PolyasmMachine`] holds
/// by default.
pub(crate) const OFFER_REGISTERS: usize = 32;

/// The code bytes of the machine [`crate::PolyasmMachine`] holds by
/// default.
pub(crate) const OFFER_CODE: usize = 4096;

/// The steps one record of the machine [`crate::PolyasmMachine`] holds by
/// default.
pub(crate) const OFFER_STEPS: usize = 256;
