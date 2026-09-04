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
/// reserves and the number the patch covers are one statement rather than two
/// literals that could drift apart.
pub(crate) const DISPLACEMENT_BYTES: usize = ::core::mem::size_of::<i32>();

/// The record a container declares as its entry when nothing says otherwise.
///
/// Zero, because a machine is handed records by ordinal and the first one it
/// is asked to open is the one a run reaches first unless a caller says
/// otherwise. A container whose entry names no defined record is refused by
/// the linker, so this is a default, with no guess kept by the encoder.
pub const ENTRY_RECORD: u32 = 0;

/// Guest memory bytes the emitted container declares.
///
/// One WebAssembly page, which is what a body that allocates nothing needs,
/// and the container header refuses zero. Anything larger is the guest's to
/// ask for through the option rather than something an encoder decides for
/// it. It is declared in bytes because the header is: there is one unit for
/// the size of a memory and no second one that has to agree with it.
pub const MEMORY_BYTES: u64 = 64 << 10;

/// How many operand bytes one instruction leaves for a distance to come.
///
/// None, for every instruction but a transfer. It is a count and not a
/// sentinel: a writer that is handed this writes the operand runs it was
/// given and stops, where one handed a transfer's four leaves that many zero
/// bytes behind them for [`crate::emit::PolyasmMachine`] to fill once the
/// landing is known.
pub(crate) const NOTHING_RESERVED: usize = 0;

/// The source-record count the emitted container's header carries.
///
/// This machine writes bytecode from directives and not from a source unit,
/// so the image genuinely carries no source table. An empty count read
/// honestly is a value, so it is a constant here.
pub(crate) const NO_SOURCES: u32 = 0;

/// The bytes one instruction's opcode tag occupies ahead of its operands.
///
/// `polyasm_format`'s instruction stream writes the opcode tag as a
/// little-endian `u16` and the operands directly after it, so every operand
/// offset and every advance this machine writes counts from here. It is an
/// encoding fact of the format and not a choice this machine makes.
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
/// Ten, which is what `u32::MAX` needs, and every name uses all ten. Padding
/// is not decoration here: `verify_names` refuses an image whose function
/// names do not ascend, and only a fixed width makes decimal order and
/// lexicographic order the same order.
pub(crate) const RECORD_NAME_DIGITS: usize = 10;

/// The byte one synthesised record name begins with.
///
/// A letter, because a name whose first byte is a digit is not an identifier
/// anywhere the name is read back, and `r` for the thing being named: this
/// crate calls a body a record everywhere else. Nothing about the wire format
/// asks for it; the format asks only that the names ascend, which the ten
/// padded digits after this answer.
pub(crate) const RECORD_NAME_PREFIX: u8 = b'r';

/// How many bytes stand before a record name's digits.
///
/// One, for [`RECORD_NAME_PREFIX`]. Named so that the digit loop reads as an
/// offset past the prefix, with no bare one in an addition.
pub(crate) const RECORD_NAME_PREFIX_BYTES: usize = 1;

/// Registers a PolyASM operand byte may name.
///
/// PolyASM spells a register set as one machine word of bits, so the file is
/// exactly that word wide; the width is imported rather than restated.
pub(crate) const REGISTER_LIMIT: u8 =
    match u8::try_from(::polytime_core::portable::abi::REGISTER_SET_WIDTH) {
        Ok(width) => width,
        Err(_) => REGISTER_LIMIT_FALLBACK,
    };

/// The register file width used where the ABI's own does not fit an operand.
///
/// An operand byte names a register, so a file wider than a byte is one this
/// machine could not spell at all. The ABI's width is thirty-two and has never
/// been otherwise, so this is unreachable in practice; it exists because a
/// `const` cannot refuse, and it is the narrowest honest answer, every register
/// this machine can name.
pub(crate) const REGISTER_LIMIT_FALLBACK: u8 = u8::MAX;

/// The byte every high byte of a negative immediate carries.
///
/// All ones, which is what two's complement puts above the sign of a value
/// that is widened. Narrowing an immediate is only lossless when every
/// byte past the width already reads as the sign, so this is the byte those
/// bytes are compared against and not a maximum anything is bounded by.
pub(crate) const SIGN_EXTENSION_BYTE: u8 = 0xff;

/// The operand bytes the widest instruction this machine writes occupies.
///
/// Operands are spelled into one stack buffer and then copied into the
/// caller's arena, so the buffer has to be at least as wide as the widest
/// [`::polyasm_format::executable::OperandLayout`] this machine emits.
/// Twenty-four bytes covers that widest schema; sizing it as a constant
/// rather than per instruction is what keeps the emitter free of a heap,
/// which matters because a machine can be hardware and hardware has none.
///
/// Public because [`crate::select::encode`] is: its buffer parameter is an
/// array of exactly this length, so a caller outside this crate that could
/// not name the number could not call the encoder at all and would write the
/// operand bytes itself, which is the second reading of the wire format this
/// crate exists to prevent.
pub const SCRATCH: usize = 24;
