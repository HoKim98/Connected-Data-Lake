//! Every constant this crate defines.
//!
//! A value has one declaration and one place to read why it holds. Nothing
//! about the PolyASM wire format is restated here: an opcode tag, an operand
//! schema, a section kind and a register-set width are `polyasm-format`'s to
//! define, and this module names only what encoding *policy* this machine
//! chose, which the specification leaves to the producer.

/// The record a container declares as its entry when nothing says otherwise.
///
/// Zero, because a machine is handed records by ordinal and the first one it
/// is asked to open is the one a run reaches first unless a caller says
/// otherwise. A container whose entry names no defined record is refused by
/// the linker, so this is a default rather than a guess the encoder keeps.
pub const ENTRY_RECORD: u32 = 0;

/// Guest memory pages the emitted container declares.
///
/// One page is what a body that allocates nothing needs, and the container
/// header refuses zero. Anything larger is the guest's to ask for through the
/// option rather than something an encoder decides for it.
pub const MEMORY_PAGES: u32 = 1;

/// The step ordinal that names no landing.
///
/// A transfer is written before the step it names has been directed, so the
/// note it leaves behind has to hold a "not yet known" ordinal in the same
/// `u32` a real ordinal occupies. `u32::MAX` is that value: a record would
/// have to hold 2^32 directed steps to reach it, which the format's own
/// limits already forbid, so no real landing can be mistaken for the
/// sentinel and no extra byte is spent carrying an `Option`.
pub const NO_STEP: u32 = u32::MAX;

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
pub const RECORD_NAME_BYTES: usize = 1 + RECORD_NAME_DIGITS;

/// How many digits a record ordinal's decimal spelling takes.
///
/// Ten, which is what `u32::MAX` needs, and every name uses all ten. Padding
/// is not decoration here: `verify_names` refuses an image whose function
/// names do not ascend, and only a fixed width makes decimal order and
/// lexicographic order the same order.
pub(crate) const RECORD_NAME_DIGITS: usize = 10;

/// The byte a synthesised record name begins with.
///
/// A machine is handed ordinals and never names -- the directive stream a
/// backend issues carries no symbol -- so a name has to be made, and it has
/// two jobs beyond being unique. It must sort before every host-call name the
/// image imports, because the format refuses functions whose names do not
/// ascend and the records have to hold the low indices a call names; every
/// registered host call begins with a lowercase letter, and this is upper
/// case, which is below all of them. And it must be a name no memory helper
/// answers to, because `MemoryHelper::named` reads a record's name and a body
/// accidentally called `memcpy` would be taken for the helper.
pub(crate) const RECORD_NAME_PREFIX: u8 = b'R';

/// Registers a PolyASM operand byte may name.
///
/// PolyASM spells a register set as one machine word of bits, so the file is
/// exactly that word wide; the width is imported rather than restated.
pub(crate) const REGISTER_LIMIT: u8 =
    ::polytime_portable::portable::abi::REGISTER_SET_WIDTH as u8;

/// The operand bytes the widest instruction this machine writes occupies.
///
/// Operands are spelled into one stack buffer and then copied into the
/// caller's arena, so the buffer has to be at least as wide as the widest
/// [`::polyasm_format::executable::OperandLayout`] this machine emits.
/// Twenty-four bytes covers that widest schema; sizing it as a constant
/// rather than per instruction is what keeps the emitter free of a heap,
/// which matters because a machine may be hardware and hardware has none.
pub(crate) const SCRATCH: usize = 24;
