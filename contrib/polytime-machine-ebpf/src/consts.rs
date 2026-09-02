//! Every constant this crate defines.
//!
//! All of it is the eBPF instruction encoding, which is a fixed sixty-four-bit
//! word: an opcode byte, one byte holding two register nibbles, a signed
//! sixteen-bit offset and a signed thirty-two-bit immediate. An opcode byte is
//! not one number but three fields added together -- a class in the low three
//! bits, a source selector, and an operation or a size and a mode in the high
//! nibble -- so the components are named here and each site adds the ones it
//! means. Naming the combinations instead would hide which field a spelling
//! actually varies.
//!
//! Nothing here restates a PolyASM number. Every PolyASM constant this machine
//! reads comes from `polyasm-format`, which is where the bytecode
//! specification lives.
//!
//! The module is public because the instruction set is not this machine's
//! alone: userspace BPF runs the same words under none of the verifier's
//! restrictions, so the crate that spells it reads these encodings from here
//! rather than restating them, and the two machines cannot drift apart.

/// The instruction class of a thirty-two-bit arithmetic step.
///
/// `BPF_ALU`. A thirty-two-bit step zero-extends its result into the whole
/// register, which is what makes it the right spelling for a PolyASM
/// thirty-two-bit family and not merely a narrower one.
pub const ALU32: u8 = 0x04;

/// The instruction class of a sixty-four-bit arithmetic step.
///
/// `BPF_ALU64`. eBPF holds a sixty-four-bit word in every register, so this is
/// the class a PolyASM sixty-four-bit family lands on.
pub const ALU64: u8 = 0x07;

/// The atomic immediate that names a compare-and-swap.
///
/// `BPF_CMPXCHG`. It carries its own fetch bit, so it is spelled as one
/// number rather than composed from [`ATOMIC_FETCH`].
pub const ATOMIC_CMPXCHG: i32 = 0xf1;

/// The atomic modifier that makes a read-modify-write answer its old value.
///
/// `BPF_FETCH`, carried in the immediate beside the operation. Without it the
/// step writes memory and answers nothing, which is what a PolyASM atomic
/// naming no destination wants.
pub const ATOMIC_FETCH: i32 = 0x01;

/// The atomic immediate that names an unconditional exchange.
///
/// `BPF_XCHG`. It always answers the old value, so its number already carries
/// the fetch bit.
pub const ATOMIC_XCHG: i32 = 0xe1;

/// Whether every loop in a body must be shown to end before it is taken.
///
/// True, and it is the whole of what a verifier is. The kernel walks every
/// reachable path and refuses a program whose walk it cannot finish, so a body
/// with a loop nobody bounded is refused at load. Stating it here rather than
/// discovering it there is what makes a placement a decision instead of an
/// attempt, and it is read into
/// [`::polytime_core::capability::Capabilities::bounded_loops`].
pub const BOUNDED_LOOPS: bool = true;

/// How deep an eBPF program may call before the kernel verifier refuses it.
///
/// Eight, which is `MAX_CALL_FRAMES`. It is a property of the verifier rather
/// than of the instruction set, and it is stated in
/// [`::polytime_core::capability::Windows::call_depth_limit`] so that a
/// backend learns it before it walks rather than by being refused.
pub const CALL_DEPTH_LIMIT: u32 = 8;

/// The source nibble a call carries when it enters another record.
///
/// `BPF_PSEUDO_CALL`. It is what tells the verifier that the immediate is a
/// relative instruction displacement to a body in the same program rather
/// than a kernel helper number.
pub const CALL_PSEUDO: u8 = 0x01;

/// The eBPF register that holds the frame pointer.
///
/// Ten, and it is read-only: the verifier refuses any instruction that writes
/// it. That is why a guest register may never be mapped onto it, and why this
/// machine holds ten rather than eleven guest registers.
pub const FRAME_POINTER: u8 = 10;

/// The bytes one ordinary eBPF instruction occupies.
///
/// Eight, and fixed: eBPF has exactly one instruction width apart from the
/// wide load, so a branch displacement counts instructions rather than bytes
/// and an instruction index is a byte offset divided by this.
pub const INSTRUCTION_BYTES: usize = 8;

/// How many instructions one eBPF program may hold.
///
/// One million, which is the kernel verifier's `BPF_COMPLEXITY_LIMIT_INSNS`:
/// the ceiling on how many instructions it will walk before it gives up and
/// rejects the program. It is a verifier budget rather than an instruction
/// set limit, which is why it is a default a caller may lower rather than a
/// number this machine holds anyone to.
pub const INSTRUCTION_LIMIT: u32 = 1_000_000;

/// The instruction class of a sixty-four-bit transfer.
///
/// `BPF_JMP`. Its comparisons read the whole register.
pub const JMP: u8 = 0x05;

/// The instruction class of a thirty-two-bit transfer.
///
/// `BPF_JMP32`. Its comparisons read the low half, which is what a PolyASM
/// thirty-two-bit branch means.
pub const JMP32: u8 = 0x06;

/// The instruction class of a load of an immediate.
///
/// `BPF_LD`. Only the wide constant load uses it here; every narrower
/// constant is a move.
pub const LD: u8 = 0x00;

/// The instruction class of a load from memory into a register.
///
/// `BPF_LDX`.
pub const LDX: u8 = 0x01;

/// The bytes the eBPF stack frame holds.
///
/// Five hundred and twelve, which is `MAX_BPF_STACK`. It is the whole of the
/// memory an eBPF program may address without a verifier-proven pointer, so it
/// is what this machine states as its stack window.
pub const MAX_STACK_BYTES: u32 = 512;

/// The addressing mode of an atomic access.
///
/// `BPF_ATOMIC`. Which atomic it is lives in the immediate rather than in the
/// opcode, which is why this mode needs no operation field of its own.
pub const MODE_ATOMIC: u8 = 0xc0;

/// The addressing mode of an immediate load.
///
/// `BPF_IMM`, used only by the wide constant load.
pub const MODE_IMM: u8 = 0x00;

/// The addressing mode of a plain memory access.
///
/// `BPF_MEM`: the address is a register plus the instruction's own signed
/// offset, and nothing else.
pub const MODE_MEM: u8 = 0x60;

/// The bits one register nibble occupies in the register byte.
///
/// Four. The destination sits in the low nibble and the source in the high
/// one, which is the order a little-endian reader of that byte sees them in.
pub const NIBBLE: u8 = 4;

/// The step ordinal that names no landing.
///
/// A transfer is written before the step it names has been directed, so the
/// note left behind holds a "not yet known" ordinal in the same `u32` a real
/// ordinal occupies. `u32::MAX` is that value: no record reaches 2^32 directed
/// steps, so no real landing can be mistaken for the sentinel.
pub const NO_STEP: u32 = u32::MAX;

/// The arithmetic operation `add`.
pub const OP_ADD: u8 = 0x00;

/// The arithmetic operation `and`.
pub const OP_AND: u8 = 0x50;

/// The arithmetic operation `arsh`, an arithmetic right shift.
pub const OP_ARSH: u8 = 0xc0;

/// The transfer operation `call`.
pub const OP_CALL: u8 = 0x80;

/// The arithmetic operation `div`, which is unsigned and only unsigned.
///
/// eBPF has no signed divide below the newer instruction set, which is the
/// whole reason this machine's `integer_divide` capability is not simply
/// `true`.
pub const OP_DIV: u8 = 0x30;

/// The byte-order operation `end`.
///
/// Its immediate is the width in bits and its source selector chooses which
/// order is converted to, so a byte swap is spelled here rather than as an
/// arithmetic step.
pub const OP_END: u8 = 0xd0;

/// The transfer operation `exit`.
pub const OP_EXIT: u8 = 0x90;

/// The transfer operation `ja`, an unconditional transfer.
pub const OP_JA: u8 = 0x00;

/// The transfer operation `jeq`.
pub const OP_JEQ: u8 = 0x10;

/// The transfer operation `jge`, an unsigned comparison.
pub const OP_JGE: u8 = 0x30;

/// The transfer operation `jgt`, an unsigned comparison.
pub const OP_JGT: u8 = 0x20;

/// The transfer operation `jle`, an unsigned comparison.
pub const OP_JLE: u8 = 0xb0;

/// The transfer operation `jlt`, an unsigned comparison.
pub const OP_JLT: u8 = 0xa0;

/// The transfer operation `jne`.
pub const OP_JNE: u8 = 0x50;

/// The transfer operation `jsge`, a signed comparison.
pub const OP_JSGE: u8 = 0x70;

/// The transfer operation `jsgt`, a signed comparison.
pub const OP_JSGT: u8 = 0x60;

/// The transfer operation `jsle`, a signed comparison.
pub const OP_JSLE: u8 = 0xd0;

/// The transfer operation `jslt`, a signed comparison.
pub const OP_JSLT: u8 = 0xc0;

/// The arithmetic operation `lsh`, a left shift.
pub const OP_LSH: u8 = 0x60;

/// The arithmetic operation `mod`, which is unsigned like [`OP_DIV`].
pub const OP_MOD: u8 = 0x90;

/// The arithmetic operation `mov`.
pub const OP_MOV: u8 = 0xb0;

/// The arithmetic operation `mul`.
pub const OP_MUL: u8 = 0x20;

/// The arithmetic operation `neg`, which reads and writes one register.
pub const OP_NEG: u8 = 0x80;

/// The arithmetic operation `or`.
pub const OP_OR: u8 = 0x40;

/// The arithmetic operation `rsh`, a logical right shift.
pub const OP_RSH: u8 = 0x70;

/// The arithmetic operation `sub`.
pub const OP_SUB: u8 = 0x10;

/// The arithmetic operation `xor`.
pub const OP_XOR: u8 = 0xa0;

/// How many registers eBPF names.
///
/// Eleven, `r0` through `r10`, of which [`FRAME_POINTER`] is not writable. It
/// is stated because every guest register has to land on one of the ten that
/// are, and a directive naming a wider file is refused rather than truncated.
pub const REGISTERS: u8 = 11;

/// The offset an arithmetic step carries where it is the signed one.
///
/// One. The newer instruction set spells a signed divide and a signed
/// remainder as the unsigned opcode with this in its offset field, rather
/// than as opcodes of their own, so the offset is the only thing that tells
/// `sdiv` from `div`.
pub const SIGNED: i16 = 1;

/// Whether a signed divide or remainder may be spelled at all.
///
/// False. Base eBPF has only an unsigned divide, so claiming otherwise would
/// name an instruction the kernel this machine writes for may not carry. It
/// is the default of
/// [`crate::options::BpfMachineOptions::signed_division`], which a caller
/// raises only where it knows its kernel carries the newer instruction set.
pub const SIGNED_DIVISION: bool = false;

/// The access size of one byte.
pub const SIZE_B: u8 = 0x10;

/// The access size of eight bytes.
pub const SIZE_DW: u8 = 0x18;

/// The access size of two bytes.
pub const SIZE_H: u8 = 0x08;

/// The access size of four bytes.
pub const SIZE_W: u8 = 0x00;

/// The source selector naming the instruction's own immediate.
///
/// `BPF_K`. Zero, so naming it changes no opcode expression's value; it is
/// named so that every expression says which operand form it chose.
pub const SOURCE_IMMEDIATE: u8 = 0x00;

/// The source selector naming a second register.
///
/// `BPF_X`.
pub const SOURCE_REGISTER: u8 = 0x08;

/// The instruction class of a store from a register into memory.
///
/// `BPF_STX`.
pub const STX: u8 = 0x03;

/// Whether a comparison is materialised as a three-instruction run.
///
/// True. eBPF has no instruction that writes a comparison into a register, so
/// a directive asking for one becomes a move of one, a conditional skip and a
/// move of zero. It is the default of
/// [`crate::options::BpfMachineOptions::synthesise_compares`], which a caller
/// turns off to see exactly which of them a body contains.
pub const SYNTHESISE_COMPARES: bool = true;

/// The bytes the wide immediate load occupies.
///
/// Sixteen: `lddw` is the one eBPF instruction that spans two instruction
/// slots, the second carrying the upper thirty-two bits of the constant in its
/// own immediate field. Every other field of that second slot is zero.
pub const WIDE_INSTRUCTION_BYTES: usize = 16;
