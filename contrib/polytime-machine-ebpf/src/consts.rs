//! Every constant this crate defines.
//!
//! All of it is the eBPF instruction encoding, which is a fixed sixty-four-bit
//! word: an opcode byte, one byte holding two register nibbles, a signed
//! sixteen-bit offset and a signed thirty-two-bit immediate. An opcode byte is
//! three fields added together rather than one number (a class in the low three
//! bits, a source selector, and an operation or a size and a mode in the high
//! nibble), so the components are named here and each site adds the ones it
//! means. Naming the combinations instead would hide which field a spelling
//! actually varies.
//!
//! Nothing here restates a PolyASM number. Every PolyASM constant this machine
//! reads comes from `polyasm-format`, which is where the bytecode
//! specification lives.
//!
//! The module is public because the instruction set is shared beyond this
//! machine: userspace BPF runs the same words free of the kernel checker's
//! restrictions, so the crate that spells it reads these encodings from here
//! rather than restating them, and the two machines stay in step.

/// The instruction class of a thirty-two-bit arithmetic step.
///
/// `BPF_ALU`. A thirty-two-bit step zero-extends its result into the whole
/// register, which is what makes it the right spelling for a PolyASM
/// thirty-two-bit family rather than merely a narrower one.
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
/// `BPF_XCHG`. It always answers the value the cell held, so its number
/// carries the fetch bit.
pub const ATOMIC_XCHG: i32 = 0xe1;

/// Whether the unconditional byte-swap word is spelled at all.
///
/// False, for the reason [`SIGNED_DIVISION`] is false: `bswap` is
/// [`ALU64`] with [`OP_END`] and [`SOURCE_IMMEDIATE`], and it arrived in the
/// fourth instruction set revision, so a machine writing for whichever kernel
/// a caller has leaves it unclaimed.
///
/// # What the two spellings are, and why this is more than a length
///
/// The gate [`SIGN_EXTENDING_LOADS`] opens buys instructions and changes no
/// answer. This one differs. `be` and `le` name the order the bytes are
/// to be **left in**, so each is a reversal on the host that reads numbers
/// the other way and the register unchanged on the host that already reads
/// them that way; `bswap` names the reversal itself and reverses on every
/// host. PolyASM's `Bswap16`, `Bswap32` and `Bswap64` are the reversal, so only
/// the third word says exactly what they mean.
///
/// With this gate down the emitter writes the conversion that is a reversal
/// on the kernel it is writing for, read off that target's own byte order
/// rather than assumed, which is right wherever it is loaded and needs no
/// revision beyond the first.
pub const BYTE_SWAP: bool = false;

/// The source nibble a call carries when it enters another record.
///
/// `BPF_PSEUDO_CALL`. It is what tells the kernel checker that the immediate is
/// a relative instruction displacement to a body in the same program rather
/// than a kernel helper number.
pub const CALL_PSEUDO: u8 = 0x01;

/// Whether the kernel this machine writes for reads numbers little-endian.
///
/// Asked of the target this crate is built for rather than written down. The
/// words a caller emits are handed to the `bpf()` call of the machine they
/// were emitted on, so the target's own byte order is the loading kernel's,
/// and it is the one thing that decides which of `be` and `le` reverses.
pub const LITTLE_ENDIAN_TARGET: bool = cfg_select! {
    target_endian = "little" => true,
    _ => false,
};

/// The first eBPF register a called body leaves as it found it.
///
/// Six. The calling convention is `r0` for the answer, `r1` through `r5` for
/// the arguments, and `r6` through `r9` preserved across a call, with
/// [`FRAME_POINTER`] above them. So the preserved registers are this one up
/// to the frame pointer, and the range is stated as its two ends rather than
/// as a first and a count: the top end is already named, and a count beside
/// it would be a third statement of where the file divides.
///
/// It is here rather than in the runtime beside this crate because it is the
/// instruction set's convention rather than one runtime's policy. That runtime
/// preserved nothing across a call, and upstream's `call_local` is the case
/// that says so: its callee clears these four and its caller reads one of
/// them back afterwards.
pub const FIRST_PRESERVED: u8 = 6;

/// The eBPF register that holds the frame pointer.
///
/// Ten, and it is read-only: the kernel checker fails any instruction that
/// writes it. That is why every guest register maps elsewhere, and why this
/// machine holds ten rather than eleven guest registers.
pub const FRAME_POINTER: u8 = 10;

/// The bytes one ordinary eBPF instruction occupies.
///
/// Eight, and fixed: eBPF has exactly one instruction width apart from the
/// wide load, so a branch displacement counts instructions rather than bytes
/// and an instruction index is a byte offset divided by this.
pub const INSTRUCTION_BYTES: usize = 8;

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
/// memory an eBPF program addresses without a kernel-checked pointer, so it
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

/// The addressing mode of a sign-extending memory access.
///
/// `BPF_MEMSX`: the address is formed exactly as [`MODE_MEM`] forms it, and
/// what the mode changes is the answer rather than the address, because the
/// bytes read are widened into the whole destination register by their own
/// top bit instead of by zero.
///
/// It is the fourth revision's, so this machine writes no word carrying it
/// until a caller says its kernel reads that revision, through
/// [`crate::options::BpfMachineOptions::sign_extending_loads`]. The mode is
/// named here because it is part of the encoding this
/// crate is the single statement of, and because
/// `polytime-machine-ubpf`'s decoder reads programs other writers produced and
/// says what one of these words is.
///
/// One, two and four bytes only. Eight bytes fill the register and have
/// nothing above them to widen, so the instruction set spells no such word.
pub const MODE_MEMSX: u8 = 0x80;

/// The bits one register nibble occupies in the register byte.
///
/// Four. The destination sits in the low nibble and the source in the high
/// one, which is the order a little-endian reader of that byte sees them in.
pub const NIBBLE: u8 = 4;

/// The low half of a doubled-width immediate, as the mask that names it.
///
/// eBPF spells a sixty-four bit constant as two instructions carrying a
/// thirty-two bit immediate each, so the value is split rather than
/// narrowed: this names the half the first instruction carries and the shift
/// beside it names the other. It is a field width rather than a bound, which is
/// why it is written as the mask it is.
pub const LOW_WORD_MASK: u64 = 0xffff_ffff;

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
/// whole reason this machine's `integer_divide` capability is something other
/// than a plain `true`.
pub const OP_DIV: u8 = 0x30;

/// The byte-order operation `end`.
///
/// Its immediate is the width in bits and its source selector chooses which
/// order is converted to, so a byte swap is spelled here, with no
/// arithmetic step behind it.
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

/// The comparison that holds where the two values share a set bit.
///
/// The one eBPF comparison PolyASM's registry names no step for, so nothing
/// above this machine asks for it and the emitter writes none. The runtime
/// beside it reads words other writers produced, which is where the constant
/// is needed.
pub const OP_JSET: u8 = 0x40;

/// The transfer operation `jsge`, a signed comparison.
pub const OP_JSGE: u8 = 0x70;

/// The transfer operation `jsgt`, a signed comparison.
pub const OP_JSGT: u8 = 0x60;

/// The transfer operation `jsle`, a signed comparison.
pub const OP_JSLE: u8 = 0xd0;

pub const OP_JCOND: u8 = 0xe0;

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
/// Eleven, `r0` through `r10`, of which [`FRAME_POINTER`] is read-only. It
/// is stated because every guest register has to land on one of the ten that
/// are, and a directive naming a wider file ends with an error rather than
/// truncated.
pub const REGISTERS: u8 = 11;

/// The offset an arithmetic step carries where it is the signed one.
///
/// One. The newer instruction set spells a signed divide and a signed
/// remainder as the unsigned opcode with this in its offset field, rather
/// than as opcodes of their own, so the offset is the only thing that tells
/// `sdiv` from `div`.
pub const SIGNED: i16 = 1;

/// Whether a signed divide or remainder is spelled at all.
///
/// False. Base eBPF has only an unsigned divide, so claiming otherwise would
/// name an instruction absent from the base revision of the kernel this
/// machine writes for. It
/// is the default of
/// [`crate::options::BpfMachineOptions::signed_division`], which a caller
/// raises only where it knows its kernel carries the newer instruction set.
pub const SIGNED_DIVISION: bool = false;

/// Whether a narrow load is spelled as the one word that widens it.
///
/// False, for the reason [`SIGNED_DIVISION`] is false: `BPF_MEMSX` belongs to
/// the fourth revision and this machine writes for whichever kernel a caller
/// has, so the default spelling is the load and the two shifts that follow
/// it, which every revision runs.
///
/// What raising it buys is exactly two instructions per signed narrow load
/// and nothing else. The word this names widens the bytes it read into the
/// whole register by their own top bit, and the shift pair shifts up by
/// [`WORD_BITS`] less the width and arithmetically back down, which leaves
/// the same sixty-four bits. So the two spellings are one answer at two
/// lengths, and a caller that knows its runtime reads the fourth revision
/// takes the short one.
pub const SIGN_EXTENDING_LOADS: bool = false;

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

/// The instruction class an immediate store carries.
///
/// The one memory class this machine writes no word of: PolyASM's stores name
/// a register, so a store of a constant is a constant placed and a register
/// stored. The runtime beside this machine reads words other writers produced,
/// and this is the class it reads them out of.
pub const ST: u8 = 0x02;

/// Whether a comparison is materialised as a branch-and-move run.
///
/// True. eBPF has no instruction that writes a comparison into a register, so
/// a directive asking for one becomes a conditional branch between moves of
/// zero and one. It is the default of
/// [`crate::options::BpfMachineOptions::synthesise_compares`], which a caller
/// turns off to see exactly which of them a body contains.
pub const SYNTHESISE_COMPARES: bool = true;

/// The bytes the wide immediate load occupies.
///
/// Sixteen: `lddw` is the one eBPF instruction that spans two instruction
/// slots, the second carrying the upper thirty-two bits of the constant in its
/// own immediate field. Every other field of that second slot is zero.
pub const WIDE_INSTRUCTION_BYTES: usize = 16;

/// The frame width a frame step that names none reserves.
///
/// Zero, and it is a width: PolyASM's plain
/// `PushFrame` opens a frame that holds nothing, which is a reservation of no
/// bytes rather than the lack of a reservation. It is also where an assembler's
/// frame counters begin, because a record that has reserved nothing yet holds
/// exactly this much.
pub const NO_FRAME_BYTES: u32 = 0;

/// The displacement a transfer skipping one instruction carries.
///
/// One, because an eBPF transfer displaces from the slot *after* itself, so
/// reaching past exactly one instruction is one slot.
pub const SKIPS_ONE: i16 = 1;

/// How many bits one half of a register holds.
///
/// Thirty-two. A widening multiply builds its upper half out of the four
/// partial products of its operands' halves, and this is the shift that
/// separates them. A property of the register width rather than of any
/// instruction, which is why each of them is one name rather than a number at
/// the sites that shift by it.
pub const HALF_WORD_BITS: i32 = 32;

/// The shift that spreads a register's sign bit over the whole of it.
///
/// Sixty-three, one below the register width, so an arithmetic shift by it
/// answers every bit set for a negative value and none for any other. That is
/// the mask a signed widening multiply subtracts the other operand under.
pub const SIGN_SHIFT: i32 = 63;

/// What a doubled-width step carries out of its low half.
///
/// One, and it is the carry itself rather than a count: a sum of two registers
/// wraps at most once, so what crosses into the high half is either this or
/// nothing. Named so the increment reads as the carry rather than as an
/// immediate that happens to be one.
pub const CARRY: i32 = 1;

/// The first register a directive claims when it needs one of its own.
///
/// Zero, counting down from the register below the frame pointer. It is named
/// so that a directive asking for one register and a directive asking for four
/// index the same run from the same end, and so no site spells a bare ordinal
/// into [`crate::select::Assembler`]'s scratch run.
pub const FIRST_SCRATCH: u8 = 0;

/// The second register such a directive claims.
///
/// A doubled-width sum holds both halves of its answer while it still has to
/// read operands that either half is free to be written over, so it claims two.
pub const SECOND_SCRATCH: u8 = 1;

/// The third register such a directive claims.
pub const THIRD_SCRATCH: u8 = 2;

/// The fourth register such a directive claims.
///
/// A widening multiply claims all four: two for the operands it reads eight
/// times between them, and two for the halves of the product it builds.
pub const FOURTH_SCRATCH: u8 = 3;

/// How many instructions a run jumps over when it skips two.
///
/// A conditional value is written as a jump over the write that would have
/// answered the other way, and where that write is two instructions the jump
/// counts two.
pub const SKIPS_TWO: i16 = 2;

/// How many bits one eBPF register holds.
///
/// Sixty-four. A sign extension is spelled as a shift up and back down, and
/// how far up is this less the width that is read, so the figure is named
/// rather than written at each of the sites that shifts.
pub const WORD_BITS: i32 = 64;

/// The displacement a transfer carries before its landing is known.
///
/// Zero, and it is a placeholder: a directive
/// stream names its landing by ordinal and the ordinal is often still
/// undirected, so the instruction is written with this and the real
/// displacement is patched in once the record closes. A selection carries
/// something else. There the whole record is in hand and the reach is resolved
/// before the instruction is written at all.
pub const UNRESOLVED_TRANSFER: i16 = 0;

/// The status a program answers when it stops with an error.
///
/// One, because eBPF has no trap instruction: a program that has to stop
/// answers and exits, and zero is what a program that ran to the end and chose
/// to answer nothing answers. PolyASM's `Trap` carries no operand (its schema
/// names none), so the status is this machine's to state, and stating it here
/// is what keeps an error distinguishable from a completion at whatever loaded
/// the program.
pub const ERROR_STATUS: u32 = 1;

/// How many bytes wide the address an eBPF access forms is.
///
/// Eight. `BPF_LDX` and `BPF_STX` read the whole base register as the address,
/// and eBPF has no addressing mode that narrows one first, so an opcode forming
/// a four-byte address lies outside what this machine spells. It would have
/// to drop the upper half of a register the kernel checker accepted, silently,
/// at every access. It is compared against
/// [`::polyasm_format::access::Access::address_bytes`], which is the one place
/// an address width is stated.
pub const ADDRESS_BYTES: u8 = 8;

/// The plugins this machine's emission stands on.
///
/// The kernel checker takes a body only where every loop is shown to end, and
/// the reasoning that shows it belongs to the plugin whose whole subject that
/// is. Naming it here keeps a second copy of that reasoning out of this crate:
/// a chain assembled without it ends with an error once, by name, rather than
/// once per record with nothing said about which plugin is missing.
pub const REQUIRES: &[::polyasm_format::plugin::Role] =
    &[::polyasm_format::plugin::Role::Loops];

/// An instruction slot a packet emitter writes before it knows the
/// instruction that lands there.
///
/// `ja +0`, an unconditional jump to the next instruction, so a slot that
/// keeps this spelling runs as nothing.
pub(crate) const EMPTY_SLOT: crate::Insn = crate::Insn {
    opcode: 0x05,
    registers: 0,
    offset: 0,
    immediate: 0,
};

/// The PolyASM integer file placed in Linux's argument register file.
///
/// X0 through X8 occupy native R1 through R9. Native R0 is reserved for
/// instruction temporaries and the kernel return ABI. A local call copies
/// its native R0 result back into X0; a return copies X0 into native R0.
/// Thus the kernel context and a Rust function's first argument both arrive
/// in X0. X5 through X8 occupy the four native callee-saved registers.
pub(crate) const GUEST_REGISTERS: [::polyasm_format::register::Register; 10] = [
    ::polyasm_format::register::Register::R1,
    ::polyasm_format::register::Register::R2,
    ::polyasm_format::register::Register::R3,
    ::polyasm_format::register::Register::R4,
    ::polyasm_format::register::Register::R5,
    ::polyasm_format::register::Register::R6,
    ::polyasm_format::register::Register::R7,
    ::polyasm_format::register::Register::R8,
    ::polyasm_format::register::Register::R9,
    ::polyasm_format::register::Register::R0,
];

/// How many invocation-private stack slots one record holds.
///
/// Fifty-six eight-byte slots, placed above the guest's complete stack
/// extent.
pub(crate) const PRIVATE_SLOTS: usize = 56;

/// How many instructions a `PacketDataRange` check takes.
///
/// Eight: the comparison of the original full-width boundaries and the
/// checked unsigned prefix, written as one fixed run.
pub(crate) const RANGE_SLOTS: usize = 8;

/// How many eight-byte words the BPF frame holds.
///
/// Sixty-four, which is [`MAX_STACK_BYTES`] over eight.
pub(crate) const STACK_WORDS: usize = 64;

/// The PolyASM registers this machine holds natively, in the order a
/// register allocator colours values with them: X0..X8 occupy native R1..R9,
/// and native R0 carries a helper's answer and the return value.
pub const ALLOCATED_REGISTERS: &[::polyasm_format::register::Register] = &[
    ::polyasm_format::register::Register::R0,
    ::polyasm_format::register::Register::R1,
    ::polyasm_format::register::Register::R2,
    ::polyasm_format::register::Register::R3,
    ::polyasm_format::register::Register::R4,
    ::polyasm_format::register::Register::R5,
    ::polyasm_format::register::Register::R6,
    ::polyasm_format::register::Register::R7,
    ::polyasm_format::register::Register::R8,
];

/// How many of [`ALLOCATED_REGISTERS`] carry a record's arguments at entry:
/// the five argument registers of a kernel BPF call.
pub const ARGUMENT_REGISTERS: usize = 5;

/// Whether a call crosses a kernel program's boundary: the kernel loader
/// holds one small combined call stack, a callee sees only the registers that
/// carry its inputs, and a callee answering in more than one register is
/// inlined at its call site.
pub const KERNEL_CALLS: bool = true;

/// The integer registers of the machine [`crate::BpfMachine`] holds by
/// default.
pub(crate) const OFFER_REGISTERS: usize = 9;

/// The steps one record of the machine [`crate::BpfMachine`] holds by
/// default.
pub(crate) const OFFER_STEPS: usize = 4096;
