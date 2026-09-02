//! Every constant this crate defines.
//!
//! Several unrelated engines meet here, so each name carries the same feature
//! gate the module that uses it carries: nothing is compiled into a build
//! whose engine is switched off. The eBPF instruction encoding is the
//! kernel's own numbering and is named rather than written inline so an
//! emitted instruction reads as the instruction it is; the eBPF machine's
//! limits are the kernel verifier's own ceilings; the automatic placement
//! figures are the measured inputs the published cost model was fitted
//! against; and the work-lifecycle values are the guest layout the runtime and
//! the guest both have to agree on. Each name is re-exported from the module
//! that owns its subject, so the paths its users know are unchanged.

use core::mem;

use wasm_direct_core::atomic::AccessMode;

#[cfg(feature = "compiler-auto")]
use ::polytime_compiler::emit::FPGA_TARGET_NAMES;

#[cfg(test)]
#[cfg(feature = "compiler-graph")]
use crate::portable::WorkDemand;

#[cfg(feature = "compiler-hybrid")]
use crate::value::Value;

/// The local FPGA contract used by automatic tier-one placement.
#[cfg(feature = "compiler-auto")]
pub const AUTO_FPGA_TARGET: &str = FPGA_TARGET_NAMES[0];

/// Opaque inventory identity reserved for the in-process Verilog emulator.
#[cfg(feature = "compiler-auto")]
pub const AUTO_VERILOG_EMULATOR_DEVICE: &str =
    ::polytime_compiler::environment::INTERNAL_VERILOG_EMULATOR_DEVICE;

/// Maximum bytes in one exact host-visible workload result.
#[cfg(feature = "compiler-graph")]
pub const MAX_WORK_OUTPUT_BYTES: usize = 32;

/// The event tag a guest allocation is recorded under.
///
/// The tags are a flat `u8` namespace shared by the whole lifecycle trace, and
/// the allocation pair is numbered from ten so it does not sit adjacent to the
/// lifecycle events numbered from twenty; a trace read by eye is then obviously
/// grouped.
#[cfg(test)]
pub(crate) const ALLOC_EVENT: u8 = 10;

/// The boundary value a lane starts from when it carries nothing across.
///
/// An explicit zero rather than a default, because the boundary is what one
/// lane hands the next and a lane that hands nothing has to hand something the
/// receiving lane can read. Naming it means the empty case is written once
/// instead of at each hand-off.
#[cfg(feature = "compiler-hybrid")]
pub(crate) const BOUNDARY_ZERO: Value =
    Value::from_bits(::polyasm::ValueType::U64, 0);

/// The eBPF arithmetic opcode bits selecting addition.
///
/// The kernel's own numbering, from `include/uapi/linux/bpf_common.h`. The high
/// nibble of an eBPF opcode byte names the operation and the low bits name the
/// class and the source, so an emitted instruction is this value combined with
/// [`BPF_ALU`] or [`BPF_ALU64`] and with [`BPF_X`] or [`BPF_IMM`]. Naming the
/// bits is what lets the emitter read as the instruction it is building rather
/// than as a byte.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_ADD: u8 = 0x00;

/// The eBPF instruction class for thirty-two-bit arithmetic.
///
/// The kernel's own class number. A `BPF_ALU` operation computes on the low
/// thirty-two bits and zero-extends the result into the destination register,
/// which is what makes it different from [`BPF_ALU64`] rather than merely
/// narrower.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_ALU: u8 = 0x04;

/// The eBPF instruction class for sixty-four-bit arithmetic.
///
/// The kernel's own class number. It is 0x07 rather than the 0x04 of
/// [`BPF_ALU`], and the difference is one bit, which is why the class has to be
/// masked with [`BPF_CLASS`] rather than compared as a whole byte.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_ALU64: u8 = 0x07;

/// The eBPF arithmetic opcode bits selecting bitwise and.
///
/// The kernel's own numbering.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_AND: u8 = 0x50;

/// The eBPF store mode bits selecting an atomic read-modify-write.
///
/// The kernel's own mode number. Combined with a store class and a width, it
/// turns the store into an atomic whose specific operation is named by the
/// instruction's immediate field rather than by its opcode -- which is why
/// [`BPF_FETCH`], [`BPF_XCHG`] and [`BPF_CMPXCHG`] are immediates and not
/// opcode bits.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_ATOMIC: u8 = 0xc0;

/// The eBPF jump opcode bits selecting a helper call.
///
/// The kernel's own numbering. It shares the [`BPF_JMP`] class because a call
/// is a control transfer; the immediate names which helper.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_CALL: u8 = 0x80;

/// The mask that isolates an eBPF instruction's class from its opcode byte.
///
/// The low three bits of the opcode byte are the class, so the mask is 0x07.
/// Naming the mask rather than writing the literal is what keeps the decoder
/// and the emitter from disagreeing about how wide the class field is.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_CLASS: u8 = 0x07;

/// The eBPF atomic immediate selecting compare-and-exchange.
///
/// The kernel's own value. It carries the [`BPF_FETCH`] bit because
/// compare-and-exchange always answers the previous value; the comparand
/// travels in register zero, which the kernel fixes and this emitter therefore
/// may not choose.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_CMPXCHG: i32 = 0xf1;

/// The eBPF arithmetic opcode bits selecting unsigned division.
///
/// The kernel's own numbering. Division by zero is defined in eBPF to answer
/// zero rather than to fault, so the emitter needs no guard around it.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_DIV: u8 = 0x30;

/// The eBPF size bits selecting a sixty-four-bit access.
///
/// The kernel's own numbering, `BPF_DW` for double word. It is the widest
/// access eBPF has, and the width the guest register file is spilled and
/// reloaded at.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_DW: u8 = 0x18;

/// The eBPF jump opcode bits selecting a return from the program.
///
/// The kernel's own numbering. The program's answer is whatever register zero
/// holds when this executes, which is why the emitter moves a result there
/// before it.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_EXIT: u8 = 0x90;

/// The eBPF atomic immediate bit that asks for the previous value.
///
/// The kernel's own value. Without it an atomic discards what it replaced;
/// with it the previous value is written into the source register. It is a bit
/// of the immediate rather than of the opcode, so it combines with the atomic
/// operation rather than replacing it.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_FETCH: i32 = 0x01;

/// The eBPF source bit selecting an immediate right operand.
///
/// Zero: an immediate source is the absence of [`BPF_X`]. It is named rather
/// than left implicit so that an emitted instruction says which of the two
/// forms it is instead of saying nothing.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_IMM: u8 = 0x00;

/// The eBPF jump opcode bits selecting an unconditional jump.
///
/// The kernel's own numbering, from `include/uapi/linux/bpf.h`. It is combined
/// with [`BPF_JMP`] for a sixty-four-bit comparison or [`BPF_JMP32`] for a
/// thirty-two-bit one, and with [`BPF_X`] or [`BPF_IMM`] for the source of the
/// right operand.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_JA: u8 = 0x00;

/// The eBPF jump opcode bits selecting a jump if equal.
///
/// The kernel's own numbering, from `include/uapi/linux/bpf.h`. It is combined
/// with [`BPF_JMP`] for a sixty-four-bit comparison or [`BPF_JMP32`] for a
/// thirty-two-bit one, and with [`BPF_X`] or [`BPF_IMM`] for the source of the
/// right operand.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_JEQ: u8 = 0x10;

/// The eBPF jump opcode bits selecting a jump if unsigned greater or equal.
///
/// The kernel's own numbering, from `include/uapi/linux/bpf.h`. It is combined
/// with [`BPF_JMP`] for a sixty-four-bit comparison or [`BPF_JMP32`] for a
/// thirty-two-bit one, and with [`BPF_X`] or [`BPF_IMM`] for the source of the
/// right operand.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_JGE: u8 = 0x30;

/// The eBPF jump opcode bits selecting a jump if unsigned greater.
///
/// The kernel's own numbering, from `include/uapi/linux/bpf.h`. It is combined
/// with [`BPF_JMP`] for a sixty-four-bit comparison or [`BPF_JMP32`] for a
/// thirty-two-bit one, and with [`BPF_X`] or [`BPF_IMM`] for the source of the
/// right operand.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_JGT: u8 = 0x20;

/// The eBPF jump opcode bits selecting a jump if unsigned less or equal.
///
/// The kernel's own numbering, from `include/uapi/linux/bpf.h`. It is combined
/// with [`BPF_JMP`] for a sixty-four-bit comparison or [`BPF_JMP32`] for a
/// thirty-two-bit one, and with [`BPF_X`] or [`BPF_IMM`] for the source of the
/// right operand.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_JLE: u8 = 0xb0;

/// The eBPF jump opcode bits selecting a jump if unsigned less.
///
/// The kernel's own numbering, from `include/uapi/linux/bpf.h`. It is combined
/// with [`BPF_JMP`] for a sixty-four-bit comparison or [`BPF_JMP32`] for a
/// thirty-two-bit one, and with [`BPF_X`] or [`BPF_IMM`] for the source of the
/// right operand.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_JLT: u8 = 0xa0;

/// The eBPF instruction class for sixty-four-bit control transfer.
///
/// The kernel's own class number. It covers conditional jumps, [`BPF_CALL`] and
/// [`BPF_EXIT`], with the comparison performed on the full register width.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_JMP: u8 = 0x05;

/// The eBPF instruction class for thirty-two-bit control transfer.
///
/// The kernel's own class number. It compares only the low thirty-two bits,
/// which is what a guest comparison on a thirty-two-bit value lowers to; using
/// [`BPF_JMP`] there would compare bits the guest never defined.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_JMP32: u8 = 0x06;

/// The eBPF jump opcode bits selecting a jump if not equal.
///
/// The kernel's own numbering, from `include/uapi/linux/bpf.h`. It is combined
/// with [`BPF_JMP`] for a sixty-four-bit comparison or [`BPF_JMP32`] for a
/// thirty-two-bit one, and with [`BPF_X`] or [`BPF_IMM`] for the source of the
/// right operand.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_JNE: u8 = 0x50;

/// The eBPF jump opcode bits selecting a jump if any masked bit is set.
///
/// The kernel's own numbering, from `include/uapi/linux/bpf.h`. It is combined
/// with [`BPF_JMP`] for a sixty-four-bit comparison or [`BPF_JMP32`] for a
/// thirty-two-bit one, and with [`BPF_X`] or [`BPF_IMM`] for the source of the
/// right operand.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_JSET: u8 = 0x40;

/// The eBPF jump opcode bits selecting a jump if signed greater or equal.
///
/// The kernel's own numbering, from `include/uapi/linux/bpf.h`. It is combined
/// with [`BPF_JMP`] for a sixty-four-bit comparison or [`BPF_JMP32`] for a
/// thirty-two-bit one, and with [`BPF_X`] or [`BPF_IMM`] for the source of the
/// right operand.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_JSGE: u8 = 0x70;

/// The eBPF jump opcode bits selecting a jump if signed greater.
///
/// The kernel's own numbering, from `include/uapi/linux/bpf.h`. It is combined
/// with [`BPF_JMP`] for a sixty-four-bit comparison or [`BPF_JMP32`] for a
/// thirty-two-bit one, and with [`BPF_X`] or [`BPF_IMM`] for the source of the
/// right operand.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_JSGT: u8 = 0x60;

/// The eBPF jump opcode bits selecting a jump if signed less or equal.
///
/// The kernel's own numbering, from `include/uapi/linux/bpf.h`. It is combined
/// with [`BPF_JMP`] for a sixty-four-bit comparison or [`BPF_JMP32`] for a
/// thirty-two-bit one, and with [`BPF_X`] or [`BPF_IMM`] for the source of the
/// right operand.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_JSLE: u8 = 0xd0;

/// The eBPF jump opcode bits selecting a jump if signed less.
///
/// The kernel's own numbering, from `include/uapi/linux/bpf.h`. It is combined
/// with [`BPF_JMP`] for a sixty-four-bit comparison or [`BPF_JMP32`] for a
/// thirty-two-bit one, and with [`BPF_X`] or [`BPF_IMM`] for the source of the
/// right operand.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_JSLT: u8 = 0xc0;

/// The eBPF instruction class for a load with a non-standard mode.
///
/// The kernel's own class number. It is used here for the wide immediate form,
/// the one instruction in eBPF that occupies two slots and carries a
/// sixty-four-bit constant.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_LD: u8 = 0x00;

/// The eBPF instruction class for a register-indexed load.
///
/// The kernel's own class number. Every guest memory read lowers to this class
/// combined with a width and with [`BPF_MEM`] or [`BPF_MEMSX`].
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_LDX: u8 = 0x01;

/// The eBPF mode bits selecting an ordinary zero-extending access.
///
/// The kernel's own numbering. A narrow load in this mode fills the upper bits
/// of the destination with zero, which is what a guest unsigned load needs;
/// [`BPF_MEMSX`] is the signed counterpart.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_MEM: u8 = 0x60;

/// The eBPF mode bits selecting a sign-extending load.
///
/// The kernel's own numbering. It exists only for loads -- there is no
/// sign-extending store -- and it is what a guest signed narrow load lowers to,
/// so the emitter needs no separate extension instruction after the load.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_MEMSX: u8 = 0x80;

/// The eBPF arithmetic opcode bits selecting unsigned remainder.
///
/// The kernel's own numbering. As with [`BPF_DIV`], a zero divisor is defined
/// rather than faulting.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_MOD: u8 = 0x90;

/// The eBPF arithmetic opcode bits selecting a move.
///
/// The kernel's own numbering. A move is spelled as an arithmetic operation
/// with no left operand, which is why it lives in the arithmetic class rather
/// than in a class of its own.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_MOV: u8 = 0xb0;

/// The eBPF arithmetic opcode bits selecting negation.
///
/// The kernel's own numbering. It is the one arithmetic operation with a single
/// operand, so it ignores the source bit entirely.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_NEG: u8 = 0x80;

/// The eBPF arithmetic opcode bits selecting bitwise or.
///
/// The kernel's own numbering.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_OR: u8 = 0x40;

/// The eBPF instruction class for a store of an immediate.
///
/// The kernel's own class number. It writes a constant to memory without first
/// materialising it in a register, which is what a guest store of a literal
/// lowers to.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_ST: u8 = 0x02;

/// The eBPF instruction class for a store of a register.
///
/// The kernel's own class number. It is also the class an atomic uses, since an
/// atomic is a store whose mode bits are [`BPF_ATOMIC`].
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_STX: u8 = 0x03;

/// The eBPF source bit selecting a register right operand.
///
/// The kernel's own value. Its absence is [`BPF_IMM`]; the two are the only
/// sources an eBPF instruction can name.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_X: u8 = 0x08;

/// The eBPF atomic immediate selecting an unconditional exchange.
///
/// The kernel's own value. It carries the [`BPF_FETCH`] bit because an exchange
/// that did not answer the previous value would be an ordinary store.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_XCHG: i32 = 0xe1;

/// The eBPF arithmetic opcode bits selecting bitwise exclusive or.
///
/// The kernel's own numbering.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const BPF_XOR: u8 = 0xa0;

/// Where the positive conformance corpus was taken from.
///
/// The upstream `bpf_conformance` suite at one pinned commit. The URL carries
/// the commit rather than a branch, because a corpus that moved underneath the
/// expected case count would turn a real regression into a confusing count
/// mismatch. It is quoted in the assertion message so a failure says which
/// corpus was expected.
#[cfg(all(feature = "compiler-ebpf", test))]
pub(crate) const CORPUS_SOURCE: &str = "https://github.com/Alan-Jowett/bpf_conformance/tree/5ec6ba9e02fcecb568e617855578710d1fedad87/tests";

/// The event tag a work deallocation is recorded under.
///
/// Twenty-three. It is distinct from [`HEAP_DEALLOC_EVENT`] because one
/// releases the work's own storage and the other releases memory the work asked
/// for; a trace that confused them could not tell a leak from a normal release.
#[cfg(test)]
pub(crate) const DEALLOC_EVENT: u8 = 23;

/// The measured time a lane that was not selected is credited with.
///
/// One millisecond -- deliberately large relative to the lanes under test, so a
/// placement that wrongly prefers the deselected lane loses by a visible margin
/// rather than by noise. It exists only in the placement tests.
#[cfg(all(feature = "compiler-auto", test))]
pub(crate) const DESELECTED_EXACT_NS: u64 = 1_000_000;

/// The event tag a work drop is recorded under.
///
/// Twenty-two.
#[cfg(test)]
pub(crate) const DROP_EVENT: u8 = 22;

/// The event tag a cancelled finalization is recorded under.
///
/// Twenty-four. A work may end either way, and the two endings are separate
/// tags rather than one tag with a flag, so a trace can be matched by tag
/// alone.
#[cfg(test)]
pub(crate) const FINALIZE_CANCELLED_EVENT: u8 = 24;

/// The event tag a completed finalization is recorded under.
///
/// Twenty-five, the counterpart of [`FINALIZE_CANCELLED_EVENT`] and the last of
/// the lifecycle tags.
#[cfg(test)]
pub(crate) const FINALIZE_READY_EVENT: u8 = 25;

/// The address the guest's memory window begins at inside the machine.
///
/// 2^32, chosen so that no guest address can be confused with a small integer:
/// a program that computes an offset and dereferences it without adding the
/// base lands far below this and is refused, rather than reading the start of
/// the window. It is also far from [`STACK_BASE`], so the two regions cannot be
/// reached from one another by an arithmetic slip.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const GUEST_BASE: u64 = 0x0000_0001_0000_0000;

/// The event tag a guest heap release is recorded under.
///
/// Eleven, immediately after [`ALLOC_EVENT`], because the two are the pair a
/// leak check reconciles against each other.
#[cfg(test)]
pub(crate) const HEAP_DEALLOC_EVENT: u8 = 11;

/// The bytes one eBPF instruction occupies.
///
/// Eight, fixed by the kernel's instruction format: an opcode byte, a packed
/// byte of destination and source registers, a sixteen-bit offset and a
/// thirty-two-bit immediate. Every emitted program is a multiple of this, and
/// the one exception -- the wide immediate load -- is spelled as two of these
/// slots rather than as a longer instruction.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const INSTRUCTION_BYTES: usize = 8;

/// Every atomic encoding this runtime's emitter can produce.
///
/// An atomic is not identified by its opcode alone -- [`BPF_ATOMIC`] puts the
/// operation in the immediate -- so coverage has to be tracked as an
/// (opcode, immediate) pair. The two opcodes are the thirty-two- and
/// sixty-four-bit atomic stores, and the six immediates are the operations the
/// emitter uses, each in both its plain and its [`BPF_FETCH`] form.
#[cfg(all(feature = "compiler-ebpf", test))]
pub(crate) const KERNEL_EMITTER_ATOMICS: &[(u8, i32)] = &[
    (0xc3, 0x01),
    (0xc3, 0x41),
    (0xc3, 0x51),
    (0xc3, 0xa1),
    (0xc3, 0xe1),
    (0xc3, 0xf1),
    (0xdb, 0x01),
    (0xdb, 0x41),
    (0xdb, 0x51),
    (0xdb, 0xa1),
    (0xdb, 0xe1),
    (0xdb, 0xf1),
];

/// Every eBPF opcode byte this runtime's emitter can produce.
///
/// Sorted ascending so it can be searched and so a new opcode is added at an
/// obvious place. The conformance test asserts that the accepted corpus covers
/// every one of these, which is what turns "the emitter has a test" into "the
/// emitter has no untested encoding".
#[cfg(all(feature = "compiler-ebpf", test))]
pub(crate) const KERNEL_EMITTER_OPCODES: &[u8] = &[
    0x04, 0x05, 0x07, 0x0c, 0x0f, 0x14, 0x15, 0x16, 0x18, 0x1c, 0x1d, 0x1e,
    0x24, 0x25, 0x26, 0x2c, 0x2d, 0x2e, 0x34, 0x35, 0x36, 0x3d, 0x3e, 0x44,
    0x47, 0x4c, 0x4f, 0x54, 0x55, 0x56, 0x5c, 0x5d, 0x5e, 0x61, 0x63, 0x64,
    0x65, 0x66, 0x67, 0x69, 0x6b, 0x6c, 0x6d, 0x6e, 0x73, 0x74, 0x75, 0x76,
    0x77, 0x79, 0x7b, 0x7c, 0x7d, 0x7e, 0x84, 0x87, 0x94, 0x95, 0xa4, 0xa5,
    0xa6, 0xa7, 0xac, 0xad, 0xae, 0xb4, 0xb5, 0xb6, 0xb7, 0xbc, 0xbd, 0xbe,
    0xbf, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xcc, 0xcd, 0xce, 0xd5, 0xd6, 0xdd,
    0xde, 0xdb,
];

/// The kernel eBPF lane's fixed ABI payload for one region visit.
///
/// `ebpf::kernel` hands the loaded program one fixed-length input buffer per
/// visit through `BPF_PROG_TEST_RUN`, so this length is the lane's own ABI
/// fact and never a property of the guest workload. Declaring it keeps the
/// lane's cost independent of guest payload size. No rate is charged against
/// it: this runtime has never measured the boundary it crosses, and inventing
/// one would make the lane's cost a function of a number nobody observed.
#[cfg(feature = "compiler-auto")]
pub(crate) const KERNEL_PACKET_BYTES_PER_VISIT: u64 = 64;

/// The eight bytes every WebAssembly module begins with.
///
/// The four-byte magic `\0asm` followed by the version as a little-endian
/// `u32`, which is 1 and has been since the format was standardised. Both are
/// checked as one eight-byte comparison because a module that has one without
/// the other is not a module of a different version -- it is not a module.
#[cfg(feature = "compiler-wasm")]
pub(crate) const MAGIC_VERSION: &[u8; 8] = b"\0asm\x01\0\0\0";

/// The widest argument, result, or live-value vector one boundary carries.
#[cfg(feature = "compiler-hybrid")]
pub(crate) const MAX_BOUNDARY_VALUES: usize = 64;

/// The nested calls one program may make before the machine refuses it.
///
/// Eight, matching the kernel verifier's own limit. Matching it rather than
/// choosing a number is what makes a program this machine accepts also loadable
/// by the kernel, which is the whole point of a differential machine.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const MAX_CALL_DEPTH: usize = 8;

/// The instructions one execution may retire before it is stopped.
///
/// One million. eBPF programs are verified to terminate, but the built-in
/// machine executes programs that the verifier has not necessarily proved, so
/// it needs its own termination bound. A million is far above any conformance
/// case and low enough that a runaway program stops in well under a second.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const MAX_EXECUTED_INSTRUCTIONS: usize = 1_000_000;

/// The instructions one program may hold before the machine refuses it.
///
/// Four thousand and ninety-six, which is the ceiling the built-in machine
/// enforces so that verification is bounded work. The kernel's own limit is far
/// higher; this one is deliberately tighter, because a program this runtime
/// emits is a single lowered record rather than a hand-written program.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const MAX_INSTRUCTIONS: usize = 4_096;

::polyasm_format::polyasm_supported_host! { all(feature = "compiler-cranelift")
    /// The arguments one native-region call may pass in registers.
    ///
    /// Eight, the number of integer argument registers the host calling
    /// convention offers, so a call within this width never touches the stack
    /// and the argument buffer can be a fixed array rather than a heap
    /// allocation. A call naming more is refused rather than spilled, which is
    /// what keeps the region boundary a fixed-cost call.
    pub(crate) const NATIVE_ABI_SLOTS: usize = 8;
}

/// Where the negative conformance corpus was taken from.
///
/// The same upstream suite at the same pinned commit, from its `negative`
/// directory: programs that must be refused rather than executed. Pinned for
/// the same reason as [`CORPUS_SOURCE`].
#[cfg(all(feature = "compiler-ebpf", test))]
pub(crate) const NEGATIVE_CORPUS_SOURCE: &str = "https://github.com/Alan-Jowett/bpf_conformance/tree/5ec6ba9e02fcecb568e617855578710d1fedad87/negative";

/// The guest address that names no location.
///
/// `u32::MAX`, which the guest address space stops below, so no real location
/// can take it. An in-band sentinel keeps a location field four bytes wide
/// rather than making it an option the guest would have to decode.
pub(crate) const NO_LOCATION: u32 = u32::MAX;

/// The registers one eBPF program may name.
///
/// Eleven: r0 through r10, where r0 carries the answer, r1 through r5 carry
/// arguments, r6 through r9 are callee-saved and r10 is the read-only frame
/// pointer. It is the kernel's own count, not a choice here.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const NUM_REGISTERS: usize = 11;

/// The paper's measured offload interval `Eoffload`, synchronous per-query
/// latency `L`, and one-time synchronization setup `S`.
///
/// LANG rule 15 fixes `paper-indis-2026` as the default equation; these are
/// the published terms that equation was reported with, and they are seeded
/// only onto generation-1 reference lanes. Every production candidate is
/// generation-2 and telemetry-bound, so no measurement of another machine can
/// reach an executed placement.
#[cfg(feature = "compiler-auto")]
pub(crate) const PAPER_OFFLOAD_ELAPSED_NS: u64 = 18_935_000_000;

/// The paper's measured synchronous per-query latency `L`.
///
/// One of the three figures the published cost model was fitted against. It is
/// recorded here rather than recomputed because it is a measurement, not a
/// derivation: changing it would mean the model no longer describes the
/// experiment it was fitted to.
#[cfg(feature = "compiler-auto")]
pub(crate) const PAPER_SYNC_LATENCY_NS: u64 = 6_148_000_000;

/// The paper's measured one-time synchronization setup `S`.
///
/// The second of the three fitted figures. It is charged once rather than per
/// query, which is what the `steady-state` equation drops and the reference
/// equation keeps.
#[cfg(feature = "compiler-auto")]
pub(crate) const PAPER_SYNC_SETUP_NS: u64 = 81_570_000_000;

/// The event tag a work poll is recorded under.
///
/// Twenty-one. It is the only lifecycle event that may repeat, which is what a
/// poll budget counts.
#[cfg(test)]
pub(crate) const POLL_EVENT: u8 = 21;

/// The address the guest's stack begins at inside the machine.
///
/// 2^62, high above [`GUEST_BASE`] and nowhere near it, so a stack pointer that
/// has drifted into the memory window -- or the reverse -- is a clearly wrong
/// address rather than a plausible one. The machine is an interpreter, so these
/// are its own synthetic addresses and not host addresses.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const STACK_BASE: u64 = 0x4000_0000_0000_0000;

/// The stack bytes one eBPF call frame is given.
///
/// Five hundred and twelve, the kernel's own per-frame stack size. A program
/// that addresses further below r10 than this is rejected by the kernel, so the
/// built-in machine has to enforce exactly the same bound to stay differential.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const STACK_BYTES: usize = 512;

/// The stack bytes the machine reserves for a whole execution.
///
/// [`STACK_BYTES`] for each of [`MAX_CALL_DEPTH`] frames, so the deepest legal
/// call chain is representable and nothing deeper is. Deriving it means the two
/// bounds cannot be raised out of step with the storage that backs them.
#[cfg(feature = "compiler-ebpf")]
pub(crate) const STACK_STORAGE_BYTES: usize = STACK_BYTES * MAX_CALL_DEPTH;

/// The event tag a work start is recorded under.
///
/// Twenty, the first of the lifecycle tags. The lifecycle block is numbered
/// apart from the allocation block so the two can be told apart at a glance in
/// a raw trace.
#[cfg(test)]
pub(crate) const START_EVENT: u8 = 20;

/// The work demand the lifecycle tests measure against.
///
/// A fixed demand rather than one derived from the fixture, so a test asserting
/// on a budget is asserting on a number written down here and not on whatever
/// the fixture happened to produce.
#[cfg(test)]
#[cfg(feature = "compiler-graph")]
pub(crate) const TEST_WORK_DEMAND: WorkDemand =
    WorkDemand::input_chunks("test-work-poll-budget", 1, 1024, 1, 1, 1, 1);

::polyasm_format::polyasm_supported_host! { all(feature = "compiler-cranelift")
    /// The index that names a block no region has been prepared for yet.
    ///
    /// The preparation table is a flat `u32` array grown and refilled in
    /// place, so an unprepared slot needs a `u32` that no real region index
    /// can take. `u32::MAX` is that value, and using it in band is what lets
    /// the table be resized with `resize` and cleared with `fill` rather than
    /// carrying an option per slot.
    pub(crate) const UNPREPARED: u32 = u32::MAX;
}

/// The work identifier the work-lifecycle tests build their fixtures around.
///
/// Any value would do; it is seven rather than zero or one so that a test which
/// accidentally reads a default or an index instead of the id fails visibly
/// rather than passing by coincidence.
#[cfg(test)]
pub(crate) const WORK_ID: u32 = 7;

/// The host alignment one indivisible access of the widest PolyASM atomic width
/// needs, and therefore the alignment both memory bases already carry.
///
/// Eight bytes, written as the size of the widest atomic type rather than as
/// a literal so that widening that type carries the alignment with it. Both
/// guest memory bases are multiples of it, which is asserted at compile time
/// further down this file; that is what lets the guest address alone decide
/// whether an atomic is aligned, with no run-time test of the host base.
pub(crate) const ATOMIC_ALIGNMENT: usize = mem::size_of::<u64>();

/// Exclusive stack end, with one virtual page left above it as a guard.
///
/// 0xffff_0000 rather than 0x1_0000_0000: the last sixty-four kibibytes of
/// the thirty-two-bit space are deliberately left out, so a stack that runs
/// past its top lands in unmapped space and faults instead of wrapping to
/// address zero. Keeping it below `u32::MAX` is asserted at compile time
/// further down this file.
pub(crate) const PORTABLE_STACK_TOP: u64 = 0xffff_0000;

/// The single discipline every atomic PolyASM access shares: one sequentially
/// consistent total order over the whole fixed guest memory.
///
/// PolyASM's atomics carry no per-access ordering, so there is one ordering
/// and it is the strongest one. That is what makes a guest's observed
/// interleaving the same on every host: a weaker default would let two hosts
/// disagree about an order the guest never specified, and no guest could then
/// be reasoned about portably. Naming it once means no access site can pick a
/// different one.
pub(crate) const SEQ_CST: AccessMode = AccessMode::AtomicSeqCst;

/// The bytes at the top of the private stack that a reset always scrubs.
///
/// `reset_stack` zeroes from the lowest offset the last call dirtied, and this
/// is the floor on that range: even a call that reported dirtying nothing has
/// its top four kibibytes cleared. That covers the frames a shallow call leaves
/// behind without the cost of scrubbing the whole eight-megabyte stack, and it
/// is one page, so the scrub touches one page's worth of lines and no more.
pub(crate) const STACK_RESET_WINDOW: usize = 4 * 1024;






























/// Byte size of the whole PolyASM guest address space.
///
/// Every address a guest can name lies below this: the private stack ends at
/// [`PORTABLE_STACK_TOP`], the linear extent ends where the stack begins, and
/// the second spelling of a linear cell only sets one high bit that the
/// compiled lane masks off. Reserving the whole of it and admitting only what
/// the guest owns is what lets an address be resolved by addition alone.
pub const GUEST_ADDRESS_BYTES: usize = 1 << 32;

/// Largest linear-memory page count that leaves the private stack disjoint.
///
/// The linear extent begins at zero and the stack begins at
/// [`PORTABLE_STACK_BASE`], so the linear extent may hold exactly as many
/// pages as fit below that base: 0xff7f_0000 divided by the guest page size.
/// That is 65,407 rather than the full 65,536 a thirty-two-bit space would
/// hold, and the difference is precisely the eight mebibytes the stack takes.
/// The identity is asserted at compile time further down this file, so the
/// three values cannot be changed out of step.
pub const PORTABLE_MAX_MEMORY_PAGES: u32 = 65_407;

/// Virtual base used only for the private PolyASM execution stack.
///
/// The stack is placed at the top of the guest's thirty-two-bit space rather
/// than inside the linear extent, so guest code cannot reach it with an
/// ordinary linear address and a runaway stack cannot corrupt guest data. The
/// base is [`PORTABLE_STACK_BYTES`] below [`PORTABLE_STACK_TOP`], and it is a
/// multiple of the widest atomic width, which is what lets an address alone
/// decide an atomic's alignment.
pub const PORTABLE_STACK_BASE: u64 = 0xff7f_0000;

/// Fixed byte length of the private PolyASM execution stack.
///
/// Eight mebibytes, matching the default thread stack a Linux host gives, so
/// a guest that recurses about as deep as native code would gets about as
/// far. It is fixed rather than grown because the stack sits at a fixed
/// virtual base ([`PORTABLE_STACK_BASE`]) directly above the linear extent:
/// growing it would move the boundary that [`PORTABLE_MAX_MEMORY_PAGES`] is
/// derived from.
pub const PORTABLE_STACK_BYTES: usize = 8 * 1024 * 1024;
