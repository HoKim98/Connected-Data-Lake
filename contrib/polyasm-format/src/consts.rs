//! Every constant this crate defines.
//!
//! This is the PolyASM bytecode specification's own numbers, and this crate
//! is where they live: a lane that needs one imports it rather than restating
//! it. Four groups. The container and executable record widths, each of which
//! is what its fields sum to, so a writer and a reader advance by the same
//! stride. The module limits, each of which is the largest count the field
//! carrying it can express. The extended-opcode numbering PolyASM claims in
//! the Cranelift interchange, which is fixed by what the upstream space
//! already occupies. And the parameter signatures of the closed syscall
//! table, built from a handful of shared shapes so two calls that take the
//! same arguments cannot come to disagree about them. Each name is
//! re-exported from the module that owns its subject, so the public paths are
//! unchanged.

use wasm_direct_core::primitive::ShortPrimitive;

use crate::executable::{AbiParam, Extension, Opcode, Purpose, ScalarType};
#[cfg(any(feature = "compiler-private", test))]
use crate::interchange::AtomicAccess;
#[cfg(any(feature = "compiler-private", test))]
use crate::interchange::{AtomicOperation, AtomicSpelling};

/// The version of the ABI description carried in an executable section.
///
/// Numbered apart from [`ISA_VERSION`] because the two change for different
/// reasons: the ISA version moves when the instruction encoding changes, this
/// one moves when the way a function's parameters and returns are described
/// changes. Still 1 because the parameter record has not changed since the
/// section was introduced.
pub const ABI_VERSION: u16 = 1;

/// How many spellings the registry gives one memory access family.
///
/// Ten, because a family carries six loads -- one, two and four bytes each
/// signed and unsigned, then the whole four- and eight-byte forms -- and four
/// stores, one per width. It is the stride [`crate::access::access`] divides
/// a tag by, so a family added to the registry keeps that arithmetic true
/// only while every family is laid out the same way.
pub const ACCESS_FAMILY_WIDTH: u16 = 10;

/// How many of one family's spellings read rather than write.
///
/// Six, and the registry places all of them before the stores, so a tag whose
/// offset within its family is below this is a load and one at or above it is
/// a store. Written as a count rather than a range because the layout is what
/// makes the comparison legal.
pub const ACCESS_LOADS_PER_FAMILY: u16 = 6;

/// The extended interchange opcode of the sequentially consistent fence.
///
/// The fence follows the last atomic access, so PolyASM owns exactly
/// `ATOMIC_OPCODE_BASE..=ATOMIC_FENCE_OPCODE` and nothing else.
#[cfg(any(feature = "compiler-private", test))]
pub const ATOMIC_FENCE_OPCODE: u16 =
    ATOMIC_OPCODE_BASE + ATOMIC_OPERATIONS * ATOMIC_SPELLINGS;

/// The first extended interchange opcode PolyASM claims for its own
/// instructions.
///
/// The upstream interchange fills the extended space through 322 and
/// PolyASM claims no base opcode at all, so a later upstream release cannot
/// collide with one.
#[cfg(any(feature = "compiler-private", test))]
pub const ATOMIC_OPCODE_BASE: u16 = 323;

/// The Cranelift shared settings every PolyASM lane compiles under.
///
/// These are the complete set the engine this project is measured against
/// gives its own Cranelift: `enable_verifier` and `opt_level` in
/// `crates/cranelift/src/builder.rs` and `enable_probestack` in
/// `crates/cranelift/src/isa_builder.rs`. Every other shared setting is left
/// at the Cranelift default there, so it is left at the default here too, and
/// one table serves both lanes so the two cannot drift apart.
pub const CLIF_SHARED_SETTINGS: [(&str, &str); 3] = [
    ("enable_probestack", "false"),
    ("enable_verifier", "false"),
    ("opt_level", "speed"),
];

/// Fixed byte size of a v6 `.poly` container header.
///
/// The magic, the format version, the flags and the counts the envelope
/// declares, summing to twenty-eight. Written here rather than in the codec
/// because a writer and a reader have to advance by the same stride, and a
/// header size that lived in one of them would let the two disagree.
pub const CONTAINER_HEADER_SIZE: usize = 28;

/// How many bytes of fixed heap an image is linked with when nothing says.
pub const DEFAULT_HEAP_BYTES: u64 = 16 * 1024 * 1024;

/// The version of the `.poly` executable section as a whole.
///
/// Distinct from [`ISA_VERSION`], [`ABI_VERSION`] and [`RELOCATION_VERSION`],
/// which version the three independently revisable parts *inside* the
/// section; this one versions the section's own framing, so a reader rejects
/// a layout it cannot walk before it reads any of the three. It is 2 rather
/// than 1 because the section gained its work table after the first release.
pub const EXECUTABLE_VERSION: u16 = 2;

/// The escape byte that introduces one extended interchange opcode.
#[cfg(any(feature = "compiler-private", test))]
pub const EXTENDED_OPCODE_ESCAPE: u8 = 220;

/// First PolyASM-owned atomic instruction.
pub const FIRST_ATOMIC_OPCODE: Opcode = Opcode::AtomicLoadI8;

/// How many floating registers one guest register bank names.
///
/// The same [`REGISTER_SET_WIDTH`] the integer bank uses, because a register
/// set is one machine word of bits whichever bank it describes. It is named
/// apart from the width so that a lane addressing the floating bank says
/// which bank it means, and so the two could diverge without every reader of
/// the width having to be found.
///
/// Every lane sizes its bank from this, so a difference between two lanes
/// would be a guest reading a register the other lane never wrote; that is
/// why the bank width is the specification's rather than each lane's.
pub const FLOATING_REGISTERS: usize = REGISTER_SET_WIDTH;

/// How many float arguments one call lands in registers.
///
/// Source: `compute_arg_locs` in cranelift-codegen
/// `src/isa/pulley_shared/abi.rs`, `f_end = 15`. It sits beside
/// [`INTEGER_ARGUMENT_REGISTERS`] here for the same reason: a caller and a
/// callee compiled by different engines have to agree on the ceiling.
pub const FLOAT_ARGUMENT_REGISTERS: usize = 16;

/// The `.poly` container format version.
pub const FORMAT_VERSION: u16 = 6;

/// Header flag declaring the canonical section table in a v6 payload.
pub const HAS_SECTIONS: u16 = 1;

/// Number of timing classes in one board ABI profile.
pub const INSTRUCTION_CLASS_COUNT: usize = 8;

/// How many integer arguments one call lands in registers.
///
/// Source: `compute_arg_locs` in cranelift-codegen
/// `src/isa/pulley_shared/abi.rs`, which allocates x0 through `x_end = 14`
/// and reserves x15 as the caller-saved register `ReturnCallIndirect` jumps
/// through. The rule reads nothing about the host, so it is the same on every
/// machine and inside every virtual machine.
///
/// A caller and a callee compiled by different engines have to place the same
/// argument in the same register, so the ceiling is part of the bytecode
/// specification and is defined here rather than in either engine.
pub const INTEGER_ARGUMENT_REGISTERS: usize = 15;

/// How many integer registers one guest register bank names.
///
/// The counterpart of [`FLOATING_REGISTERS`], and equal to it: both banks are
/// [`REGISTER_SET_WIDTH`] wide because a register set is one machine word of
/// bits either way.
pub const INTEGER_REGISTERS: usize = REGISTER_SET_WIDTH;

/// The canonical interchange section version.
///
/// The interchange section is the Cranelift-facing spelling of a body, and it
/// is versioned apart from [`EXECUTABLE_VERSION`] because the two are revised
/// by different pressures: the interchange moves when the engine boundary
/// changes shape, the executable when its own framing does. Still 1 because
/// that boundary has not changed since the section was introduced.
#[cfg(any(feature = "compiler-private", test))]
pub const INTERCHANGE_VERSION: u16 = 1;

/// The version of the instruction encoding carried in an executable section.
///
/// A reader that does not know this version cannot safely decode the code
/// bytes, so it is written in the header before anything else that depends on
/// it. It is 2 rather than 1 because the extended opcode escape was added after
/// the first release.
pub const ISA_VERSION: u16 = 2;

/// Last PolyASM-owned atomic instruction.
pub const LAST_ATOMIC_OPCODE: Opcode = Opcode::AtomicFence;

/// The absent link register, meaning a return leaves the entered call.
///
/// A return reads the link register to find where to go; when it holds this
/// value there is no caller inside the guest and the return leaves the call
/// the host entered. `u32::MAX` is chosen because the register file is at
/// most [`REGISTER_SET_WIDTH`] wide, so no real register number can collide
/// with it, and keeping the sentinel in band leaves a saved link four bytes.
///
/// It is defined here because it is the value a return compares against
/// whichever engine emitted that return, so a machine that picked its own
/// sentinel would leave a guest unable to return across an engine boundary.
pub const LINK_REGISTER_SENTINEL: u32 = u32::MAX;

/// Maximum data objects in one canonical executable section.
pub const MAX_EXECUTABLE_DATA: usize = u16::MAX.to_usize();

/// Maximum functions in one canonical executable section.
pub const MAX_EXECUTABLE_FUNCTIONS: usize = u16::MAX as usize;

/// Maximum relocations attached to one executable function or data object.
pub const MAX_EXECUTABLE_RELOCATIONS: usize = 16_777_216;

/// Maximum bytes in a symbol name.
pub const MAX_NAME_BYTES: usize = u16::MAX as usize;

/// Maximum encoded payload bytes, excluding the fixed container header.
pub const MAX_PAYLOAD_BYTES: usize = u32::MAX as usize;

/// Maximum sections in one module.
pub const MAX_SECTIONS: usize = u16::MAX as usize;

/// Maximum bytes in one independently bounded section.
pub const MAX_SECTION_BYTES: usize = 1_073_741_824;

/// Maximum work lifecycles in one module.
pub const MAX_WORKS: usize = u16::MAX as usize;

/// The entry ordinal a header carries where an image names no entry.
///
/// The container header and the executable section both spell the entry as a
/// fixed four-byte record ordinal, so the absent case has to have a value in
/// those four bytes; `u32::MAX` is it, because the function count is bounded
/// far below it. This constant is the **encoding's** and nothing else: every
/// decoded form turns it into `None` at its boundary --
/// [`crate::ir::Program::entry`] answers an `Option` -- so no walk downstream
/// ever compares against it.
pub const NO_ENTRY: u32 = u32::MAX;

/// The syscall ID a function record carries where it names no syscall.
///
/// A function record spells its syscall ID in a fixed `u16`, so a locally
/// defined function -- which names none -- still occupies those two bytes;
/// `u16::MAX` is the value, because the syscall namespace is a single byte.
/// It is the **encoding's** and nothing else: `Function::syscall_id` answers
/// an `Option<u8>`, and both codecs convert here rather than passing the
/// sentinel on.
pub const NO_SYSCALL_ID: u16 = u16::MAX;

/// The relocation target index a self-relative relocation carries.
///
/// A relocation spells its target index in a fixed `u32`, and the two targets
/// that are relative to the function holding them --
/// `RelocationTarget::FunctionOffset` and its interchange spelling
/// `SelfFunctionOffset` -- name no index at all. `u32::MAX` is what those
/// four bytes carry, and verification requires exactly it, so a relocation
/// that left a stale index behind is refused rather than resolved against
/// whatever the index happened to name.
pub const NO_TARGET_INDEX: u32 = u32::MAX;

/// The bits one register occupies in a packed-register operand.
///
/// `OperandLayout::PackedRegisters` spells three register numbers in one
/// `u16`, so each gets five bits and one bit of the word is left over. Five
/// is what [`REGISTER_COUNT`] needs: thirty-two registers is exactly the
/// range five bits can name, so the packing is tight rather than chosen.
/// Every reader of that layout shifts by this and masks with
/// [`PACKED_REGISTER_MASK`].
pub const PACKED_REGISTER_BITS: u16 = 5;

/// The mask that recovers one register from a packed-register operand.
///
/// The low [`PACKED_REGISTER_BITS`] bits, so 0x1f. It is declared beside the
/// shift rather than derived at each site because the two have to agree
/// exactly: a mask one bit wide of the shift would silently read a
/// neighbouring register's high bit.
pub const PACKED_REGISTER_MASK: u16 = 0x1f;

/// Width of one pushed machine word on the guest stack.
///
/// Eight, because a PolyASM register is sixty-four bits and the stack holds
/// registers. Every push and pop moves the stack pointer by this much, so it
/// is also the alignment the stack maintains, which is what lets an atomic
/// access of the widest width be performed on a stack address without a
/// separate alignment check.
///
/// The register width it follows from is the specification's, so the stride
/// is too: a machine that pushed a different width would leave a frame the
/// next engine could not pop.
pub const POINTER_BYTES: usize = 8;

/// The four bytes a `.poly` container file begins with.
///
/// `POLY`, so a reader can reject a file that is not one before it trusts any
/// length in the header. Named for the bytes it spells rather than as `MAGIC`
/// because `PXE2_MAGIC` is also a magic in this crate, and a bare `MAGIC`
/// in either module could not say which file it opened.
pub const POLY_MAGIC: [u8; 4] = *b"POLY";

/// The number of interchange integer registers one instruction operand may
/// name.
#[cfg(any(feature = "compiler-private", test))]
pub const REGISTER_COUNT: u8 = 32;

/// How many registers one packed operand field can name in each bank.
///
/// A set of registers -- the ones a call clobbers, the ones a body touches --
/// is carried as one `u32` of bits, so exactly thirty-two registers per bank
/// can be named. The width is written as `u32::BITS` rather than as `32` so
/// that it stays tied to the type that actually bounds it: widening the mask
/// would widen this, and nothing would need to be found and changed.
///
/// This is the PolyASM bytecode specification's own number, so this crate is
/// its only definition site; a machine that needs a register count reads it
/// from here rather than restating a literal that could drift from the mask.
pub const REGISTER_SET_WIDTH: usize = u32::BITS as usize;

/// The version of the relocation record carried in an executable section.
///
/// The third of the three independently versioned parts of a section, so a
/// change to how a relocation is spelled does not force readers to reject
/// images whose instructions and ABI they still understand.
pub const RELOCATION_VERSION: u16 = 1;

/// Fixed byte size of one section-table record header.
pub const SECTION_HEADER_SIZE: usize = 8;

/// The integer register holding the guest stack pointer.
///
/// Register thirty, near the top of the thirty-two-register file, so the
/// low-numbered registers stay available to argument passing and to a
/// lowering that allocates upward. It is fixed rather than chosen per body
/// because every call, return and frame adjustment in the machine has to
/// agree on which register the stack lives in.
///
/// Which register the stack lives in is part of the PolyASM calling contract
/// rather than any one machine's choice, so it is defined here: two machines
/// that disagreed about it would hand the same body different frames.
pub const STACK_POINTER: usize = 30;

/// How many registers one decoded instruction can name.
///
/// Six, because [`SixRegisters`](crate::executable::OperandLayout) is the
/// widest register
/// schema any opcode in the registry carries and no instruction can name
/// more. Fixing it here rather than at each reader is what lets a decoded
/// instruction be a `Copy` value of known size, which is what a stage that
/// may not allocate needs in order to read one out and write one back.
pub const STEP_REGISTERS: usize = 6;

/// How many vector arguments one call lands in registers.
///
/// Source: `compute_arg_locs` in cranelift-codegen
/// `src/isa/pulley_shared/abi.rs`, `v_end = 15`. The third ceiling of the
/// same contract, defined here so all three move together or not at all.
pub const VECTOR_ARGUMENT_REGISTERS: usize = 16;

/// The work-lifecycle section-local format version.
///
/// The work table names the functions that begin, step and end a guest work,
/// and it is versioned apart from the sections around it because a lifecycle
/// gaining a role does not change how any body is encoded. Still 1 because
/// the four roles have not changed since the table was introduced.
pub const WORK_TABLE_VERSION: u16 = 1;

/// The encoded bytes of one ABI parameter in a `.poly` executable section.
///
/// A type byte, an extension byte, a purpose byte, one reserved byte, then the
/// struct size as a `u32`: eight bytes. The reserved byte is what gives the
/// `u32` its natural alignment, and the whole record is a power of two so a
/// parameter list is an indexed array.
pub(crate) const ABI_PARAM_BYTES: usize = 8;

/// The encoded bytes of one ABI parameter in a Cranelift interchange section.
///
/// Identical in layout and width to the `.poly` executable's own parameter
/// record, but declared separately because the two sections are separately
/// versioned: the interchange is compiler-private and may move without the
/// canonical executable moving with it.
#[cfg(any(feature = "compiler-private", test))]
pub(crate) const ABI_PARAM_SIZE: usize = 8;

/// The encoded bytes of the address operand of one interchange atomic.
///
/// A base register byte and a `u32` displacement. It is five and therefore
/// unaligned by design: the atomic encoding is a byte stream inside an extended
/// opcode, not a record anyone indexes into, so packing it tight costs nothing
/// and keeps the instruction short.
#[cfg(any(feature = "compiler-private", test))]
pub(crate) const ATOMIC_ADDRESS_SIZE: usize = 5;

/// The encoded bytes preceding the operands of one interchange atomic.
///
/// The extended opcode escape byte and the two-byte extended opcode itself.
/// Every atomic instruction begins with exactly these three bytes, so a decoder
/// knows how far to skip before the operand layout of the specific atomic
/// applies.
#[cfg(any(feature = "compiler-private", test))]
pub(crate) const ATOMIC_HEADER_SIZE: usize = 3;

/// The number of width-and-byte-order spellings each atomic operation has.
///
/// One eight-bit form, which has no byte order, and little- and big-endian
/// forms at sixteen, thirty-two and sixty-four bits: seven. Multiplied by
/// [`ATOMIC_OPERATIONS`] this gives the size of the opcode block PolyASM owns,
/// and the two assertions at the end of this file check that the first and last
/// opcode of that block land exactly where they are declared to.
#[cfg(any(feature = "compiler-private", test))]
pub(crate) const ATOMIC_SPELLINGS: u16 = 7;

/// The encoded bytes of one data object's fixed header in a `.poly` executable.
///
/// The name length as a `u16`, a linkage byte, a flags byte carrying the
/// present, writable and thread-local bits, then the alignment, the byte length
/// and the relocation count as `u32`s: sixteen bytes. The name, the bytes and
/// the relocations follow at the lengths this header gives.
pub(crate) const DATA_HEADER_BYTES: usize = 16;

/// The encoded bytes of one data object's fixed header in an interchange
/// section.
///
/// The same sixteen-byte layout the canonical executable uses, declared
/// separately because the two sections are versioned independently.
#[cfg(any(feature = "compiler-private", test))]
pub(crate) const DATA_HEADER_SIZE: usize = 16;

/// The argument list of the ePipe spawn call.
///
/// Eight arguments, but a mixture of words and thirty-two-bit values rather
/// than eight words, which is why it cannot share [`EIGHT_I64`]. The pattern --
/// two narrow, one wide, one narrow, one wide, three narrow -- is the
/// descriptor, argument-pointer and flag layout that call takes, and it is
/// spelled once here so the descriptor table and the host implementation cannot
/// disagree.
pub(crate) const EIGHT_EPIPE_SPAWN: &[AbiParam] =
    &[I32, I32, I64, I32, I64, I32, I32, I32];

/// An argument list of eight machine words.
///
/// The widest all-word signature in the table. Eight is also the number of
/// integer argument registers the host ABI passes in, so a call of this shape
/// is still made without touching the stack.
pub(crate) const EIGHT_I64: &[AbiParam] =
    &[I64, I64, I64, I64, I64, I64, I64, I64];

/// An argument list of four machine words.
///
/// The shape of the eDMA transfers: source, destination, length and flags.
pub(crate) const FOUR_I64: &[AbiParam] = &[I64, I64, I64, I64];

/// The encoded bytes preceding one instruction's operands in a `.poly`
/// executable.
///
/// The opcode as a `u16`, the operand length, the program counter advance and
/// the operand offset as three more `u16`s: ten bytes. Carrying the operand
/// length in the frame is what lets a reader walk a code section without
/// knowing any opcode's schema, which is what keeps a decoder
/// forward-compatible with instructions it has never seen.
pub(crate) const FRAME_HEADER_BYTES: usize = 10;

/// The encoded bytes of one function's fixed header in a `.poly` executable.
///
/// The name length as a `u16`, then linkage, defined, call convention and one
/// reserved byte, the parameter and return counts as `u16`s, the alignment, the
/// code length, the code size and the relocation count as `u32`s, and the
/// syscall id as a `u16`: twenty-eight bytes. It is four wider than its
/// interchange counterpart because the canonical form also carries `code_size`,
/// the size the code occupies once linked, which the interchange has no need
/// of.
pub(crate) const FUNCTION_HEADER_BYTES: usize = 28;

/// The encoded bytes of one function's fixed header in an interchange section.
///
/// The same fields as the canonical executable's function header minus
/// `code_size`, which the interchange does not carry: twenty-four bytes. The
/// two are declared separately precisely so this difference is expressible.
#[cfg(any(feature = "compiler-private", test))]
pub(crate) const FUNCTION_HEADER_SIZE: usize = 24;

/// The encoded bytes of a `.poly` executable section's own header.
///
/// The four magic bytes, the ISA, ABI and relocation versions and one reserved
/// `u16`, then the function count, the data count and the entry record as
/// `u32`s: twenty-four bytes. Everything else in the section is found by
/// walking from here, so this is the one offset a reader may assume.
pub(crate) const HEADER_BYTES: usize = 24;

/// One ordinary thirty-two-bit ABI parameter.
///
/// The shape of every descriptor, count, and status in the table. `normal`
/// means no extension and no special purpose, which is what a value narrower
/// than a register gets when the ABI does not care about its upper bits.
pub(crate) const I32: AbiParam = AbiParam::normal(ScalarType::I32);

/// A return list of one thirty-two-bit value.
///
/// The shape of a call that answers a status or a descriptor and nothing else.
pub(crate) const I32_RESULT: &[AbiParam] = &[I32];

/// One ordinary sixty-four-bit ABI parameter.
///
/// The shape of every guest address, length and timestamp in the table -- a
/// full machine word, so no extension question arises.
pub(crate) const I64: AbiParam = AbiParam::normal(ScalarType::I64);

/// A return list of one sixty-four-bit value.
///
/// The shape of a call that answers a length, an address or a time.
pub(crate) const I64_RESULT: &[AbiParam] = &[I64];

/// Fixed byte size of one canonical interchange section header.
///
/// The version, the counts and the entry the interchange declares, summing to
/// sixteen. It is the interchange's own header and not
/// [`CONTAINER_HEADER_SIZE`], which sizes the envelope the section sits
/// inside; the two were both spelled `HEADER_SIZE` in their own modules and
/// so could not be told apart at a glance.
#[cfg(any(feature = "compiler-private", test))]
pub(crate) const INTERCHANGE_HEADER_SIZE: usize = 16;

/// The empty parameter list.
///
/// Named rather than written as an empty slice at each site so that a call
/// which genuinely takes nothing is spelled the same way every time, and so the
/// table reads as a table.
pub(crate) const NONE: &[AbiParam] = &[];

/// The record index that names no function in a work record.
///
/// A work lifecycle may leave a hook unbound, and the field that would name the
/// record is a `u32`, so the absent case needs a `u32` no real record index can
/// take. `u32::MAX` is that value, and it is available because the executable's
/// own function count is bounded far below it.
#[cfg(any(feature = "guard-verify", test))]
pub(crate) const NO_FUNCTION: u32 = u32::MAX;

/// An argument list of one thirty-two-bit value.
///
/// Identical in content to [`I32_RESULT`] and named separately because one
/// describes what a call takes and the other what it answers; keeping them
/// distinct is what lets a signature be read without counting positions.
pub(crate) const ONE_I32: &[AbiParam] = &[I32];

/// Every atomic operation, in the order the interchange numbers them.
///
/// The tests walk this against [`SPELLINGS`] to check that the opcode of each
/// combination lands where [`ATOMIC_OPCODE_BASE`] and the two counts say it
/// should. The length is written into the type so that adding an operation
/// without also raising [`ATOMIC_OPERATIONS`] fails to compile.
#[cfg(test)]
pub(crate) const OPERATIONS: [AtomicOperation; 14] = [
    AtomicOperation::Load,
    AtomicOperation::Store,
    AtomicOperation::CompareAndSwap,
    AtomicOperation::Add,
    AtomicOperation::Sub,
    AtomicOperation::And,
    AtomicOperation::Nand,
    AtomicOperation::Or,
    AtomicOperation::Xor,
    AtomicOperation::Exchange,
    AtomicOperation::SignedMin,
    AtomicOperation::SignedMax,
    AtomicOperation::UnsignedMin,
    AtomicOperation::UnsignedMax,
];

/// The four bytes a `.poly` executable section begins with.
///
/// `PXE2`, spelling the PolyASM eXecutable at its second revision, so a reader
/// rejects a section whose framing it cannot walk before it trusts any length
/// Every `wasm-direct::` import [`crate::syscall::DESCRIPTORS`] declares, in
/// the order the table declares them.
///
/// Written out rather than counted. This is the guest's whole production
/// import surface, so what the test guards is that nobody widens it by
/// accident, and a count cannot guard that: a hand-written number beside the
/// table it describes is satisfied by raising the number, which is exactly
/// what happened when `time::sleep-raw` was added and the assertion read
/// `31 != 30`. A name has to be typed here by the same person who typed it
/// into the table, so widening the surface is stated twice on purpose and
/// cannot happen once by accident.
///
/// Order is the table's, not alphabetical, so a diff of this list reads
/// against a diff of the table.
#[cfg(test)]
pub(crate) const PRODUCTION_WASM_DIRECT_IMPORTS: &[&str] = &[
    "wasm-direct::runtime::abort",
    "wasm-direct::runtime::wake",
    "wasm-direct::runtime::current::wake",
    "wasm-direct::runtime::current::id",
    "wasm-direct::interface::pipe::pread-raw",
    "wasm-direct::interface::pipe::pwrite-raw",
    "wasm-direct::interface::pipe::copy-piped",
    "wasm-direct::interface::pipe::close",
    "wasm-direct::interface::pipe::get-max-pipe-size",
    "wasm-direct::interface::pipe::get-pipe-size",
    "wasm-direct::interface::pipe::read-raw",
    "wasm-direct::interface::pipe::write-raw",
    "wasm-direct::interface::socket::recv-raw",
    "wasm-direct::interface::socket::send-raw",
    "wasm-direct::interface::socket-stream::accept-multishot-raw",
    "wasm-direct::interface::socket::bind-tcp-raw",
    "wasm-direct::interface::socket::connect-tcp-raw",
    "wasm-direct::interface::socket::listen",
    "wasm-direct::interface::filesystem::open-file-raw",
    "wasm-direct::interface::filesystem::open-file-with-statx-raw",
    "wasm-direct::interface::filesystem::statx-raw",
    "wasm-direct::interface::filesystem::mkdir-raw",
    "wasm-direct::interface::filesystem::unlink-raw",
    "wasm-direct::interface::filesystem::fsync",
    "wasm-direct::interface::filesystem::rmdir-raw",
    "wasm-direct::interface::filesystem-stream::listdir-raw",
    "wasm-direct::interface::clock::wall-clock-now-raw",
    "wasm-direct::interface::time::sleep-raw",
    "wasm-direct::interface::clock::fill-random-raw",
    "wasm-direct::interface::e-pipe::run-host-raw",
    "wasm-direct::interface::e-pipe::spawn-raw",
];

/// The prefix every name in the guest's production import surface carries.
///
/// Split out because the inventory test filters
/// [`crate::syscall::DESCRIPTORS`] by it and the same spelling decides what
/// [`PRODUCTION_WASM_DIRECT_IMPORTS`] has to list; two literals could drift
/// apart and leave a whole family of imports unguarded.
#[cfg(test)]
pub(crate) const PRODUCTION_WASM_DIRECT_PREFIX: &str = "wasm-direct::";

/// inside. Named for the bytes it spells rather than as `MAGIC` because
/// `POLY_MAGIC` is also a magic in this crate, and a bare `MAGIC` in either
/// module could not say which thing it opened.
pub(crate) const PXE2_MAGIC: [u8; 4] = *b"PXE2";

/// The encoded bytes of one relocation's fixed header in a `.poly` executable.
///
/// The offset and the place offset as `u32`s, a kind byte, a target byte, the
/// name length as a `u16`, the addend as an `i64`, then the target offset and
/// target index as `u32`s: twenty-eight bytes. It is four wider than its
/// interchange counterpart because the canonical form also carries
/// `place_offset`, which distinguishes where the fixup is written from what it
/// is computed relative to.
pub(crate) const RELOCATION_HEADER_BYTES: usize = 28;

/// The encoded bytes of one relocation's fixed header in an interchange
/// section.
///
/// The same fields as the canonical executable's relocation header minus
/// `place_offset`: twenty-four bytes.
#[cfg(any(feature = "compiler-private", test))]
pub(crate) const RELOCATION_HEADER_SIZE: usize = 24;

/// The plain return list: one status.
///
/// Almost every call in the table answers exactly this, so it is the default
/// shape and the longer `RET_*` lists are the exceptions that carry an
/// out-value alongside the status.
pub(crate) const RET: &[AbiParam] = &[I32];

/// A return list of a status and one guest address.
pub(crate) const RET_ADDR: &[AbiParam] = &[I32, I64];

/// A return list for an ePipe command: a status, a descriptor and a command
/// address.
pub(crate) const RET_EPIPE_COMMAND: &[AbiParam] = &[I32, I32, I64];

/// A return list of a status and one descriptor.
pub(crate) const RET_FD: &[AbiParam] = &[I32, I32];

/// A return list of a status, a descriptor and a backlog depth.
pub(crate) const RET_FD_BACKLOG: &[AbiParam] = &[I32, I32, I32];

/// A return list of a status, a descriptor and a path address.
pub(crate) const RET_PATH: &[AbiParam] = &[I32, I32, I64];

/// A return list of a status, a descriptor, a path address, a mode and a
/// recursive flag.
///
/// The flag is [`I8_U`] rather than `I32` because it is a boolean and the ABI
/// has to say that its upper bits are zero, not sign.
pub(crate) const RET_PATH_MODE_RECURSIVE: &[AbiParam] =
    &[I32, I32, I64, I32, I8_U];

/// A return list of a status, a descriptor, a path address and an options word.
pub(crate) const RET_PATH_OPTIONS: &[AbiParam] = &[I32, I32, I64, I32];

/// A return list for a pipe copy: a status, the two descriptors and offsets it
/// names, and the byte count moved.
pub(crate) const RET_PIPE_COPY: &[AbiParam] = &[I32, I32, I64, I32, I64, I64];

/// A return list for a pipe read: a status, a descriptor, a buffer address, a
/// length, an offset and a blocking flag.
pub(crate) const RET_PIPE_READ: &[AbiParam] = &[I32, I32, I64, I32, I64, I8_U];

/// A return list for a sequential pipe operation: a status, a descriptor, a
/// length, an address and a blocking flag.
pub(crate) const RET_PIPE_SEQUENTIAL: &[AbiParam] = &[I32, I32, I32, I64, I8_U];

/// A return list for a pipe write: a status, a descriptor, a length, a buffer
/// address, an offset and a blocking flag.
pub(crate) const RET_PIPE_WRITE: &[AbiParam] = &[I32, I32, I32, I64, I64, I8_U];

/// A return list for a random fill: a status, a length and a buffer address.
pub(crate) const RET_RANDOM_FILL: &[AbiParam] = &[I32, I32, I64];

/// A return list for a sleep: a status, the nanoseconds requested and the
/// remaining count.
pub(crate) const RET_SLEEP: &[AbiParam] = &[I32, I64, I32];

/// A return list for a socket receive: a status, a descriptor, a length, a
/// buffer address and a blocking flag.
pub(crate) const RET_SOCKET_READ: &[AbiParam] = &[I32, I32, I32, I64, I8_U];

/// A return list for a socket send: a status, a descriptor, a length, a buffer
/// address and a blocking flag.
pub(crate) const RET_SOCKET_WRITE: &[AbiParam] = &[I32, I32, I32, I64, I8_U];

/// Every atomic width and byte-order spelling, in the order the interchange
/// numbers them.
///
/// Eight-bit first, which has no byte order, then little- and big-endian at
/// each wider width. The length is written into the type so that adding a
/// spelling without also raising [`ATOMIC_SPELLINGS`] fails to compile.
#[cfg(test)]
pub(crate) const SPELLINGS: [AtomicSpelling; 7] = [
    AtomicSpelling::I8,
    AtomicSpelling::I16Little,
    AtomicSpelling::I16Big,
    AtomicSpelling::I32Little,
    AtomicSpelling::I32Big,
    AtomicSpelling::I64Little,
    AtomicSpelling::I64Big,
];

/// An argument list of three machine words.
///
/// The shape of the ePipe transfers: a buffer address, a length and an
/// endpoint.
pub(crate) const THREE_I64: &[AbiParam] = &[I64, I64, I64];

/// The encoded bytes of one work record's fixed header.
///
/// The seven `u32` fields a work lifecycle names -- its id, the records that
/// begin, step and end it, and the counts that follow -- at four bytes each.
/// The JSON payload follows at the length the header gives.
pub(crate) const WORK_HEADER_SIZE: usize = 28;

/// The work identifier the work-table tests build their fixtures around.
///
/// Any value would do; it is seven rather than zero or one so that a test which
/// accidentally reads a default or an index instead of the id fails visibly
/// rather than passing by coincidence.
#[cfg(test)]
pub(crate) const WORK_ID: u32 = 7;

/// Fixed byte size of the work table's own header.
///
/// The version, the work count and the entry the table declares, summing to
/// twelve. Distinct from [`WORK_HEADER_SIZE`], which is the twenty-eight-byte
/// header of one work *record* inside the table: `work.rs` reads both, and
/// while this one was spelled `HEADER_SIZE` the file named two different
/// headers with one obvious name between them.
pub(crate) const WORK_TABLE_HEADER_SIZE: usize = 12;

/// The number of distinct atomic operations PolyASM spells in the interchange.
///
/// Load, store, compare-and-swap, add, sub, and, nand, or, xor, exchange, and
/// the four signed and unsigned minimum and maximum forms. Together with
/// [`ATOMIC_SPELLINGS`] it is what sizes the opcode range PolyASM claims, so
/// the count is written here rather than derived from the enum: a fifteenth
/// operation added without widening the claimed range would silently overlap
/// whatever follows it.
#[cfg(any(feature = "compiler-private", test))]
const ATOMIC_OPERATIONS: u16 = 14;

/// One unsigned eight-bit ABI parameter.
///
/// The only sub-word parameter the syscall table uses, and it is explicitly
/// unsigned because an eight-bit value passed in a machine register has to say
/// how the upper bits are filled; a signed spelling would sign-extend a boolean
/// flag into all ones. It is the shape every boolean syscall argument takes.
const I8_U: AbiParam =
    AbiParam::new(ScalarType::I8, Extension::Unsigned, Purpose::Normal, 0);

#[cfg(any(feature = "compiler-private", test))]
/// Holds the first atomic opcode to the base the numbering is declared at.
///
/// The opcode of an atomic is computed from its operation and spelling
/// indices; this checks that the lowest combination lands exactly on
/// [`ATOMIC_OPCODE_BASE`]. If the computation and the declared base ever
/// disagreed, PolyASM's opcodes would start inside the upstream interchange's
/// range and silently decode as something else.
const _: () = assert!(
    AtomicAccess::load(AtomicSpelling::I8, 0, 0, 0).opcode()
        == ATOMIC_OPCODE_BASE
);

#[cfg(any(feature = "compiler-private", test))]
/// Holds the last atomic opcode one below the fence, where the fence follows.
///
/// [`ATOMIC_FENCE_OPCODE`] is declared as the base plus the full product of
/// [`ATOMIC_OPERATIONS`] and [`ATOMIC_SPELLINGS`]; this checks that the
/// highest access opcode is exactly one below it, so the block PolyASM claims
/// is contiguous with no gap and no overlap at either end.
const _: () = assert!(
    AtomicAccess::new(
        AtomicOperation::UnsignedMax,
        AtomicSpelling::I64Big,
        Some(0),
        0,
        0,
        Some(0),
    )
    .opcode()
        == ATOMIC_FENCE_OPCODE - 1
);
