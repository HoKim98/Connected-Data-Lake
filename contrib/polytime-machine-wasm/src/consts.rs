//! Every constant this crate defines.
//!
//! All of it is the WebAssembly binary format: the section identifiers a module
//! is laid out in, the value types a signature and a global are spelled with,
//! and the one-byte instruction opcodes a body is written in. An opcode here is
//! one byte and not a set of fields, which is the whole difference between this
//! encoding and a register machine's. There is no destination to place and no
//! addressing mode to select, because every operand arrived on the stack.
//!
//! Nothing here restates a PolyASM number. Every PolyASM constant this machine
//! reads comes from `polyasm-format`, which is where the bytecode
//! specification lives.

/// The address width the directive this machine is handed can express.
///
/// Four. A wasm memory argument names a thirty-two-bit offset, so an
/// eight-byte address is refused at this module's access classification
/// rather than emitted as an argument that would drop the upper half.
///
/// It is named here so the restriction reads as a decision about this
/// machine and not as a number sitting in a filter.
pub const ADDRESSED_BYTES: u8 = 4;

/// How wide an address a module is written against by default.
///
/// Thirty-two, which is `wasm32`: the architecture every engine carries, and
/// the one PolyASM's own guest address is as wide as. Sixty-four is
/// [`WIDE_ADDRESS_BITS`] and asks for the memory64 proposal.
pub const ADDRESS_BITS: u32 = 32;

/// How the interpreted placement is spelled in a foreign-call handshake.
///
/// The seam import takes two `i32`s, so the machine the callee is placed on
/// has to be a number by the time it is written, and a record the placement
/// left to the runtime has no machine index to carry. `u32::MAX` is that
/// spelling. It is the **encoding's** and stops here: the trait carries a
/// [`::polytime_core::placement::Placed`], and this is the one line that
/// turns the interpreted variant into the number the import reads.
pub const FOREIGN_INTERPRETED: u32 = u32::MAX;

/// Bytes of linear memory a module declares by default.
///
/// One mebibyte, as sixteen pages. It is a default and not a limit: a guest
/// that needs more says so, and the number is here rather than in the option
/// so that the option states where it came from.
pub const LINEAR_BYTES: u64 = DEFAULT_LINEAR_PAGES * PAGE_BYTES_WIDE;

/// The bytes one patchable unsigned LEB128 field occupies.
///
/// Five, which is what a thirty-two-bit value takes at seven bits a byte. A
/// branch is written before its landing is known and a section is written
/// before its length is, so both are written at full width with the
/// continuation bit set on every byte but the last. WebAssembly accepts a
/// LEB128 that is padded up to the width of its type, which is what makes a
/// patch a write of the same five bytes, leaving everything
/// after them in place.
pub const PADDED_LEB_BYTES: usize = 5;

/// The bytes one WebAssembly page holds.
///
/// Sixty-four kibibytes, which is the unit `memory.grow` works in and the
/// granularity a linear memory is declared in. It is stated in
/// [`::polytime_core::capability::Capabilities::page_bytes`] so that a backend
/// learns it before it walks.
pub const PAGE_BYTES: u32 = 1 << PAGE_BYTES_SHIFT;

/// The kind a refused body reports before it stops.
///
/// One, because PolyASM's `Trap` carries no operand (its schema names none), so
/// the number a refusal is reported with is this machine's to state, and one
/// rather than zero because zero is what a body that ran to its end reports. A
/// directive stream is handed a kind by the guard that decided on the refusal;
/// a selection sees only the step, so this is what it names.
pub const REFUSED_KIND: u32 = 1;

/// The lowest address the guest stack pointer may name by default.
///
/// Zero, because a module declares one linear memory and the guest's stack
/// lives in it: WebAssembly's own value stack is the engine's and holds no
/// guest data, so there is no second space to put a stack in.
pub const STACK_BASE: u64 = 0;

/// Bytes of guest stack above that base by default.
///
/// One page, which is the smallest a memory can grow by and enough for the
/// frames a body opens.
pub const STACK_BYTES: u64 = PAGE_BYTES_WIDE;

/// How wide an address a `wasm64` module is written against.
///
/// Sixty-four. It is a different architecture and not a flag: the memory's
/// limits carry a different byte, every address on the operand stack is an
/// `i64`, and every offset in a memory argument is a sixty-four-bit LEB128.
pub const WIDE_ADDRESS_BITS: u32 = 64;

/// The first ASCII decimal digit.
///
/// A record's export name is its ordinal spelled in decimal, and a digit's
/// byte is this plus its value.
pub(crate) const ASCII_DIGIT_ZERO: u8 = b'0';

/// The block type of a structure that answers nothing.
///
/// Every block, loop and `if` this machine writes leaves the operand stack
/// as it found it, so this is the only block type it spells.
pub(crate) const BLOCK_TYPE_EMPTY: u8 = 0x40;

/// The radix a record ordinal is spelled in.
///
/// Ten, by the definition of the notation rather than by any choice here.
pub(crate) const DECIMAL_RADIX: u32 = 10;

/// How many pages of linear memory a module declares by default.
///
/// Sixteen, which is one mebibyte at [`PAGE_BYTES`]. Named so that
/// [`LINEAR_BYTES`] reads as a page count times a page size, with no bare
/// factor in the product.
pub(crate) const DEFAULT_LINEAR_PAGES: u64 = 16;

/// The export kind that names a function.
pub(crate) const EXPORT_FUNC: u8 = 0x00;

/// The export kind that names a memory.
pub(crate) const EXPORT_MEMORY: u8 = 0x02;

/// The export kind that names a global.
pub(crate) const EXPORT_GLOBAL: u8 = 0x03;

/// The name the linear memory is exported under.
///
/// PolyASM names no export of its own, so this is the runtime's handle on the
/// guest's memory and not something the guest asked for.
pub(crate) const EXPORT_MEMORY_NAME: &str = "memory";

/// The name the register a record answers through is exported under.
///
/// A record is written as a function taking nothing and answering nothing,
/// because PolyASM answers through its register file and not through a
/// value: `Ret` leaves the answer in [`ANSWER_REGISTER`] and stops. A guest
/// register is a module global, and a global nobody exports is one no
/// embedder can read, so without this export a record could be called and
/// its answer could not be collected at all.
pub(crate) const EXPORT_ANSWER_NAME: &str = "answer";

/// The register a record leaves its answer in.
///
/// Register zero, which is the PolyASM calling contract and not this machine's
/// choice, the same register `polytime-machine-gpu` stores out of when it
/// lowers a `Ret`. Two machines that disagreed about it would hand the same
/// body different answers.
pub(crate) const ANSWER_REGISTER: u64 = 0;

/// The byte every exported record's name opens with.
///
/// A record has an ordinal and no name a module may carry, so its export is
/// this letter and the ordinal's decimal digits.
pub(crate) const EXPORT_RECORD_PREFIX: u8 = b'r';

/// The function index of the import a call to another machine goes through.
pub(crate) const FUNCTION_FOREIGN: u32 = 2;

/// The function index of the import a host call goes through.
pub(crate) const FUNCTION_HOST: u32 = 0;

/// The function index of the import a refusal goes through.
pub(crate) const FUNCTION_TRAP: u32 = 1;

/// How many functions this module imports before its own begin.
///
/// Every defined record's function index is this plus the record's ordinal,
/// which is what lets a call be written before the callee is opened.
pub(crate) const IMPORTED_FUNCTIONS: u32 = 3;

/// The name of the import a call to a record on another machine goes through.
///
/// WebAssembly cannot enter an eBPF program or a synthesised design, so a
/// record the placement put elsewhere is reached by handing the runtime the
/// record and the machine it is placed on. This is the seam, and it is an
/// import because it is the only shape the seam can have here.
pub(crate) const IMPORT_FOREIGN: &str = "foreign";

/// The import kind that names a function.
pub(crate) const IMPORT_FUNC: u8 = 0x00;

/// The name of the import a host call goes through.
pub(crate) const IMPORT_HOST: &str = "host";

/// The module every import is asked of.
pub(crate) const IMPORT_MODULE: &str = "polytime";

/// The name of the import a refusal goes through.
pub(crate) const IMPORT_TRAP: &str = "trap";

/// The value every register global is initialised to.
///
/// Zero, because a record begins with its file cleared. It is the value the
/// file truthfully holds at entry, and nothing stands in for an unknown
/// one.
pub(crate) const INITIAL_REGISTER: i64 = 0;

/// How many value bits one LEB128 byte carries.
///
/// Seven, because the eighth is [`LEB_MORE_BIT`]. It is the definition of the
/// encoding itself, and naming it keeps the shift and the mask
/// derived from one number.
pub(crate) const LEB_GROUP_BITS: u32 = 7;

/// The bits of one LEB128 byte that carry value.
///
/// Declared at the width the values being encoded are held in, because it is
/// applied to a `u64` before the byte is taken. Derived from
/// [`LEB_GROUP_BITS`] so that the mask and the shift cannot disagree.
pub(crate) const LEB_GROUP_MASK: u64 = (1 << LEB_GROUP_BITS) - 1;

/// The bit one LEB128 byte sets to say another follows.
///
/// The top bit of the byte, which is what [`LEB_GROUP_MASK`] leaves free.
pub(crate) const LEB_MORE_BIT: u8 = 1 << LEB_GROUP_BITS;

/// The bit a signed LEB128 byte's sign is read from.
///
/// The highest value bit of the group, so a signed encoding stops once the
/// remaining value agrees with it. Derived from [`LEB_GROUP_BITS`] for the
/// same reason [`LEB_GROUP_MASK`] is.
pub(crate) const LEB_SIGN_BIT: u8 = 1 << (LEB_GROUP_BITS - 1);

/// The limits flag of a thirty-two-bit memory with no ceiling.
pub(crate) const LIMITS_MIN: u8 = 0x00;

/// The limits flag of a sixty-four-bit memory with no ceiling.
///
/// Bit two is the memory64 proposal's index-type flag: with it set the
/// memory is addressed by an `i64` and every offset in a memory argument is a
/// sixty-four-bit LEB128.
pub(crate) const LIMITS_MIN_64: u8 = 0x04;

/// The local holding which segment of a record runs next.
///
/// WebAssembly has no transfer to an arbitrary instruction, so a record whose
/// steps branch is rebuilt as a loop over a `br_table`, and this local is what
/// that table reads. It is zero-initialised, which is the entry segment.
pub(crate) const LOCAL_DISPATCH: u32 = 0;

/// How many groups of locals every record's body declares.
///
/// Two: one `i32` for the dispatch, and one `i64` for the single step that
/// needs a scratch, which is a byte-order reversal. They cost nothing where
/// they are unread, a local an engine sees no use of is not a register it
/// allocates.
pub(crate) const LOCAL_GROUPS: u32 = 2;

/// The local a step stages its first operand in.
///
/// A stack machine needs no scratch for an ordinary step: both operands are
/// pushed and consumed. A byte-order reversal is the exception (it reads one
/// value many times), so two locals exist for it and nothing else uses them.
pub(crate) const LOCAL_SCRATCH_LEFT: u32 = 1;

/// The prefixed selector answering a thirty-two-bit float as a signed
/// thirty-two-bit integer, clamped rather than refused.
pub(crate) const MISC_I32_TRUNC_SAT_F32_S: u32 = 0;

/// The prefixed selector answering a thirty-two-bit float as an unsigned
/// thirty-two-bit integer, clamped rather than refused.
pub(crate) const MISC_I32_TRUNC_SAT_F32_U: u32 = 1;

/// The prefixed selector answering a sixty-four-bit float as a signed
/// thirty-two-bit integer, clamped rather than refused.
pub(crate) const MISC_I32_TRUNC_SAT_F64_S: u32 = 2;

/// The prefixed selector answering a sixty-four-bit float as an unsigned
/// thirty-two-bit integer, clamped rather than refused.
pub(crate) const MISC_I32_TRUNC_SAT_F64_U: u32 = 3;

/// The prefixed selector answering a thirty-two-bit float as a signed
/// sixty-four-bit integer, clamped rather than refused.
pub(crate) const MISC_I64_TRUNC_SAT_F32_S: u32 = 4;

/// The prefixed selector answering a thirty-two-bit float as an unsigned
/// sixty-four-bit integer, clamped rather than refused.
pub(crate) const MISC_I64_TRUNC_SAT_F32_U: u32 = 5;

/// The prefixed selector answering a sixty-four-bit float as a signed
/// sixty-four-bit integer, clamped rather than refused.
pub(crate) const MISC_I64_TRUNC_SAT_F64_S: u32 = 6;

/// The prefixed selector answering a sixty-four-bit float as an unsigned
/// sixty-four-bit integer, clamped rather than refused.
pub(crate) const MISC_I64_TRUNC_SAT_F64_U: u32 = 7;

/// The prefixed selector that copies one run of memory over another.
pub(crate) const MISC_MEMORY_COPY: u32 = 10;

/// The prefixed selector that writes one byte across a run of memory.
pub(crate) const MISC_MEMORY_FILL: u32 = 11;

/// The mutability flag of a global something writes.
pub(crate) const MUTABLE: u8 = 0x01;

/// The instruction that opens a block a branch leaves forward.
pub(crate) const OP_BLOCK: u8 = 0x02;

/// The instruction that leaves a structure by its depth.
pub(crate) const OP_BR: u8 = 0x0c;

/// The instruction that leaves a structure when its operand is set.
pub(crate) const OP_BR_IF: u8 = 0x0d;

/// The instruction that leaves whichever structure an index names.
///
/// This is the dispatch a record's own transfers are rebuilt on: a segment
/// index goes in and the structure whose end is that segment's first
/// instruction is left.
pub(crate) const OP_BR_TABLE: u8 = 0x0e;

/// The instruction that enters a function by its index.
pub(crate) const OP_CALL: u8 = 0x10;

/// The instruction that enters whichever function a table slot names.
pub(crate) const OP_CALL_INDIRECT: u8 = 0x11;

/// The instruction that closes a structure, and the byte an expression ends
/// with.
pub(crate) const OP_END: u8 = 0x0b;

/// The instruction that answers the magnitude of a thirty-two-bit float.
pub(crate) const OP_F32_ABS: u8 = 0x8b;

/// The instruction that answers a thirty-two-bit float sum.
pub(crate) const OP_F32_ADD: u8 = 0x92;

/// The instruction that answers a thirty-two-bit float rounded up.
pub(crate) const OP_F32_CEIL: u8 = 0x8d;

/// The instruction that answers a signed thirty-two-bit integer as a
/// thirty-two-bit float.
pub(crate) const OP_F32_CONVERT_I32_S: u8 = 0xb2;

/// The instruction that answers an unsigned thirty-two-bit integer as a
/// thirty-two-bit float.
pub(crate) const OP_F32_CONVERT_I32_U: u8 = 0xb3;

/// The instruction that answers a signed sixty-four-bit integer as a
/// thirty-two-bit float.
pub(crate) const OP_F32_CONVERT_I64_S: u8 = 0xb4;

/// The instruction that answers an unsigned sixty-four-bit integer as a
/// thirty-two-bit float.
pub(crate) const OP_F32_CONVERT_I64_U: u8 = 0xb5;

/// The instruction that answers a thirty-two-bit float wearing another's sign.
pub(crate) const OP_F32_COPYSIGN: u8 = 0x98;

/// The instruction that answers a sixty-four-bit float narrowed to thirty-two
/// bits.
pub(crate) const OP_F32_DEMOTE_F64: u8 = 0xb6;

/// The instruction that answers a thirty-two-bit float quotient.
pub(crate) const OP_F32_DIV: u8 = 0x95;

/// The instruction that answers whether two thirty-two-bit floats are equal.
pub(crate) const OP_F32_EQ: u8 = 0x5b;

/// The instruction that answers a thirty-two-bit float rounded down.
pub(crate) const OP_F32_FLOOR: u8 = 0x8e;

/// The instruction that answers a thirty-two-bit float less-or-equal.
pub(crate) const OP_F32_LE: u8 = 0x5f;

/// The instruction that answers a thirty-two-bit float less-than.
pub(crate) const OP_F32_LT: u8 = 0x5d;

/// The instruction that answers the greater of two thirty-two-bit floats.
pub(crate) const OP_F32_MAX: u8 = 0x97;

/// The instruction that answers the lesser of two thirty-two-bit floats.
pub(crate) const OP_F32_MIN: u8 = 0x96;

/// The instruction that answers a thirty-two-bit float product.
pub(crate) const OP_F32_MUL: u8 = 0x94;

/// The instruction that answers whether two thirty-two-bit floats differ.
pub(crate) const OP_F32_NE: u8 = 0x5c;

/// The instruction that answers a thirty-two-bit float rounded to even.
pub(crate) const OP_F32_NEAREST: u8 = 0x90;

/// The instruction that answers a thirty-two-bit float with its sign flipped.
pub(crate) const OP_F32_NEG: u8 = 0x8c;

/// The instruction that answers the bits of a thirty-two-bit integer as a
/// float.
pub(crate) const OP_F32_REINTERPRET_I32: u8 = 0xbe;

/// The instruction that answers the square root of a thirty-two-bit float.
pub(crate) const OP_F32_SQRT: u8 = 0x91;

/// The instruction that answers a thirty-two-bit float difference.
pub(crate) const OP_F32_SUB: u8 = 0x93;

/// The instruction that answers a thirty-two-bit float rounded toward zero.
pub(crate) const OP_F32_TRUNC: u8 = 0x8f;

/// The instruction that answers the magnitude of a sixty-four-bit float.
pub(crate) const OP_F64_ABS: u8 = 0x99;

/// The instruction that answers a sixty-four-bit float sum.
pub(crate) const OP_F64_ADD: u8 = 0xa0;

/// The instruction that answers a sixty-four-bit float rounded up.
pub(crate) const OP_F64_CEIL: u8 = 0x9b;

/// The instruction that answers a signed thirty-two-bit integer as a
/// sixty-four-bit float.
pub(crate) const OP_F64_CONVERT_I32_S: u8 = 0xb7;

/// The instruction that answers an unsigned thirty-two-bit integer as a
/// sixty-four-bit float.
pub(crate) const OP_F64_CONVERT_I32_U: u8 = 0xb8;

/// The instruction that answers a signed sixty-four-bit integer as a
/// sixty-four-bit float.
pub(crate) const OP_F64_CONVERT_I64_S: u8 = 0xb9;

/// The instruction that answers an unsigned sixty-four-bit integer as a
/// sixty-four-bit float.
pub(crate) const OP_F64_CONVERT_I64_U: u8 = 0xba;

/// The instruction that answers a sixty-four-bit float wearing another's sign.
pub(crate) const OP_F64_COPYSIGN: u8 = 0xa6;

/// The instruction that answers a sixty-four-bit float quotient.
pub(crate) const OP_F64_DIV: u8 = 0xa3;

/// The instruction that answers whether two sixty-four-bit floats are equal.
pub(crate) const OP_F64_EQ: u8 = 0x61;

/// The instruction that answers a sixty-four-bit float rounded down.
pub(crate) const OP_F64_FLOOR: u8 = 0x9c;

/// The instruction that answers a sixty-four-bit float less-or-equal.
pub(crate) const OP_F64_LE: u8 = 0x65;

/// The instruction that answers a sixty-four-bit float less-than.
pub(crate) const OP_F64_LT: u8 = 0x63;

/// The instruction that answers the greater of two sixty-four-bit floats.
pub(crate) const OP_F64_MAX: u8 = 0xa5;

/// The instruction that answers the lesser of two sixty-four-bit floats.
pub(crate) const OP_F64_MIN: u8 = 0xa4;

/// The instruction that answers a sixty-four-bit float product.
pub(crate) const OP_F64_MUL: u8 = 0xa2;

/// The instruction that answers whether two sixty-four-bit floats differ.
pub(crate) const OP_F64_NE: u8 = 0x62;

/// The instruction that answers a sixty-four-bit float rounded to even.
pub(crate) const OP_F64_NEAREST: u8 = 0x9e;

/// The instruction that answers a sixty-four-bit float with its sign flipped.
pub(crate) const OP_F64_NEG: u8 = 0x9a;

/// The instruction that answers a thirty-two-bit float widened to sixty-four
/// bits.
pub(crate) const OP_F64_PROMOTE_F32: u8 = 0xbb;

/// The instruction that answers the bits of a sixty-four-bit integer as a
/// float.
pub(crate) const OP_F64_REINTERPRET_I64: u8 = 0xbf;

/// The instruction that answers the square root of a sixty-four-bit float.
pub(crate) const OP_F64_SQRT: u8 = 0x9f;

/// The instruction that answers a sixty-four-bit float difference.
pub(crate) const OP_F64_SUB: u8 = 0xa1;

/// The instruction that answers a sixty-four-bit float rounded toward zero.
pub(crate) const OP_F64_TRUNC: u8 = 0x9d;

/// The instruction that reads a global onto the stack.
pub(crate) const OP_GLOBAL_GET: u8 = 0x23;

/// The instruction that writes the stack into a global.
pub(crate) const OP_GLOBAL_SET: u8 = 0x24;

/// The instruction that answers a thirty-two-bit sum.
pub(crate) const OP_I32_ADD: u8 = 0x6a;

/// The instruction that answers a thirty-two-bit conjunction.
pub(crate) const OP_I32_AND: u8 = 0x71;

/// The instruction that answers the leading zeroes of a thirty-two-bit integer.
pub(crate) const OP_I32_CLZ: u8 = 0x67;

/// The instruction that places a thirty-two-bit integer.
pub(crate) const OP_I32_CONST: u8 = 0x41;

/// The instruction that answers the trailing zeroes of a thirty-two-bit
/// integer.
pub(crate) const OP_I32_CTZ: u8 = 0x68;

/// The instruction that answers a signed thirty-two-bit quotient.
pub(crate) const OP_I32_DIV_S: u8 = 0x6d;

/// The instruction that answers an unsigned thirty-two-bit quotient.
pub(crate) const OP_I32_DIV_U: u8 = 0x6e;

/// The instruction that answers whether two thirty-two-bit integers are equal.
pub(crate) const OP_I32_EQ: u8 = 0x46;

/// The instruction that answers whether a thirty-two-bit integer is zero.
pub(crate) const OP_I32_EQZ: u8 = 0x45;

/// The instruction that answers a signed thirty-two-bit greater-or-equal.
pub(crate) const OP_I32_GE_S: u8 = 0x4e;

/// The instruction that answers an unsigned thirty-two-bit greater-or-equal.
pub(crate) const OP_I32_GE_U: u8 = 0x4f;

/// The instruction that answers a signed thirty-two-bit greater-than.
pub(crate) const OP_I32_GT_S: u8 = 0x4a;

/// The instruction that answers an unsigned thirty-two-bit greater-than.
pub(crate) const OP_I32_GT_U: u8 = 0x4b;

/// The instruction that answers a signed thirty-two-bit less-or-equal.
pub(crate) const OP_I32_LE_S: u8 = 0x4c;

/// The instruction that answers an unsigned thirty-two-bit less-or-equal.
pub(crate) const OP_I32_LE_U: u8 = 0x4d;

/// The instruction that answers a signed thirty-two-bit less-than.
pub(crate) const OP_I32_LT_S: u8 = 0x48;

/// The instruction that answers an unsigned thirty-two-bit less-than.
pub(crate) const OP_I32_LT_U: u8 = 0x49;

/// The instruction that answers a thirty-two-bit product.
pub(crate) const OP_I32_MUL: u8 = 0x6c;

/// The instruction that answers whether two thirty-two-bit integers differ.
pub(crate) const OP_I32_NE: u8 = 0x47;

/// The instruction that answers a thirty-two-bit disjunction.
pub(crate) const OP_I32_OR: u8 = 0x72;

/// The instruction that answers the set bits of a thirty-two-bit integer.
pub(crate) const OP_I32_POPCNT: u8 = 0x69;

/// The instruction that answers the bits of a thirty-two-bit float as an
/// integer.
pub(crate) const OP_I32_REINTERPRET_F32: u8 = 0xbc;

/// The instruction that answers a signed thirty-two-bit remainder.
pub(crate) const OP_I32_REM_S: u8 = 0x6f;

/// The instruction that answers an unsigned thirty-two-bit remainder.
pub(crate) const OP_I32_REM_U: u8 = 0x70;

/// The instruction that answers a thirty-two-bit left rotation.
pub(crate) const OP_I32_ROTL: u8 = 0x77;

/// The instruction that answers a thirty-two-bit right rotation.
pub(crate) const OP_I32_ROTR: u8 = 0x78;

/// The instruction that answers a thirty-two-bit left shift.
pub(crate) const OP_I32_SHL: u8 = 0x74;

/// The instruction that answers an arithmetic thirty-two-bit right shift.
pub(crate) const OP_I32_SHR_S: u8 = 0x75;

/// The instruction that answers a logical thirty-two-bit right shift.
pub(crate) const OP_I32_SHR_U: u8 = 0x76;

/// The instruction that answers a thirty-two-bit difference.
pub(crate) const OP_I32_SUB: u8 = 0x6b;

/// The instruction that answers a thirty-two-bit float as a signed
/// thirty-two-bit integer.
pub(crate) const OP_I32_TRUNC_F32_S: u8 = 0xa8;

/// The instruction that answers a thirty-two-bit float as an unsigned
/// thirty-two-bit integer.
pub(crate) const OP_I32_TRUNC_F32_U: u8 = 0xa9;

/// The instruction that answers a sixty-four-bit float as a signed
/// thirty-two-bit integer.
pub(crate) const OP_I32_TRUNC_F64_S: u8 = 0xaa;

/// The instruction that answers a sixty-four-bit float as an unsigned
/// thirty-two-bit integer.
pub(crate) const OP_I32_TRUNC_F64_U: u8 = 0xab;

/// The instruction that answers a sixty-four-bit integer narrowed to thirty-two
/// bits.
pub(crate) const OP_I32_WRAP_I64: u8 = 0xa7;

/// The instruction that answers a thirty-two-bit exclusive disjunction.
pub(crate) const OP_I32_XOR: u8 = 0x73;

/// The instruction that answers a sixty-four-bit sum.
pub(crate) const OP_I64_ADD: u8 = 0x7c;

/// The instruction that answers a sixty-four-bit conjunction.
pub(crate) const OP_I64_AND: u8 = 0x83;

/// The instruction that answers the leading zeroes of a sixty-four-bit integer.
pub(crate) const OP_I64_CLZ: u8 = 0x79;

/// The instruction that places a sixty-four-bit integer.
pub(crate) const OP_I64_CONST: u8 = 0x42;

/// The instruction that answers the trailing zeroes of a sixty-four-bit
/// integer.
pub(crate) const OP_I64_CTZ: u8 = 0x7a;

/// The instruction that answers a signed sixty-four-bit quotient.
pub(crate) const OP_I64_DIV_S: u8 = 0x7f;

/// The instruction that answers an unsigned sixty-four-bit quotient.
pub(crate) const OP_I64_DIV_U: u8 = 0x80;

/// The instruction that answers whether two sixty-four-bit integers are equal.
pub(crate) const OP_I64_EQ: u8 = 0x51;

/// The instruction that answers whether a sixty-four-bit integer is zero.
pub(crate) const OP_I64_EQZ: u8 = 0x50;

/// The instruction that answers the low two bytes of a sixty-four-bit integer
/// widened with its sign.
pub(crate) const OP_I64_EXTEND16_S: u8 = 0xc3;

/// The instruction that answers the low four bytes of a sixty-four-bit integer
/// widened with its sign.
pub(crate) const OP_I64_EXTEND32_S: u8 = 0xc4;

/// The instruction that answers the low byte of a sixty-four-bit integer
/// widened with its sign.
pub(crate) const OP_I64_EXTEND8_S: u8 = 0xc2;

/// The instruction that answers a thirty-two-bit integer widened with zeroes.
pub(crate) const OP_I64_EXTEND_I32_U: u8 = 0xad;

/// The instruction that answers a signed sixty-four-bit greater-or-equal.
pub(crate) const OP_I64_GE_S: u8 = 0x59;

/// The instruction that answers an unsigned sixty-four-bit greater-or-equal.
pub(crate) const OP_I64_GE_U: u8 = 0x5a;

/// The instruction that answers a signed sixty-four-bit greater-than.
pub(crate) const OP_I64_GT_S: u8 = 0x55;

/// The instruction that answers an unsigned sixty-four-bit greater-than.
pub(crate) const OP_I64_GT_U: u8 = 0x56;

/// The instruction that answers a signed sixty-four-bit less-or-equal.
pub(crate) const OP_I64_LE_S: u8 = 0x57;

/// The instruction that answers an unsigned sixty-four-bit less-or-equal.
pub(crate) const OP_I64_LE_U: u8 = 0x58;

/// The instruction that reads a sixty-four-bit integer from memory.
pub(crate) const OP_I64_LOAD: u8 = 0x29;

/// The instruction that reads two bytes, signed, into a sixty-four-bit integer
/// from memory.
pub(crate) const OP_I64_LOAD16_S: u8 = 0x32;

/// The instruction that reads two bytes, unsigned, into a sixty-four-bit
/// integer from memory.
pub(crate) const OP_I64_LOAD16_U: u8 = 0x33;

/// The instruction that reads four bytes, signed, into a sixty-four-bit integer
/// from memory.
pub(crate) const OP_I64_LOAD32_S: u8 = 0x34;

/// The instruction that reads four bytes, unsigned, into a sixty-four-bit
/// integer from memory.
pub(crate) const OP_I64_LOAD32_U: u8 = 0x35;

/// The instruction that reads one byte, signed, into a sixty-four-bit integer
/// from memory.
pub(crate) const OP_I64_LOAD8_S: u8 = 0x30;

/// The instruction that reads one byte, unsigned, into a sixty-four-bit integer
/// from memory.
pub(crate) const OP_I64_LOAD8_U: u8 = 0x31;

/// The instruction that answers a signed sixty-four-bit less-than.
pub(crate) const OP_I64_LT_S: u8 = 0x53;

/// The instruction that answers an unsigned sixty-four-bit less-than.
pub(crate) const OP_I64_LT_U: u8 = 0x54;

/// The instruction that answers a sixty-four-bit product.
pub(crate) const OP_I64_MUL: u8 = 0x7e;

/// The instruction that answers whether two sixty-four-bit integers differ.
pub(crate) const OP_I64_NE: u8 = 0x52;

/// The instruction that answers a sixty-four-bit disjunction.
pub(crate) const OP_I64_OR: u8 = 0x84;

/// The instruction that answers the set bits of a sixty-four-bit integer.
pub(crate) const OP_I64_POPCNT: u8 = 0x7b;

/// The instruction that answers the bits of a sixty-four-bit float as an
/// integer.
pub(crate) const OP_I64_REINTERPRET_F64: u8 = 0xbd;

/// The instruction that answers a signed sixty-four-bit remainder.
pub(crate) const OP_I64_REM_S: u8 = 0x81;

/// The instruction that answers an unsigned sixty-four-bit remainder.
pub(crate) const OP_I64_REM_U: u8 = 0x82;

/// The instruction that answers a sixty-four-bit left rotation.
pub(crate) const OP_I64_ROTL: u8 = 0x89;

/// The instruction that answers a sixty-four-bit right rotation.
pub(crate) const OP_I64_ROTR: u8 = 0x8a;

/// The instruction that answers a sixty-four-bit left shift.
pub(crate) const OP_I64_SHL: u8 = 0x86;

/// The instruction that answers an arithmetic sixty-four-bit right shift.
pub(crate) const OP_I64_SHR_S: u8 = 0x87;

/// The instruction that answers a logical sixty-four-bit right shift.
pub(crate) const OP_I64_SHR_U: u8 = 0x88;

/// The instruction that writes a sixty-four-bit integer into memory.
pub(crate) const OP_I64_STORE: u8 = 0x37;

/// The instruction that writes the low two bytes of a sixty-four-bit integer
/// into memory.
pub(crate) const OP_I64_STORE16: u8 = 0x3d;

/// The instruction that writes the low four bytes of a sixty-four-bit integer
/// into memory.
pub(crate) const OP_I64_STORE32: u8 = 0x3e;

/// The instruction that writes the low byte of a sixty-four-bit integer into
/// memory.
pub(crate) const OP_I64_STORE8: u8 = 0x3c;

/// The instruction that answers a sixty-four-bit difference.
pub(crate) const OP_I64_SUB: u8 = 0x7d;

/// The instruction that answers a thirty-two-bit float as a signed
/// sixty-four-bit integer.
pub(crate) const OP_I64_TRUNC_F32_S: u8 = 0xae;

/// The instruction that answers a thirty-two-bit float as an unsigned
/// sixty-four-bit integer.
pub(crate) const OP_I64_TRUNC_F32_U: u8 = 0xaf;

/// The instruction that answers a sixty-four-bit float as a signed
/// sixty-four-bit integer.
pub(crate) const OP_I64_TRUNC_F64_S: u8 = 0xb0;

/// The instruction that answers a sixty-four-bit float as an unsigned
/// sixty-four-bit integer.
pub(crate) const OP_I64_TRUNC_F64_U: u8 = 0xb1;

/// The instruction that answers a sixty-four-bit exclusive disjunction.
pub(crate) const OP_I64_XOR: u8 = 0x85;

/// The instruction that reads a local onto the stack.
pub(crate) const OP_LOCAL_GET: u8 = 0x20;

/// The instruction that writes the stack into a local.
pub(crate) const OP_LOCAL_SET: u8 = 0x21;

/// The instruction that opens a structure a branch re-enters.
pub(crate) const OP_LOOP: u8 = 0x03;

/// The byte every saturating conversion and bulk memory step opens with.
///
/// WebAssembly ran out of single-byte opcodes, so these are a prefix and a
/// LEB128 selector rather than one byte, which is why they are spelled as two
/// constants here.
pub(crate) const OP_PREFIX_MISC: u8 = 0xfc;

/// The instruction that answers this function's caller.
pub(crate) const OP_RETURN: u8 = 0x0f;

/// The instruction that answers one of two values by a condition.
pub(crate) const OP_SELECT: u8 = 0x1b;

/// The instruction that refuses to go on.
pub(crate) const OP_UNREACHABLE: u8 = 0x00;

/// How many digits an ordinal's decimal spelling may take.
///
/// Ten, which is what the widest ordinal needs. It is a bound and not a
/// length: an export name is written from the digits that are used and no
/// others.
pub(crate) const ORDINAL_DIGITS: usize = 10;

/// The power of two WebAssembly's page size is.
///
/// Sixteen, which is sixty-four kibibytes. It is the specification's page and
/// not the host's, so it is a fact of the format; it is
/// written as a shift so that [`PAGE_BYTES`] and [`PAGE_BYTES_WIDE`] are the
/// same number in two widths without either converting to the other.
pub(crate) const PAGE_BYTES_SHIFT: u32 = 16;

/// [`PAGE_BYTES`] in the width a memory size is measured in.
///
/// A page size is a `u32` because that is what the format's limits field
/// carries, and a byte count is a `u64` because a sixty-four-bit memory
/// outgrows it. Both are shifted from [`PAGE_BYTES_SHIFT`] rather than
/// converted from each other, so the two spellings cannot drift and neither
/// needs a narrowing to reach the other.
pub(crate) const PAGE_BYTES_WIDE: u64 = 1 << PAGE_BYTES_SHIFT;

/// How many banks of registers a module declares globals for.
///
/// Two: the integer bank and the float bank above it. A float register holds
/// bits until an instruction reads them, so both banks are `i64` and only
/// their position tells them apart.
pub(crate) const REGISTER_BANKS: u64 = 2;

/// [`REGISTER_BANKS`] as an index into the module's globals.
///
/// The same count in the width a global index carries, declared once in each
/// width rather than converted where the stack pointer is looked up.
pub(crate) const REGISTER_BANKS_NARROW: u32 = 2;

/// How many bytes one guest register holds.
///
/// Eight. Every global this module declares is `i64` because a PolyASM
/// register is sixty-four bits wide, and the widest access a directive can
/// ask for is one whole register.
pub(crate) const REGISTER_BYTES: u32 = 8;

/// The callee-saved bank one frame step preserves.
///
/// Always empty. It is a parameter of the directive and of this target: a
/// guest register here is a module global, and nothing a call does disturbs
/// one, so there is no bank to write to memory and read back.
pub(crate) const SAVES_NOTHING: u32 = 0;

/// The section that carries every function body.
pub(crate) const SECTION_CODE: u8 = 0x0a;

/// The section that fills the table an indirect call reads.
pub(crate) const SECTION_ELEMENT: u8 = 0x09;

/// The section that names what an embedder may reach.
pub(crate) const SECTION_EXPORT: u8 = 0x07;

/// The section that gives every defined function its type.
pub(crate) const SECTION_FUNCTION: u8 = 0x03;

/// The section that declares the register file.
pub(crate) const SECTION_GLOBAL: u8 = 0x06;

/// The section that names what the embedder must supply.
pub(crate) const SECTION_IMPORT: u8 = 0x02;

/// The section that declares the linear memory.
pub(crate) const SECTION_MEMORY: u8 = 0x05;

/// The section that declares the table an indirect call reads.
pub(crate) const SECTION_TABLE: u8 = 0x04;

/// The section that carries every function signature.
pub(crate) const SECTION_TYPE: u8 = 0x01;

/// The type index of a function taking a record and a machine.
pub(crate) const SIGNATURE_FOREIGN: u32 = 2;

/// The type index of a function taking one ordinal.
pub(crate) const SIGNATURE_HOST: u32 = 1;

/// The type index every record's function has.
///
/// It takes nothing and answers nothing: PolyASM passes its arguments and its
/// answer in registers, and a register here is a module global, so a call
/// carries no operand at all.
pub(crate) const SIGNATURE_RECORD: u32 = 0;

/// How many globals the guest stack pointer takes.
///
/// One, sitting above both register banks. Named so that
/// [`crate::module::register_globals`] reads as a sum of what it declares
/// with no bare one in an arithmetic expression.
pub(crate) const STACK_POINTER_GLOBALS: u64 = 1;

/// The element type of a table an indirect call reads.
pub(crate) const TABLE_FUNCREF: u8 = 0x70;

/// The type constructor that opens a function signature.
pub(crate) const TYPE_FUNCTION: u8 = 0x60;

/// The value type of a thirty-two-bit integer.
pub(crate) const TYPE_I32: u8 = 0x7f;

/// The value type of a sixty-four-bit integer.
pub(crate) const TYPE_I64: u8 = 0x7e;

/// The four bytes every WebAssembly module opens with.
pub(crate) const WASM_MAGIC: [u8; 4] = [0x00, 0x61, 0x73, 0x6d];

/// The binary format version this machine writes.
pub(crate) const WASM_VERSION: [u8; 4] = [0x01, 0x00, 0x00, 0x00];
