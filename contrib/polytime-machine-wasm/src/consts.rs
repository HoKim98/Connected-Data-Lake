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

/// The operand slot a step names the register it writes in.
///
/// The first. Every schema in the registry that writes a register names it
/// there, which is what lets one reader ask [`::polyasm_format::bank::banks`]
/// which file a destination belongs to without knowing the schema.
pub(crate) const DESTINATION_SLOT: usize = 0;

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

/// How many bytes a single-precision float occupies.
///
/// The width `f32.load` and `f32.store` move, so a floating-point access the
/// registry declares at this width is the one they spell.
pub(crate) const FLOAT_NARROW_BYTES: u8 = 4;

/// How many bytes a double-precision float occupies.
pub(crate) const FLOAT_WIDE_BYTES: u8 = 8;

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

/// The value every vector register global is initialised to.
///
/// Sixteen zero bytes, for the reason [`INITIAL_REGISTER`] is zero: a record
/// begins with its file cleared, and this is the value the file truthfully
/// holds at entry. Written out as bytes because a `v128` constant carries its
/// hundred and twenty-eight bits literally and has no shorter spelling.
pub(crate) const INITIAL_VECTOR: [u8; 16] = [0; 16];

/// The operand slot a byte shuffle names its right operand in.
///
/// The third. A shuffle names three registers and a constant, and the constant
/// is not one of the slots, so the right operand is where a three-register step
/// puts it.
pub(crate) const SHUFFLE_RIGHT_SLOT: usize = 2;

/// The operand slot a lane insert names the value it writes into a lane.
///
/// The third. An insert names the vector it answers, the vector it starts
/// from and the scalar it puts into one lane, and only the last of those is
/// read out of a file the destination does not name: `VInsertF64` writes the
/// vector file and reads the float one here.
pub(crate) const INSERT_VALUE_SLOT: usize = 2;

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
/// Two: one `i32` for the dispatch, and one group of `i64` scratch, sized by
/// [`SCRATCH_LOCALS`]. They cost nothing where they are unread, a local an
/// engine sees no use of is not a register it allocates.
pub(crate) const LOCAL_GROUPS: u32 = 2;

/// The local a step stages its first operand in.
///
/// A stack machine needs no scratch for an ordinary step: both operands are
/// pushed and consumed. The steps that read one operand many times are the
/// exception, and this is where the first of them is held.
pub(crate) const LOCAL_SCRATCH_LEFT: u32 = 1;

/// The local a step stages its second operand in.
///
/// A widening multiply reads both of its operands four times each (a low half
/// and a high half of either, in four partial products), and a stack machine
/// cannot read a value twice without either duplicating it or holding it. It
/// is held.
pub(crate) const LOCAL_SCRATCH_RIGHT: u32 = 2;

/// The local a step whose answer is two registers stages the low half in.
///
/// A doubled-width sum and a widening multiply each write two guest
/// registers, and every operand has to be read before either is written
/// because the step may name a register that is both. So the halves are
/// computed into locals first and the two globals are written last.
pub(crate) const LOCAL_SCRATCH_LOW: u32 = 3;

/// The local a step whose answer is two registers stages the high half in.
///
/// Also the carry a doubled-width sum takes out of its low half, which is
/// exactly the value the high half needs and nothing else reads.
pub(crate) const LOCAL_SCRATCH_HIGH: u32 = 4;

/// How many `i64` scratch locals a record's body declares.
///
/// Four, which is what the widest step here holds at once: a widening
/// multiply keeps both operands and both halves of the product. Declared as
/// one number so the count and the highest index named cannot drift; a body
/// that named a local it had not declared is a module a validator refuses
/// whole, and every record in the module would go down with it.
pub(crate) const SCRATCH_LOCALS: u64 = 4;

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

/// How many bits one half of a register holds.
///
/// Thirty-two. A widening multiply builds its upper half out of the four
/// partial products of its operands' halves, and this is the shift that
/// separates them. It is a property of the register width and not of any
/// instruction, which is why it is one name and not a number at each of the
/// eight sites that shift by it.
pub(crate) const HALF_WORD_BITS: i64 = 32;

/// The mask that keeps the lower half of a register.
///
/// Every bit below [`HALF_WORD_BITS`]. A factor kept to this is below two to
/// the thirty-second, so the product of two of them is exact in a register,
/// which is the whole reason the halves are taken at all.
pub(crate) const HALF_WORD_MASK: i64 = (1 << HALF_WORD_BITS) - 1;

/// The shift that spreads a register's sign bit over the whole of it.
///
/// Sixty-three, one below the register width, so an arithmetic shift by it
/// answers all ones for a negative value and zero otherwise. That is the mask
/// a signed widening multiply subtracts the other operand under.
pub(crate) const SIGN_SHIFT: i64 = 63;

/// The operand slot a conditional move names its condition in.
///
/// The second. `FSelect64` names the float file in its other three slots and
/// the integer file here, which is why the slot is named rather than the
/// step's bank being taken for the whole of it.
pub(crate) const SELECT_CONDITION_SLOT: usize = 1;

/// The operand slot a conditional move names the value it answers when the
/// condition is nonzero.
pub(crate) const SELECT_TRUE_SLOT: usize = 2;

/// The operand slot a conditional move names the value it answers when the
/// condition is zero.
pub(crate) const SELECT_FALSE_SLOT: usize = 3;

/// The operand slot a one-operand step names the register it reads in.
///
/// The second, for the same reason [`DESTINATION_SLOT`] is the first: a
/// schema that reads one register names it after the one it writes.
pub(crate) const SOURCE_SLOT: usize = 1;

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

/// The instruction that reads a thirty-two-bit float from memory.
pub(crate) const OP_F32_LOAD: u8 = 0x2a;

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

/// The instruction that writes a thirty-two-bit float into memory.
pub(crate) const OP_F32_STORE: u8 = 0x38;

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

/// The instruction that reads a sixty-four-bit float from memory.
pub(crate) const OP_F64_LOAD: u8 = 0x2b;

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

/// The instruction that writes a sixty-four-bit float into memory.
pub(crate) const OP_F64_STORE: u8 = 0x39;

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

/// The instruction that widens a thirty-two-bit integer, carrying its sign.
///
/// The twin of [`OP_I64_EXTEND_I32_U`], and the one a step whose registry row
/// declares a signed narrow lane needs: a lane extracted with its sign
/// arrives as a negative `i32`, and widening it without the sign would put a
/// number above four thousand million into the register instead.
pub(crate) const OP_I64_EXTEND_I32_S: u8 = 0xac;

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

/// How many banks of registers a module declares globals for without the
/// vector file.
///
/// Two: the integer bank and the float bank above it. A float register holds
/// bits until an instruction reads them, so both banks are `i64` and only
/// their position tells them apart.
pub(crate) const REGISTER_BANKS: u64 = 2;

/// How many it declares with the vector file.
///
/// Three. The vector bank is `v128` and not `i64`, so it cannot share a
/// declaration with the other two, and a module written for an engine without
/// the simd proposal must not declare it at all: a `v128` global is refused
/// whole, taking every record down with it. That is why this is a second count
/// and not a flag beside the first.
pub(crate) const REGISTER_BANKS_VECTOR: u64 = 3;

/// [`REGISTER_BANKS`] as an index into the module's globals.
///
/// The same count in the width a global index carries, declared once in each
/// width rather than converted where the stack pointer is looked up.
pub(crate) const REGISTER_BANKS_NARROW: u32 = 2;

/// [`REGISTER_BANKS_VECTOR`] in that same width.
pub(crate) const REGISTER_BANKS_VECTOR_NARROW: u32 = 3;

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

/// The instruction prefix every vector step carries.
///
/// One byte, and the instruction after it is an unsigned LEB128 selector, the
/// same shape [`OP_PREFIX_MISC`] has. The simd proposal is spelled this way
/// because the single-byte opcode space is full where the proposal stands.
pub(crate) const OP_PREFIX_VECTOR: u8 = 0xfd;

/// The selector that reads a whole vector out of memory.
pub(crate) const VECTOR_V128_LOAD: u32 = 0;

/// The selector that reads eight signed byte lanes into eight halfword ones.
pub(crate) const VECTOR_V128_LOAD8X8_S: u32 = 1;

/// The selector that reads eight unsigned byte lanes into eight halfword ones.
pub(crate) const VECTOR_V128_LOAD8X8_U: u32 = 2;

/// The selector that reads four signed halfword lanes into four word ones.
pub(crate) const VECTOR_V128_LOAD16X4_S: u32 = 3;

/// The selector that reads four unsigned halfword lanes into four word ones.
pub(crate) const VECTOR_V128_LOAD16X4_U: u32 = 4;

/// The selector that reads two signed word lanes into two doubleword ones.
pub(crate) const VECTOR_V128_LOAD32X2_S: u32 = 5;

/// The selector that reads two unsigned word lanes into two doubleword ones.
pub(crate) const VECTOR_V128_LOAD32X2_U: u32 = 6;

/// The selector that writes a whole vector into memory.
pub(crate) const VECTOR_V128_STORE: u32 = 11;

/// The selector that places a vector constant.
///
/// Followed by sixteen bytes and no LEB128 length: a `v128` literal is fixed
/// width, which is what lets a global of this type be initialised without a
/// section that carries a size.
pub(crate) const VECTOR_V128_CONST: u32 = 12;

/// The selector that permutes bytes by a constant naming every lane.
pub(crate) const VECTOR_I8X16_SHUFFLE: u32 = 13;

/// The selector that permutes bytes by a second vector naming every lane.
pub(crate) const VECTOR_I8X16_SWIZZLE: u32 = 14;

/// The selector that repeats the low byte of an integer into every one of
/// sixteen lanes.
pub(crate) const VECTOR_I8X16_SPLAT: u32 = 15;

/// The selector that repeats the low two bytes of an integer into every one of
/// eight lanes.
pub(crate) const VECTOR_I16X8_SPLAT: u32 = 16;

/// The selector that repeats the low four bytes of an integer into every one
/// of four lanes.
pub(crate) const VECTOR_I32X4_SPLAT: u32 = 17;

/// The selector that repeats a whole integer into both lanes.
pub(crate) const VECTOR_I64X2_SPLAT: u32 = 18;

/// The selector that repeats one single-precision float into every one of four
/// lanes.
pub(crate) const VECTOR_F32X4_SPLAT: u32 = 19;

/// The selector that repeats one double-precision float into both lanes.
pub(crate) const VECTOR_F64X2_SPLAT: u32 = 20;

/// The selector that reads one of sixteen byte lanes, carrying its sign.
pub(crate) const VECTOR_I8X16_EXTRACT_LANE_S: u32 = 21;

/// The selector that reads one of sixteen byte lanes, carrying no sign.
///
/// The twin of [`VECTOR_I8X16_EXTRACT_LANE_S`], and which of the two a step
/// is written as is `polyasm-format`'s answer and not a name's: the registry
/// declares the sign a narrow lane crosses with, and both spellings are one
/// row.
pub(crate) const VECTOR_I8X16_EXTRACT_LANE_U: u32 = 22;

/// The selector that writes one of sixteen byte lanes.
pub(crate) const VECTOR_I8X16_REPLACE_LANE: u32 = 23;

/// The selector that reads one of eight halfword lanes, carrying its sign.
pub(crate) const VECTOR_I16X8_EXTRACT_LANE_S: u32 = 24;

/// The selector that reads one of eight halfword lanes, carrying no sign.
pub(crate) const VECTOR_I16X8_EXTRACT_LANE_U: u32 = 25;

/// The selector that writes one of eight halfword lanes.
pub(crate) const VECTOR_I16X8_REPLACE_LANE: u32 = 26;

/// The selector that reads one of four word lanes.
///
/// One instruction and not two, because a word lane fills the thirty-two-bit
/// value it answers and there is no sign to carry.
pub(crate) const VECTOR_I32X4_EXTRACT_LANE: u32 = 27;

/// The selector that writes one of four word lanes.
pub(crate) const VECTOR_I32X4_REPLACE_LANE: u32 = 28;

/// The selector that reads one of two doubleword lanes.
pub(crate) const VECTOR_I64X2_EXTRACT_LANE: u32 = 29;

/// The selector that writes one of two doubleword lanes.
pub(crate) const VECTOR_I64X2_REPLACE_LANE: u32 = 30;

/// The selector that reads one of four single-precision lanes.
pub(crate) const VECTOR_F32X4_EXTRACT_LANE: u32 = 31;

/// The selector that writes one of four single-precision lanes.
pub(crate) const VECTOR_F32X4_REPLACE_LANE: u32 = 32;

/// The selector that reads one of two double-precision lanes.
pub(crate) const VECTOR_F64X2_EXTRACT_LANE: u32 = 33;

/// The selector that writes one of two double-precision lanes.
pub(crate) const VECTOR_F64X2_REPLACE_LANE: u32 = 34;

/// The selector that compares sixteen byte lanes for equality.
pub(crate) const VECTOR_I8X16_EQ: u32 = 35;

/// The selector that compares sixteen byte lanes for difference.
pub(crate) const VECTOR_I8X16_NE: u32 = 36;

/// The selector that compares sixteen signed byte lanes for less-than.
pub(crate) const VECTOR_I8X16_LT_S: u32 = 37;

/// The selector that compares sixteen unsigned byte lanes for less-than.
pub(crate) const VECTOR_I8X16_LT_U: u32 = 38;

/// The selector that compares sixteen signed byte lanes for less-or-equal.
pub(crate) const VECTOR_I8X16_LE_S: u32 = 41;

/// The selector that compares sixteen unsigned byte lanes for less-or-equal.
pub(crate) const VECTOR_I8X16_LE_U: u32 = 42;

/// The selector that compares eight halfword lanes for equality.
pub(crate) const VECTOR_I16X8_EQ: u32 = 45;

/// The selector that compares eight halfword lanes for difference.
pub(crate) const VECTOR_I16X8_NE: u32 = 46;

/// The selector that compares eight signed halfword lanes for less-than.
pub(crate) const VECTOR_I16X8_LT_S: u32 = 47;

/// The selector that compares eight unsigned halfword lanes for less-than.
pub(crate) const VECTOR_I16X8_LT_U: u32 = 48;

/// The selector that compares eight signed halfword lanes for less-or-equal.
pub(crate) const VECTOR_I16X8_LE_S: u32 = 51;

/// The selector that compares eight unsigned halfword lanes for less-or-equal.
pub(crate) const VECTOR_I16X8_LE_U: u32 = 52;

/// The selector that compares four word lanes for equality.
pub(crate) const VECTOR_I32X4_EQ: u32 = 55;

/// The selector that compares four word lanes for difference.
pub(crate) const VECTOR_I32X4_NE: u32 = 56;

/// The selector that compares four signed word lanes for less-than.
pub(crate) const VECTOR_I32X4_LT_S: u32 = 57;

/// The selector that compares four unsigned word lanes for less-than.
pub(crate) const VECTOR_I32X4_LT_U: u32 = 58;

/// The selector that compares four signed word lanes for less-or-equal.
pub(crate) const VECTOR_I32X4_LE_S: u32 = 61;

/// The selector that compares four unsigned word lanes for less-or-equal.
pub(crate) const VECTOR_I32X4_LE_U: u32 = 62;

/// The selector that compares four single-precision lanes for equality.
pub(crate) const VECTOR_F32X4_EQ: u32 = 65;

/// The selector that compares four single-precision lanes for difference.
pub(crate) const VECTOR_F32X4_NE: u32 = 66;

/// The selector that compares four single-precision lanes for less-than.
pub(crate) const VECTOR_F32X4_LT: u32 = 67;

/// The selector that compares four single-precision lanes for less-or-equal.
pub(crate) const VECTOR_F32X4_LE: u32 = 69;

/// The selector that compares two double-precision lanes for equality.
pub(crate) const VECTOR_F64X2_EQ: u32 = 71;

/// The selector that compares two double-precision lanes for difference.
pub(crate) const VECTOR_F64X2_NE: u32 = 72;

/// The selector that compares two double-precision lanes for less-than.
pub(crate) const VECTOR_F64X2_LT: u32 = 73;

/// The selector that compares two double-precision lanes for less-or-equal.
pub(crate) const VECTOR_F64X2_LE: u32 = 75;

/// The selector that inverts a vector bit for bit.
pub(crate) const VECTOR_V128_NOT: u32 = 77;

/// The selector that ands two vectors bit for bit.
pub(crate) const VECTOR_V128_AND: u32 = 78;

/// The selector that ors two vectors bit for bit.
pub(crate) const VECTOR_V128_OR: u32 = 80;

/// The selector that exclusive-ors two vectors bit for bit.
pub(crate) const VECTOR_V128_XOR: u32 = 81;

/// The selector that picks each bit from one of two vectors by a third.
///
/// Three operands: the vector each set bit of the mask reads, the vector each
/// clear bit reads, and the mask, in that order. Which register of the step is
/// the mask is `polyasm-format`'s answer, because all three name the vector
/// file and nothing else can tell them apart.
pub(crate) const VECTOR_V128_BITSELECT: u32 = 82;

/// The selector that answers whether any bit of a vector is set.
pub(crate) const VECTOR_V128_ANY_TRUE: u32 = 83;

/// The selector that narrows two double-precision lanes into the low two of
/// four single-precision ones.
pub(crate) const VECTOR_F32X4_DEMOTE_F64X2_ZERO: u32 = 94;

/// The selector that widens the low two single-precision lanes into two
/// double-precision ones.
pub(crate) const VECTOR_F64X2_PROMOTE_LOW_F32X4: u32 = 95;

/// The selector that answers the magnitude of sixteen signed byte lanes.
pub(crate) const VECTOR_I8X16_ABS: u32 = 96;

/// The selector that negates sixteen byte lanes.
pub(crate) const VECTOR_I8X16_NEG: u32 = 97;

/// The selector that counts the set bits of every one of sixteen byte lanes.
pub(crate) const VECTOR_I8X16_POPCNT: u32 = 98;

/// The selector that answers whether every one of sixteen byte lanes is
/// nonzero.
pub(crate) const VECTOR_I8X16_ALL_TRUE: u32 = 99;

/// The selector that reads the top bit of every one of sixteen byte lanes into
/// an integer.
pub(crate) const VECTOR_I8X16_BITMASK: u32 = 100;

/// The selector that packs eight halfword lanes from each of two vectors into
/// sixteen signed byte lanes.
pub(crate) const VECTOR_I8X16_NARROW_I16X8_S: u32 = 101;

/// The selector that packs eight halfword lanes from each of two vectors into
/// sixteen unsigned byte lanes.
pub(crate) const VECTOR_I8X16_NARROW_I16X8_U: u32 = 102;

/// The selector that rounds four single-precision lanes upward.
pub(crate) const VECTOR_F32X4_CEIL: u32 = 103;

/// The selector that rounds four single-precision lanes downward.
pub(crate) const VECTOR_F32X4_FLOOR: u32 = 104;

/// The selector that rounds four single-precision lanes toward zero.
pub(crate) const VECTOR_F32X4_TRUNC: u32 = 105;

/// The selector that rounds four single-precision lanes to the nearest even.
pub(crate) const VECTOR_F32X4_NEAREST: u32 = 106;

/// The selector that shifts sixteen byte lanes left.
pub(crate) const VECTOR_I8X16_SHL: u32 = 107;

/// The selector that shifts sixteen byte lanes right, keeping the sign.
pub(crate) const VECTOR_I8X16_SHR_S: u32 = 108;

/// The selector that shifts sixteen byte lanes right, filling with zeroes.
pub(crate) const VECTOR_I8X16_SHR_U: u32 = 109;

/// The selector that adds sixteen byte lanes.
pub(crate) const VECTOR_I8X16_ADD: u32 = 110;

/// The selector that adds sixteen signed byte lanes, clamping at the extremes.
pub(crate) const VECTOR_I8X16_ADD_SAT_S: u32 = 111;

/// The selector that adds sixteen unsigned byte lanes, clamping at the
/// extremes.
pub(crate) const VECTOR_I8X16_ADD_SAT_U: u32 = 112;

/// The selector that subtracts sixteen byte lanes.
pub(crate) const VECTOR_I8X16_SUB: u32 = 113;

/// The selector that subtracts sixteen signed byte lanes, clamping at the
/// extremes.
pub(crate) const VECTOR_I8X16_SUB_SAT_S: u32 = 114;

/// The selector that subtracts sixteen unsigned byte lanes, clamping at the
/// extremes.
pub(crate) const VECTOR_I8X16_SUB_SAT_U: u32 = 115;

/// The selector that rounds two double-precision lanes upward.
pub(crate) const VECTOR_F64X2_CEIL: u32 = 116;

/// The selector that rounds two double-precision lanes downward.
pub(crate) const VECTOR_F64X2_FLOOR: u32 = 117;

/// The selector that answers the lesser of sixteen signed byte lanes.
pub(crate) const VECTOR_I8X16_MIN_S: u32 = 118;

/// The selector that answers the lesser of sixteen unsigned byte lanes.
pub(crate) const VECTOR_I8X16_MIN_U: u32 = 119;

/// The selector that answers the greater of sixteen signed byte lanes.
pub(crate) const VECTOR_I8X16_MAX_S: u32 = 120;

/// The selector that answers the greater of sixteen unsigned byte lanes.
pub(crate) const VECTOR_I8X16_MAX_U: u32 = 121;

/// The selector that rounds two double-precision lanes toward zero.
pub(crate) const VECTOR_F64X2_TRUNC: u32 = 122;

/// The selector that answers the rounded mean of sixteen unsigned byte lanes.
pub(crate) const VECTOR_I8X16_AVGR_U: u32 = 123;

/// The selector that adds adjacent pairs of sixteen signed byte lanes into
/// eight halfword lanes.
pub(crate) const VECTOR_I16X8_EXTADD_PAIRWISE_I8X16_S: u32 = 124;

/// The selector that adds adjacent pairs of eight signed halfword lanes into
/// four word lanes.
pub(crate) const VECTOR_I32X4_EXTADD_PAIRWISE_I16X8_S: u32 = 126;

/// The selector that answers the magnitude of eight signed halfword lanes.
pub(crate) const VECTOR_I16X8_ABS: u32 = 128;

/// The selector that negates eight halfword lanes.
pub(crate) const VECTOR_I16X8_NEG: u32 = 129;

/// The selector that multiplies eight signed halfword lanes in fixed point,
/// rounding and clamping.
pub(crate) const VECTOR_I16X8_Q15MULR_SAT_S: u32 = 130;

/// The selector that answers whether every one of eight halfword lanes is
/// nonzero.
pub(crate) const VECTOR_I16X8_ALL_TRUE: u32 = 131;

/// The selector that reads the top bit of every one of eight halfword lanes
/// into an integer.
pub(crate) const VECTOR_I16X8_BITMASK: u32 = 132;

/// The selector that packs four word lanes from each of two vectors into eight
/// signed halfword lanes.
pub(crate) const VECTOR_I16X8_NARROW_I32X4_S: u32 = 133;

/// The selector that packs four word lanes from each of two vectors into eight
/// unsigned halfword lanes.
pub(crate) const VECTOR_I16X8_NARROW_I32X4_U: u32 = 134;

/// The selector that widens the low eight signed byte lanes into eight
/// halfword lanes.
pub(crate) const VECTOR_I16X8_EXTEND_LOW_I8X16_S: u32 = 135;

/// The selector that widens the high eight signed byte lanes into eight
/// halfword lanes.
pub(crate) const VECTOR_I16X8_EXTEND_HIGH_I8X16_S: u32 = 136;

/// The selector that widens the low eight unsigned byte lanes into eight
/// halfword lanes.
pub(crate) const VECTOR_I16X8_EXTEND_LOW_I8X16_U: u32 = 137;

/// The selector that widens the high eight unsigned byte lanes into eight
/// halfword lanes.
pub(crate) const VECTOR_I16X8_EXTEND_HIGH_I8X16_U: u32 = 138;

/// The selector that shifts eight halfword lanes left.
pub(crate) const VECTOR_I16X8_SHL: u32 = 139;

/// The selector that shifts eight halfword lanes right, keeping the sign.
pub(crate) const VECTOR_I16X8_SHR_S: u32 = 140;

/// The selector that shifts eight halfword lanes right, filling with zeroes.
pub(crate) const VECTOR_I16X8_SHR_U: u32 = 141;

/// The selector that adds eight halfword lanes.
pub(crate) const VECTOR_I16X8_ADD: u32 = 142;

/// The selector that adds eight signed halfword lanes, clamping at the
/// extremes.
pub(crate) const VECTOR_I16X8_ADD_SAT_S: u32 = 143;

/// The selector that adds eight unsigned halfword lanes, clamping at the
/// extremes.
pub(crate) const VECTOR_I16X8_ADD_SAT_U: u32 = 144;

/// The selector that subtracts eight halfword lanes.
pub(crate) const VECTOR_I16X8_SUB: u32 = 145;

/// The selector that subtracts eight signed halfword lanes, clamping at the
/// extremes.
pub(crate) const VECTOR_I16X8_SUB_SAT_S: u32 = 146;

/// The selector that subtracts eight unsigned halfword lanes, clamping at the
/// extremes.
pub(crate) const VECTOR_I16X8_SUB_SAT_U: u32 = 147;

/// The selector that rounds two double-precision lanes to the nearest even.
pub(crate) const VECTOR_F64X2_NEAREST: u32 = 148;

/// The selector that multiplies eight halfword lanes.
pub(crate) const VECTOR_I16X8_MUL: u32 = 149;

/// The selector that answers the lesser of eight signed halfword lanes.
pub(crate) const VECTOR_I16X8_MIN_S: u32 = 150;

/// The selector that answers the lesser of eight unsigned halfword lanes.
pub(crate) const VECTOR_I16X8_MIN_U: u32 = 151;

/// The selector that answers the greater of eight signed halfword lanes.
pub(crate) const VECTOR_I16X8_MAX_S: u32 = 152;

/// The selector that answers the greater of eight unsigned halfword lanes.
pub(crate) const VECTOR_I16X8_MAX_U: u32 = 153;

/// The selector that answers the rounded mean of eight unsigned halfword
/// lanes.
pub(crate) const VECTOR_I16X8_AVGR_U: u32 = 155;

/// The selector that answers the magnitude of four signed word lanes.
pub(crate) const VECTOR_I32X4_ABS: u32 = 160;

/// The selector that negates four word lanes.
pub(crate) const VECTOR_I32X4_NEG: u32 = 161;

/// The selector that answers whether every one of four word lanes is nonzero.
pub(crate) const VECTOR_I32X4_ALL_TRUE: u32 = 163;

/// The selector that reads the top bit of every one of four word lanes into an
/// integer.
pub(crate) const VECTOR_I32X4_BITMASK: u32 = 164;

/// The selector that widens the low four signed halfword lanes into four word
/// lanes.
pub(crate) const VECTOR_I32X4_EXTEND_LOW_I16X8_S: u32 = 167;

/// The selector that widens the high four signed halfword lanes into four word
/// lanes.
pub(crate) const VECTOR_I32X4_EXTEND_HIGH_I16X8_S: u32 = 168;

/// The selector that widens the low four unsigned halfword lanes into four
/// word lanes.
pub(crate) const VECTOR_I32X4_EXTEND_LOW_I16X8_U: u32 = 169;

/// The selector that widens the high four unsigned halfword lanes into four
/// word lanes.
pub(crate) const VECTOR_I32X4_EXTEND_HIGH_I16X8_U: u32 = 170;

/// The selector that shifts four word lanes left.
pub(crate) const VECTOR_I32X4_SHL: u32 = 171;

/// The selector that shifts four word lanes right, keeping the sign.
pub(crate) const VECTOR_I32X4_SHR_S: u32 = 172;

/// The selector that shifts four word lanes right, filling with zeroes.
pub(crate) const VECTOR_I32X4_SHR_U: u32 = 173;

/// The selector that adds four word lanes.
pub(crate) const VECTOR_I32X4_ADD: u32 = 174;

/// The selector that subtracts four word lanes.
pub(crate) const VECTOR_I32X4_SUB: u32 = 177;

/// The selector that multiplies four word lanes.
pub(crate) const VECTOR_I32X4_MUL: u32 = 181;

/// The selector that answers the lesser of four signed word lanes.
pub(crate) const VECTOR_I32X4_MIN_S: u32 = 182;

/// The selector that answers the lesser of four unsigned word lanes.
pub(crate) const VECTOR_I32X4_MIN_U: u32 = 183;

/// The selector that answers the greater of four signed word lanes.
pub(crate) const VECTOR_I32X4_MAX_S: u32 = 184;

/// The selector that answers the greater of four unsigned word lanes.
pub(crate) const VECTOR_I32X4_MAX_U: u32 = 185;

/// The selector that answers the magnitude of two signed doubleword lanes.
pub(crate) const VECTOR_I64X2_ABS: u32 = 192;

/// The selector that negates both doubleword lanes.
pub(crate) const VECTOR_I64X2_NEG: u32 = 193;

/// The selector that answers whether both doubleword lanes are nonzero.
pub(crate) const VECTOR_I64X2_ALL_TRUE: u32 = 195;

/// The selector that reads the top bit of both doubleword lanes into an
/// integer.
pub(crate) const VECTOR_I64X2_BITMASK: u32 = 196;

/// The selector that widens the low two signed word lanes into two doubleword
/// lanes.
pub(crate) const VECTOR_I64X2_EXTEND_LOW_I32X4_S: u32 = 199;

/// The selector that widens the high two signed word lanes into two doubleword
/// lanes.
pub(crate) const VECTOR_I64X2_EXTEND_HIGH_I32X4_S: u32 = 200;

/// The selector that widens the low two unsigned word lanes into two
/// doubleword lanes.
pub(crate) const VECTOR_I64X2_EXTEND_LOW_I32X4_U: u32 = 201;

/// The selector that widens the high two unsigned word lanes into two
/// doubleword lanes.
pub(crate) const VECTOR_I64X2_EXTEND_HIGH_I32X4_U: u32 = 202;

/// The selector that shifts both doubleword lanes left.
pub(crate) const VECTOR_I64X2_SHL: u32 = 203;

/// The selector that shifts both doubleword lanes right, keeping the sign.
pub(crate) const VECTOR_I64X2_SHR_S: u32 = 204;

/// The selector that shifts both doubleword lanes right, filling with zeroes.
pub(crate) const VECTOR_I64X2_SHR_U: u32 = 205;

/// The selector that adds both doubleword lanes.
pub(crate) const VECTOR_I64X2_ADD: u32 = 206;

/// The selector that subtracts both doubleword lanes.
pub(crate) const VECTOR_I64X2_SUB: u32 = 209;

/// The selector that multiplies both doubleword lanes.
pub(crate) const VECTOR_I64X2_MUL: u32 = 213;

/// The selector that compares both doubleword lanes for equality.
pub(crate) const VECTOR_I64X2_EQ: u32 = 214;

/// The selector that compares both doubleword lanes for difference.
pub(crate) const VECTOR_I64X2_NE: u32 = 215;

/// The selector that compares both signed doubleword lanes for less-than.
pub(crate) const VECTOR_I64X2_LT_S: u32 = 216;

/// The selector that compares both signed doubleword lanes for less-or-equal.
pub(crate) const VECTOR_I64X2_LE_S: u32 = 218;

/// The selector that answers the magnitude of four single-precision lanes.
pub(crate) const VECTOR_F32X4_ABS: u32 = 224;

/// The selector that negates four single-precision lanes.
pub(crate) const VECTOR_F32X4_NEG: u32 = 225;

/// The selector that answers the square root of four single-precision lanes.
pub(crate) const VECTOR_F32X4_SQRT: u32 = 227;

/// The selector that adds four single-precision lanes.
pub(crate) const VECTOR_F32X4_ADD: u32 = 228;

/// The selector that subtracts four single-precision lanes.
pub(crate) const VECTOR_F32X4_SUB: u32 = 229;

/// The selector that multiplies four single-precision lanes.
pub(crate) const VECTOR_F32X4_MUL: u32 = 230;

/// The selector that divides four single-precision lanes.
pub(crate) const VECTOR_F32X4_DIV: u32 = 231;

/// The selector that answers the lesser of four single-precision lanes.
pub(crate) const VECTOR_F32X4_MIN: u32 = 232;

/// The selector that answers the greater of four single-precision lanes.
pub(crate) const VECTOR_F32X4_MAX: u32 = 233;

/// The selector that answers the magnitude of two double-precision lanes.
pub(crate) const VECTOR_F64X2_ABS: u32 = 236;

/// The selector that negates two double-precision lanes.
pub(crate) const VECTOR_F64X2_NEG: u32 = 237;

/// The selector that answers the square root of two double-precision lanes.
pub(crate) const VECTOR_F64X2_SQRT: u32 = 239;

/// The selector that adds two double-precision lanes.
pub(crate) const VECTOR_F64X2_ADD: u32 = 240;

/// The selector that subtracts two double-precision lanes.
pub(crate) const VECTOR_F64X2_SUB: u32 = 241;

/// The selector that multiplies two double-precision lanes.
pub(crate) const VECTOR_F64X2_MUL: u32 = 242;

/// The selector that divides two double-precision lanes.
pub(crate) const VECTOR_F64X2_DIV: u32 = 243;

/// The selector that answers the lesser of two double-precision lanes.
pub(crate) const VECTOR_F64X2_MIN: u32 = 244;

/// The selector that answers the greater of two double-precision lanes.
pub(crate) const VECTOR_F64X2_MAX: u32 = 245;

/// The selector that reads four single-precision lanes as signed word lanes,
/// clamping.
pub(crate) const VECTOR_I32X4_TRUNC_SAT_F32X4_S: u32 = 248;

/// The selector that reads four single-precision lanes as unsigned word lanes,
/// clamping.
pub(crate) const VECTOR_I32X4_TRUNC_SAT_F32X4_U: u32 = 249;

/// The selector that reads four signed word lanes as single-precision lanes.
pub(crate) const VECTOR_F32X4_CONVERT_I32X4_S: u32 = 250;

/// The selector that reads four unsigned word lanes as single-precision lanes.
pub(crate) const VECTOR_F32X4_CONVERT_I32X4_U: u32 = 251;

/// How many bytes one vector register holds.
pub const VECTOR_BYTES: u32 = 16;

/// How many lanes a byte shuffle names.
///
/// Sixteen, one per byte of the answer. Each is an index into the two operands
/// laid end to end, so an index below sixteen reads the left and one from
/// sixteen up reads the right.
pub(crate) const SHUFFLE_LANES: u32 = 16;

/// How many lanes a byte shuffle may index into.
///
/// Thirty-two: the two operands laid end to end. A lane naming anything
/// further is refused rather than written, because the format has no meaning
/// for it and an engine refuses the module whole.
pub(crate) const SHUFFLE_REACH: u8 = 32;

/// How many bits one shuffle lane index occupies in the wide immediate.
pub(crate) const SHUFFLE_LANE_BITS: u32 = 8;

/// The value type of a hundred-and-twenty-eight-bit vector.
pub(crate) const TYPE_V128: u8 = 0x7b;

/// The value type of a thirty-two-bit integer.
pub(crate) const TYPE_I32: u8 = 0x7f;

/// The value type of a sixty-four-bit integer.
pub(crate) const TYPE_I64: u8 = 0x7e;

/// The four bytes every WebAssembly module opens with.
pub(crate) const WASM_MAGIC: [u8; 4] = [0x00, 0x61, 0x73, 0x6d];

/// The binary format version this machine writes.
pub(crate) const WASM_VERSION: [u8; 4] = [0x01, 0x00, 0x00, 0x00];
