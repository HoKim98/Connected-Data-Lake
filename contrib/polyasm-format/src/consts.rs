//! Every constant this crate defines.
//!
//! This is the PolyASM bytecode specification's own numbers, and this crate
//! is where they live: a lane that needs one imports it rather than restating
//! it. Three groups. The container and executable record widths, each of which
//! is what its fields sum to, so a writer and a reader advance by the same
//! stride. The module limits, each of which is the largest count the field
//! carrying it can express. And the parameter signatures of the closed
//! syscall table, built from a handful of shared shapes so two calls that
//! take the same arguments cannot come to disagree about them. Each name is
//! re-exported from the module that owns its subject, so the public paths are
//! unchanged.

use crate::{
    executable::{AbiParam, Extension, Opcode, Purpose, ScalarType},
    syscall::Param,
};

/// Stable report bits allowed in serialized [`AlwaysScope`] metadata.
///
/// This mask validates the format only; it does not make reported bits trusted
/// proof evidence for execution or target admission.
pub const ALWAYS_CAPABILITY_MASK: u32 = u32::from(u16::MAX);

/// The encoded bytes of one `Always` scope record.
///
/// One kind byte, three bytes of padding that align what follows, then the
/// block, the instruction and the capability mask as three `u32`s: sixteen
/// bytes. The padding is there so every `u32` field lands on a four-byte
/// boundary, which lets a reader take the record as a whole rather than byte
/// at a time. Both the encoder and the verifier size the section from this
/// one declaration, so a record cannot be written at one width and measured
/// at another.
pub const ALWAYS_SCOPE_SIZE: usize = 16;

/// How many bytes wide the address an atomic instruction forms is.
///
/// Four. An atomic carries a base register and a signed thirty-two-bit
/// displacement, which is the same shape the `O32` family forms, so it is
/// classified as that family at this width. There is no sixty-four-bit atomic
/// run: the atomics are numbered before the wide addressing families
/// exists, and adding one is adding opcodes rather than reinterpreting these.
pub const ATOMIC_ADDRESS_BYTES: u8 = 4;

/// The number of width-and-byte-order spellings each atomic operation has.
///
/// One eight-bit form, which has no byte order, and little- and big-endian
/// forms at sixteen, thirty-two and sixty-four bits: seven. Multiplied by
/// [`ATOMIC_OPERATIONS`] this gives the size of the opcode run the atomics
/// occupy, and the assertions at the end of this file check that the fence
/// closes that run exactly where the two counts say it does and that the run
/// is ordered the way [`FIRST_ATOMIC_OPCODE`] describes.
///
/// This is the divisor that turns an opcode into an operation and a spelling,
/// so the order it divides is a fact a caller has to know; see
/// [`FIRST_ATOMIC_OPCODE`], which states it.
///
/// It is `pub` because it is a bytecode specification number and this crate
/// is its definition site: a machine or a decoder that computes an atomic's
/// opcode from its operation and its spelling reads the stride from here
/// rather than restating a seven of its own.
pub const ATOMIC_SPELLINGS: u16 = 7;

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

/// Fixed byte size of a `.poly` container header.
///
/// The four magic bytes, the payload length as a `u32`, the linear memory
/// size as a `u64`, then the entry record, the record count and the source
/// count as `u32`s: twenty-eight. Written here rather than in the codec
/// because a writer and a reader have to advance by the same stride, and a
/// header size that lived in one of them would let the two disagree.
pub const CONTAINER_HEADER_SIZE: usize = 28;

/// The encoded bytes of one debug place projection.
///
/// A tag byte, a flags byte, two bytes of padding, then three `u32` value
/// slots: sixteen bytes. Every projection is written at this one width even
/// though most kinds use fewer than three of the slots, because a fixed
/// stride makes the projection list of a variable an indexed array rather
/// than a walk.
pub const DEBUG_PROJECTION_SIZE: usize = 16;

/// The encoded bytes of one debug live range.
///
/// A range is a start and an end instruction index, one `u32` each, so eight
/// bytes and no padding is needed. The ranges of a variable follow its header
/// as a dense array at this stride.
pub const DEBUG_RANGE_SIZE: usize = 8;

/// The encoded bytes of one lexical debug scope.
///
/// A scope carries only its parent's index, so it is a single `u32` and four
/// bytes. A scope with no parent writes `u32::MAX` rather than being omitted,
/// which is what keeps the scope table a flat array addressable by index.
pub const DEBUG_SCOPE_SIZE: usize = 4;

/// The encoded bytes of one debug variable's fixed header.
///
/// Four `u16`s (the name length, the projection count, the range count and the
/// register), then the scope and the local as `u32`s and one reserved `u32`:
/// twenty bytes. A header, because the name,
/// the projections and the ranges follow it at variable length, and the three
/// counts in the header are what say how far.
pub const DEBUG_VARIABLE_HEADER_SIZE: usize = 20;

/// Spells one PolyASM heap symbol.
///
/// The three arms below are the only place any of these names is written. The
/// constants beside this macro read it, and so does every macro that has to
/// put a name where a `#[link_name]` or an `#[export_name]` goes, because an
/// attribute takes a literal and takes no constant. A consumer that spelled
/// one for itself would be a second owner of a name this crate exists to own.
#[macro_export]
macro_rules! heap_symbol {
    (base) => {
        "polyasm::heap-base"
    };
    (end) => {
        "polyasm::heap-end"
    };
    (bytes) => {
        "polyasm::heap-bytes"
    };
}

/// Declares the two heap boundaries a guest allocator reads.
///
/// The allocator names its own statics and this states what they link to, so
/// the spelling stays with the format and the allocator carries none of it.
/// Both are declared together, because an extent is a pair and an allocator
/// handed one half of it has no extent at all.
#[macro_export]
macro_rules! heap_boundaries {
    ($base:ident, $end:ident) => {
        unsafe extern "C" {
            #[link_name = "polyasm::heap-base"]
            static $base: u8;

            #[link_name = "polyasm::heap-end"]
            static $end: u8;
        }
    };
}

/// The symbol the linker places the first byte of the guest heap on.
///
/// PolyASM spells its own boundary. `__heap_base` is wasm-lld's convention and
/// carries wasm-lld's contract with it, and an image linked here has neither:
/// this linker places the heap, this format states where, and a guest that
/// reads the wasm spelling is reading a name whose owner never linked it.
///
/// It names an address and never an object. Nothing may define it, and a
/// definition in an input object is refused rather than placed, because two
/// answers to where the heap starts is one heap the allocator and the linker
/// disagree about.
pub const HEAP_BASE_SYMBOL: &str = crate::heap_symbol!(base);

/// The symbol the linker places the byte past the guest heap on.
///
/// The companion of [`HEAP_BASE_SYMBOL`], spelled by the same owner for the
/// same reason. The pair is what an allocator reads to learn the one extent it
/// is given, so the two are stated together or neither is.
pub const HEAP_END_SYMBOL: &str = crate::heap_symbol!(end);

/// First PolyASM-owned atomic instruction.
///
/// The run this opens is **operation-major and spelling-minor**: all seven
/// spellings of `Load`, then all seven of `Store`, and so on through the
/// fourteen operations, with [`crate::executable::AtomicFence`] closing it.
///
/// Within one operation the spellings run in
/// [`crate::executable::AtomicSpelling`]'s own order, which is **ascending
/// width, little-endian before big**: `I8`, `I16Little`, `I16Big`, `I32Little`,
/// `I32Big`, `I64Little`, `I64Big`. That is **not** alphabetical order, and the
/// difference is not cosmetic, alphabetical would put `I16Big` at index one and
/// `I8` at index six, so a table built in alphabetical order and indexed by
/// this arithmetic pairs an eight-bit operation with a sixteen-bit big-endian
/// opcode and every access after it is wrong by a lane. Nothing at run time
/// would notice.
///
/// A consumer should name the opcode of each pair rather than compute it, so
/// the compiler checks the pairing. The order is stated here because a
/// consumer that has to read the registry to learn it is a consumer that will
/// reach for the arithmetic instead.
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

/// Where the guest address sits inside a guarded address word.
///
/// `OperandLayout::AddressGuarded` and the two guarded floating-point
/// schemas carry no base register byte of their own. Three register numbers
/// and a displacement ride packed inside the schema's `u32`, and this is the
/// lowest of the three shifts: the guest address the access names, the value
/// a bounds check is performed on.
///
/// The three shifts are the same in the `G32` and `G32Bne` families, which
/// differ only in what the low sixteen bits mean, so unpacking the registers
/// needs no knowledge of which of the two a word came from. Each field is
/// [`PACKED_REGISTER_BITS`] wide and is recovered with
/// [`PACKED_REGISTER_MASK`], the same five-bit field the packed-register
/// layout uses, because both are naming a register out of the same file.
pub const GUARDED_ADDRESS_SHIFT: u32 = 16;

/// Where the linear memory's base register sits inside a guarded address
/// word.
///
/// The highest of the three, so a word's fields read base, bound, address
/// from the top down. That descent is the order the promoted register slots
/// follow, which is what keeps one statement of the field order rather than
/// two that could disagree.
pub const GUARDED_BASE_SHIFT: u32 = 26;

/// Where the bound register sits inside a guarded address word.
///
/// What the register holds differs between the two guarded families and its
/// position does not: in `G32` it is the byte limit itself, and in `G32Bne`
/// it is the address in host memory the limit is read from. Both are a
/// register of the integer file named at this shift, so a reader recovering
/// registers does not have to tell the families apart; a reader that has to
/// know what the number *means* reads the opcode.
pub const GUARDED_BOUND_SHIFT: u32 = 21;

/// The mask that recovers a guarded address word's immediate half.
///
/// The low sixteen bits, which is everything the three register fields leave.
/// What those bits *mean* differs between the guarded families (one
/// displacement in `G32`, a bound displacement and an access displacement in
/// `G32Bne`), so this recovers them as one number and leaves the reading to the
/// opcode. Derived from `u16::MAX` rather than written out, so the mask and the
/// width the half is carried at cannot disagree.
pub const GUARDED_IMMEDIATE_MASK: u32 = match u32::try_from(u16::MAX) {
    Ok(mask) => mask,
    Err(_) => 0,
};

/// How many registers one guarded address word packs beside its value.
///
/// Three: the base of the linear memory, the bound the access is held to and
/// the guest address. They are named by the word rather than by an operand
/// byte, so a reader sizing a guarded access's register slots adds this to the
/// one register its schema's bytes carry. It is stated here because two
/// separate readings need the same number (the decode that promotes them into
/// slots and the check that a row's bank count matches its schema), and a
/// second spelling of it is how the two would drift.
pub const GUARDED_REGISTERS: usize = 3;

/// The mask that recovers one register from a guarded address word.
///
/// [`PACKED_REGISTER_MASK`] in the width a guarded word is read at, derived
/// from it so the two stay one number: the guarded families and the
/// packed-register layout name registers out of the same file and mask the
/// same five bits. A width too narrow to hold the mask answers zero, which
/// names register zero and is refused wherever a register is checked, so a
/// mask too wide to read one field alone stays out of reach.
pub const GUARDED_REGISTER_MASK: u32 = match u32::try_from(PACKED_REGISTER_MASK)
{
    Ok(mask) => mask,
    Err(_) => 0,
};

/// The encoded bytes of one optimization hint.
///
/// A kind byte, three bytes of padding, the start and end instruction indices
/// as `u32`s, and a `u64` value: twenty bytes. The padding buys the `u64` its
/// natural alignment inside the record, which is what lets a reader load the
/// value directly rather than reassembling it.
pub const HINT_SIZE: usize = 20;

/// Number of timing classes in one board ABI profile.
///
/// A count and never an enum: what it sizes is the cycle table each board
/// carries, and a table is an array. It has to equal the arity of
/// [`InstructionClass`], and the compiler holds it there because
/// [`FpgaBoard::cycles`] destructures the array against the variants instead
/// of indexing it, so a ninth class stops the build until the width follows.
///
/// [`InstructionClass`]: crate::board::InstructionClass
/// [`FpgaBoard::cycles`]: crate::board::FpgaBoard::cycles
pub const INSTRUCTION_CLASS_COUNT: usize = 8;

/// The encoded size of one PolyASM instruction.
///
/// An opcode byte, a value-type byte, three `u16` register operands and an
/// `i64` immediate: sixteen bytes, and a power of two, so instruction `n` of a
/// function is found by shifting rather than multiplying and no instruction
/// straddles a cache line it need not. The assertion at the end of this file
/// holds the in-memory [`Instruction`] to the same size, so the decoded form
/// and the wire form cannot drift apart.
pub const INSTRUCTION_SIZE: usize = 16;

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

/// Last PolyASM-owned atomic instruction.
pub const LAST_ATOMIC_OPCODE: Opcode = Opcode::AtomicFence;

/// The encoded bytes of one debug location.
///
/// Four `u32`s (the program counter, the source index, the line and the
/// column), and nothing else, so sixteen bytes with no padding. Locations are
/// the most numerous debug record a function carries, which is why the layout
/// is kept to four aligned words with no tag.
pub const LOCATION_SIZE: usize = 16;

/// Maximum compiler-issued `Always` scopes in one function.
///
/// One more than [`MAX_CODE`], because a scope can begin at any instruction
/// and one may also begin just past the last one; deriving it rather than
/// writing a number keeps it exactly one ahead however the instruction bound
/// moves.
pub const MAX_ALWAYS_SCOPES: usize = MAX_CODE + 1;

/// Maximum instructions in one function.
///
/// 2^24. The instruction count is a `u32` on the wire, so the encoding would
/// permit more; this is the tighter bound the verifier enforces, and it is
/// chosen so that a function's whole instruction array (2^24 entries at
/// [`INSTRUCTION_SIZE`] bytes) stays inside 256 MiB, so no image can drive
/// a decoder to allocate without bound.
pub const MAX_CODE: usize = 16_777_216;

/// Maximum place projections in one debug variable.
///
/// The projection count in a debug variable's header is a `u16`, so this is
/// what that field can express.
pub const MAX_DEBUG_PROJECTIONS: usize = usize::from(u16::MAX);

/// Maximum live ranges in one debug variable.
///
/// The range count in a debug variable's header is a `u16`, so this is what
/// that field can express.
pub const MAX_DEBUG_RANGES: usize = usize::from(u16::MAX);

/// Maximum lexical debug scopes in one function.
///
/// 2^20, the same ceiling as [`MAX_HINTS`], for the same reason: scopes are
/// debug data and the bound is there to keep a decoder's work finite, not to
/// express a limit of the encoding.
pub const MAX_DEBUG_SCOPES: usize = 1_048_576;

/// Maximum lexical debug variables in one function.
///
/// 2^20, matching [`MAX_DEBUG_SCOPES`], since a variable belongs to a scope
/// and neither should be able to outgrow the other by orders of magnitude.
pub const MAX_DEBUG_VARIABLES: usize = 1_048_576;

/// Maximum data objects in one canonical executable section.
pub const MAX_EXECUTABLE_DATA: usize = usize::from(u16::MAX);

/// Maximum functions in one canonical executable section.
pub const MAX_EXECUTABLE_FUNCTIONS: usize = usize::from(u16::MAX);

/// Maximum relocations attached to one executable function or data object.
pub const MAX_EXECUTABLE_RELOCATIONS: usize = 16_777_216;

/// Maximum functions in one module.
///
/// A function is named by a `u16` index wherever one function refers to
/// another, so the bound is what that index can express. Writing it as
/// `u16::MAX` keeps it tied to the field that actually
/// constrains it.
pub const MAX_FUNCTIONS: usize = usize::from(u16::MAX);

/// Maximum optimization hints in one function.
///
/// 2^20. Hints are advisory, so the bound exists to stop a module from
/// costing a decoder unbounded work rather than to express anything the
/// encoding requires; a million hints on one function is far past
/// what any compiler emits.
pub const MAX_HINTS: usize = 1_048_576;

/// Maximum debug locations in one function.
///
/// 2^22, four times [`MAX_HINTS`], because a location can be attached to every
/// instruction while a hint covers a range of them. It is still well under
/// [`MAX_CODE`], so a fully annotated maximal function is not representable,
/// which is the intent: debug data is not allowed to be the largest thing in a
/// module.
pub const MAX_LOCATIONS: usize = 4_194_304;

/// Maximum bytes of linear memory one image may declare, per guest.
///
/// Two to the forty-eighth, which is where the userspace virtual address range
/// stops on every supported host, x86-64's canonical low half, AArch64 at a
/// 48-bit VA and RISC-V Sv48. A larger declaration could not be mapped by
/// anything that would run it, so it is refused at decode, well before the
/// first allocation. Declared in bytes because the header is: there is one unit
/// for the size of a memory, and no second one that has to agree with it.
pub const MAX_MEMORY_BYTES: u64 = 1 << 48;

/// Maximum bytes in a symbol name.
///
/// A length and never a kind, so it stays a number. The value is the width of
/// the length field the name is preceded by, written as `u16::MAX` so a name
/// that fits the field and a name this admits are the same set.
pub const MAX_NAME_BYTES: usize = usize::from(u16::MAX);

/// Maximum parameter registers in one function.
///
/// The parameter count in a function header is a `u16`, so this is what that
/// field can express. A parameter is a register, so it is also bounded in
/// practice by [`MAX_REGISTERS`].
pub const MAX_PARAMETERS: usize = usize::from(u16::MAX);

/// Maximum bytes in a source path.
///
/// The path length in a source header is a `u16`, so this is what that field
/// can express, comfortably above any filesystem's own path limit.
pub const MAX_PATH_BYTES: usize = usize::from(u16::MAX);

/// Maximum encoded payload bytes, excluding the fixed container header.
///
/// The container spells a payload length in a `u32`, so the format's own
/// bound is [`u32::MAX`]. A target whose address space is narrower than that
/// cannot hold a payload that large, so the second arm answers
/// [`usize::MAX`]: the bound becomes what the platform can address rather
/// than what the format allows, which is the smaller of the two and so still
/// bounds every reader.
pub const MAX_PAYLOAD_BYTES: usize = match usize::try_from(u32::MAX) {
    Ok(bytes) => bytes,
    Err(_) => usize::MAX,
};

/// Maximum virtual registers in one function.
///
/// A register operand is a `u16`, so this is what that field can express, and
/// it stops one short of `u16::MAX + 1`, which leaves [`UNUSED_REGISTER`]
/// available as the sentinel for an operand an instruction does not use.
pub const MAX_REGISTERS: usize = usize::from(u16::MAX);

/// Maximum result registers in one function.
///
/// The return count in a function header is a `u16`, so this is what that
/// field can express. A result is a register, so it is also bounded in
/// practice by [`MAX_REGISTERS`]. It is named apart from [`MAX_PARAMETERS`]
/// because the two counts are separate header fields, and a check that read
/// one bound for both would keep agreeing only by accident.
pub const MAX_RETURNS: usize = usize::from(u16::MAX);

/// Maximum sections in one module.
///
/// A bound and never a kind: what a section *is* is [`SectionKind`], and this
/// answers only how many of them one module may carry. The value is the width
/// of the count field in the section table, written as `u16::MAX` so the
/// bound and the field that holds it are one statement.
///
/// [`SectionKind`]: crate::section::SectionKind
pub const MAX_SECTIONS: usize = usize::from(u16::MAX);

/// Maximum bytes in one independently bounded section.
pub const MAX_SECTION_BYTES: usize = 1_073_741_824;

/// Maximum source records in one module.
///
/// A function names its source by index and that index is a `u16`, so this is
/// what the reference can express.
pub const MAX_SOURCES: usize = usize::from(u16::MAX);

/// Maximum exact source bytes in one debug record.
///
/// 2^28, a quarter gibibyte. The contents length is a `u32` on the wire, so
/// the encoding would permit sixteen times more; this is the tighter bound,
/// set where no real source file reaches it but a hostile module cannot make
/// a decoder reserve gigabytes for one record.
pub const MAX_SOURCE_BYTES: usize = 268_435_456;

/// Maximum work lifecycles in one module.
pub const MAX_WORKS: usize = usize::from(u16::MAX);

/// The entry ordinal a header carries where an image names no entry.
///
/// The container header and the executable section both spell the entry as a
/// fixed four-byte record ordinal, so the absent case has to have a value in
/// those four bytes; `u32::MAX` is it, because the function count is bounded
/// far below it. This constant is the **encoding's** and nothing else: every
/// decoded form turns it into `None` at its boundary
/// ([`crate::ir::Program::entry`] answers an `Option`), so no walk downstream
/// ever compares against it.
pub const NO_ENTRY: u32 = u32::MAX;

/// The record index a work role may not name.
///
/// Every one of a lifecycle's five roles is a `u32` record index and all five
/// are required, so unlike the other reserved spellings in this file this one
/// is never carried: [`crate::work::verify`] refuses a role that holds it.
/// It is reserved rather than merely out of range because `u32::MAX` is what
/// the container's entry field spells absence with, and a role resolved
/// against a table that had a record there would enter whatever the absent
/// entry happened to sit beside.
///
/// It is public because a producer needs it as much as a reader does: a
/// linker that writes this into a role learns so here rather than from a
/// refusal at load time, which is the shape of defect that puts `u32::MAX`
/// into an image's entry field.
pub const NO_FUNCTION: u32 = u32::MAX;

/// The parent field a root debug scope is encoded as.
///
/// A scope index is a position in the function's own scope table, and a table
/// that reaches this many entries is refused by the section limits, so the
/// reserved spelling can never name a real scope. It
/// stops at the decoder: the model carries `Option<u32>`.
pub const NO_PARENT_SCOPE: u32 = u32::MAX;

/// The register field a debug variable that lives in no register is encoded
/// as.
///
/// [`MAX_REGISTERS`] stops one short of this, so the reserved spelling can
/// never name a register a function actually has. It stops at the decoder:
/// the model carries `Option<u16>`.
pub const NO_REGISTER: u16 = u16::MAX;

/// The result-type byte a function with no result is encoded as.
///
/// A fixed-width field has to carry something for a function that answers
/// nothing, and the type table has no member at this tag, so the reserved
/// spelling can never collide with a real type. It stops at the decoder: the
/// model carries `Option<ValueType>`.
pub const NO_RESULT_TYPE: u8 = u8::MAX;

/// The block and instruction fields a root `Always` scope is encoded as.
///
/// A root scope covers a whole callable and sits at no block and no
/// instruction, but the record is fixed width and both fields have to carry
/// something. [`MAX_ALWAYS_SCOPES`] bounds a real body far below this, so the
/// reserved spelling can never name a site a body has. It stops at the
/// decoder: the model carries `Option<u32>` for each.
pub const NO_SCOPE_SITE: u32 = u32::MAX;

/// The source field a function with no recorded source unit is encoded as.
///
/// [`MAX_SOURCES`] stops far below this, so the reserved spelling can never
/// name a source the module carries. It stops at the decoder: the model
/// carries `Option<u32>`.
pub const NO_SOURCE: u32 = u32::MAX;

/// The struct size a parameter that describes no struct is encoded as.
///
/// The fourth through eighth bytes of a parameter record are its struct size
/// and every parameter writes them, so a parameter that is not a struct
/// argument has to put something there. Zero is that something, and it can
/// never collide with a real size because a struct argument of no bytes is
/// refused by the same check that reads this. It stops at the decoder: the
/// model carries `Option<u32>`.
pub const NO_STRUCT_SIZE: u32 = 0;

/// The syscall ID a function record carries where it names no syscall.
///
/// A function record spells its syscall ID in a fixed `u16`, so a locally
/// defined function (which names none) still occupies those two bytes;
/// `u16::MAX` is the value, because the syscall namespace is a single byte. It
/// is the **encoding's** and nothing else: `Function::syscall_id` answers an
/// `Option<u8>`, and both codecs convert here rather than passing the sentinel
/// on.
pub const NO_SYSCALL_ID: u16 = u16::MAX;

/// The relocation target index a self-relative relocation carries.
///
/// A relocation spells its target index in a fixed `u32`, and the target that
/// is relative to the function holding it
/// ([`crate::executable::RelocationTarget::FunctionOffset`]) names no index at
/// all. `u32::MAX` is what those four bytes carry, and verification requires
/// exactly it, so a relocation that left a stale index behind is refused rather
/// than resolved against whatever the index happened to name.
pub const NO_TARGET_INDEX: u32 = u32::MAX;

/// How many registers one packed-register operand carries.
///
/// Three, because `OperandLayout::PackedRegisters` spells them in one `u16`
/// at [`PACKED_REGISTER_BITS`] each and a fourth would not fit. It is the
/// count both the reader and the writer of that layout walk, so it is stated
/// once here rather than being a literal three in each of them.
pub const PACKED_REGISTERS: usize = 3;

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

/// The four bytes a `.poly` container file begins with.
///
/// `POLY`, so a reader can reject a file that is not one before it trusts any
/// length in the header. Named for the bytes it spells, because
/// `PXE2_MAGIC` is also a magic in this crate, and a bare `MAGIC`
/// in either module could not say which file it opened.
pub const POLY_MAGIC: [u8; 4] = *b"POLY";

/// The encoded bytes of one function's fixed header.
///
/// Name length and parameter count as `u16`s, the result type and one reserved
/// byte, the register count as a `u16`, then seven `u32`s: the instruction,
/// scope, hint and location counts, the source index, and the debug scope and
/// variable counts. That sums to thirty-six. Everything of variable length (the
/// name, the parameter types, the instructions) follows, and the counts in this
/// header are the only thing that says how much.
pub const RECORD_FUNCTION_HEADER_BYTES: usize = 36;

/// How many registers one packed operand field can name in each bank.
///
/// A set of registers (the ones a call clobbers, the ones a body touches) is
/// carried as one `u32` of bits, so exactly thirty-two registers per bank can
/// be named. The width is written as `u32::BITS`, so that it
/// stays tied to the type that actually bounds it: widening the mask would
/// widen this, and nothing would need to be found and changed.
///
/// This is the PolyASM bytecode specification's own number, so this crate is
/// its only definition site; a machine that needs a register count reads it
/// from here rather than restating a literal that could drift from the mask.
///
/// A target that could not index a file this wide could not name a register
/// at all, so the second arm answers zero: every name is then out of range
/// and is refused where a name is checked, with no wide bound letting
/// a name through that nothing could address.
pub const REGISTER_SET_WIDTH: usize = match usize::try_from(u32::BITS) {
    Ok(width) => width,
    Err(_) => 0,
};

/// Fixed byte size of one section-table record header.
///
/// The kind as a `u16` and the content length as a `u32`: six. A section
/// carries no version of its own, so the record is the kind, the length and
/// the bytes, and nothing that says which reading of them to expect.
pub const SECTION_HEADER_SIZE: usize = 6;

/// The encoded bytes of one source record's fixed header.
///
/// A language byte, one reserved byte, the path length as a `u16` and the
/// contents length as a `u32`: eight bytes. The path and the contents follow
/// it, and their two lengths are what a reader advances by, which is why the
/// header is fixed while the record is not.
pub const SOURCE_HEADER_SIZE: usize = 8;

/// The integer register holding the guest stack pointer.
///
/// Register thirty, near the top of the thirty-two-register file, so the
/// low-numbered registers stay available to argument passing and to a
/// lowering that allocates upward. It is fixed rather than chosen per body
/// because every call, return and frame adjustment in the machine has to
/// agree on which register the stack lives in.
///
/// Which register the stack lives in is part of the PolyASM calling contract
/// and no one machine's choice, so it is defined here: two machines
/// that disagreed about it would hand the same body different frames.
pub const STACK_POINTER: usize = 30;

/// Bytes one pushed machine word occupies on the guest stack.
///
/// Eight, because a PolyASM register is sixty-four bits and the stack holds
/// registers. Every push and pop moves the stack pointer by this much, so it
/// is also the alignment the stack maintains, which is what lets an atomic
/// access of the widest width be performed on a stack address without a
/// separate alignment check.
///
/// It is a stack stride and not an address width. How wide a guest address is,
/// is named by the opcode that forms it (the `O32` and `G32` families address
/// thirty-two bits and the `O64` and `G64` families sixty-four), so one number
/// here could only ever be wrong for one of them. What this follows from is the
/// register file, which the specification fixes at sixty-four bits for every
/// target.
pub const STACK_SLOT_BYTES: usize = 8;

/// How many registers one decoded instruction can name.
///
/// Six, because [`SixRegisters`](crate::executable::OperandLayout) is the
/// widest register
/// schema any opcode in the registry carries and no instruction can name
/// more. Fixing it here, once for every reader, is what lets a decoded
/// instruction be a `Copy` value of known size, which is what a stage that
/// may not allocate needs in order to read one out and write one back.
pub const STEP_REGISTERS: usize = 6;

/// How many bytes one transfer's relative distance takes.
///
/// Four, a signed thirty-two-bit displacement measured from the first byte of
/// the transfer to the first byte of the step it reaches. It is the tail of
/// every schema that names a target, so a writer computing an instruction's
/// length and a reader recovering the distance both need it, and a
/// disagreement between the two would land every branch in a body one
/// instruction away from where it is meant to.
pub const TRANSFER_BYTES: usize = 4;

/// A sentinel used when an instruction has no register operand.
///
/// Every instruction writes all three register fields whether or not it uses
/// them, so an unused field needs a value no real register can take.
/// `Register::MAX` is that value, and it is available because
/// [`MAX_REGISTERS`] stops one below it. Keeping the sentinel in band is what
/// lets the instruction stay a fixed [`INSTRUCTION_SIZE`] with no per-opcode
/// operand count on the wire.
pub const UNUSED_REGISTER: u16 = u16::MAX;

/// How many vector arguments one call lands in registers.
///
/// Source: `compute_arg_locs` in cranelift-codegen
/// `src/isa/pulley_shared/abi.rs`, `v_end = 15`. The third ceiling of the
/// same contract, defined here so all three move together or not at all.
pub const VECTOR_ARGUMENT_REGISTERS: usize = 16;

/// The access width at or above which a load fills the whole register.
///
/// Four. A PolyASM register is sixty-four bits and a narrower load leaves the
/// remainder defined by the opcode rather than by the memory, so a machine
/// that must clear or extend the rest compares against this instead of
/// against the register width, which would be the wrong question for the
/// four-byte forms.
pub const WHOLE_REGISTER_BYTES: u8 = 4;

/// parameter list is an indexed array.
pub(crate) const ABI_PARAM_BYTES: usize = 8;

/// The encoded bytes of one data object's fixed header in a `.poly` executable.
///
/// The name length as a `u16`, a linkage byte, a flags byte carrying the
/// present, writable and thread-local bits, then the alignment, the byte length
/// and the relocation count as `u32`s: sixteen bytes. The name, the bytes and
/// the relocations follow at the lengths this header gives.
pub(crate) const DATA_HEADER_BYTES: usize = 16;

/// The argument list of the ePipe spawn call.
///
/// Eight arguments, but a mixture of words and thirty-two-bit values rather
/// than eight words, which is why it cannot share [`EIGHT_I64`]. The pattern
/// (two narrow, one wide, one narrow, one wide, three narrow) is the
/// descriptor, argument-pointer and flag layout that call takes, and it is
/// spelled once here so the descriptor table and the host implementation cannot
/// disagree.
pub(crate) const EIGHT_EPIPE_SPAWN: &[Param] = &[
    Param::Address,
    Param::Address,
    Param::Scalar(I64),
    Param::Address,
    Param::Scalar(I64),
    Param::Address,
    Param::Address,
    Param::Address,
];

/// An argument list of eight machine words.
///
/// The widest all-word signature in the table. Eight is also the number of
/// integer argument registers the host ABI passes in, so a call of this shape
/// is still made without touching the stack.
pub(crate) const EIGHT_I64: &[Param] = &[
    Param::Scalar(I64),
    Param::Scalar(I64),
    Param::Scalar(I64),
    Param::Scalar(I64),
    Param::Scalar(I64),
    Param::Scalar(I64),
    Param::Scalar(I64),
    Param::Scalar(I64),
];

/// An argument list of four machine words.
///
/// The shape of the eDMA transfers: source, destination, length and flags.
pub(crate) const FOUR_I64: &[Param] = &[
    Param::Scalar(I64),
    Param::Scalar(I64),
    Param::Scalar(I64),
    Param::Scalar(I64),
];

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
/// syscall id as a `u16`: twenty-eight bytes. `code_size` is carried beside
/// the code length because the two differ once a body is linked, and a reader
/// that had only the length could not tell how much room the body occupies.
pub(crate) const FUNCTION_HEADER_BYTES: usize = 28;

/// The encoded bytes of a `.poly` executable section's own header.
///
/// The four magic bytes, then the function count, the data count and the
/// entry record as `u32`s: sixteen bytes. Everything else in the section is
/// found by walking from here, so this is the one offset a reader may
/// assume.
pub(crate) const HEADER_BYTES: usize = 16;

/// One ordinary thirty-two-bit ABI parameter.
///
/// The shape of every descriptor, count, and status in the table. `normal`
/// means no extension and no special purpose, which is what a value narrower
/// than a register gets when the ABI does not care about its upper bits.
pub(crate) const I32: AbiParam = AbiParam::normal(ScalarType::I32);

/// A return list of one thirty-two-bit value.
///
/// The shape of a call that answers a status or a descriptor and nothing else.
pub(crate) const I32_RESULT: &[Param] = &[Param::Scalar(I32)];

/// One ordinary sixty-four-bit ABI parameter.
///
/// The shape of every guest address, length and timestamp in the table, a full
/// machine word, so no extension question arises.
pub(crate) const I64: AbiParam = AbiParam::normal(ScalarType::I64);

/// A return list of one sixty-four-bit value.
///
/// The shape of a call that answers a length, an address or a time.
pub(crate) const I64_RESULT: &[Param] = &[Param::Scalar(I64)];

/// The empty parameter list.
///
/// Named rather than written as an empty slice at each site so that a call
/// which genuinely takes nothing is spelled the same way every time, and so the
/// table reads as a table.
pub(crate) const NONE: &[Param] = &[];

/// An argument list of one thirty-two-bit value.
///
/// Identical in content to [`I32_RESULT`] and named separately because one
/// describes what a call takes and the other what it answers; keeping them
/// distinct is what lets a signature be read without counting positions.
pub(crate) const ONE_I32: &[Param] = &[Param::Scalar(I32)];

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
/// what happened when `time::sleep-raw` is added and the assertion read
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

/// inside. Named for the bytes it spells, because
/// `POLY_MAGIC` is also a magic in this crate, and a bare `MAGIC` in either
/// module could not say which thing it opened.
pub(crate) const PXE2_MAGIC: [u8; 4] = *b"PXE2";

/// The encoded bytes of one relocation's fixed header in a `.poly` executable.
///
/// The offset and the place offset as `u32`s, a kind byte, a target byte, the
/// name length as a `u16`, the addend as an `i64`, then the target offset and
/// target index as `u32`s: twenty-eight bytes. `place_offset` is carried
/// beside `offset` because they distinguish where the fixup is written from
/// what it is computed relative to, and a relative kind needs both.
pub(crate) const RELOCATION_HEADER_BYTES: usize = 28;

/// The plain return list: one status.
///
/// Almost every call in the table answers exactly this, so it is the default
/// shape and the longer `RET_*` lists are the exceptions that carry an
/// out-value alongside the status.
pub(crate) const RET: &[Param] = &[Param::Address];

/// A return list of a status and one guest address.
pub(crate) const RET_ADDR: &[Param] = &[Param::Address, Param::Scalar(I64)];

/// A return list for an ePipe command: a status, a descriptor and a command
/// address.
pub(crate) const RET_EPIPE_COMMAND: &[Param] =
    &[Param::Address, Param::Address, Param::Scalar(I64)];

/// A return list of a status and one descriptor.
pub(crate) const RET_FD: &[Param] = &[Param::Address, Param::Scalar(I32)];

/// A return list of a status, a descriptor and a backlog depth.
pub(crate) const RET_FD_BACKLOG: &[Param] =
    &[Param::Address, Param::Scalar(I32), Param::Scalar(I32)];

/// A return list of a status, a descriptor and a path address.
pub(crate) const RET_PATH: &[Param] =
    &[Param::Address, Param::Address, Param::Scalar(I64)];

/// A return list of a status, a descriptor, a path address, a mode and a
/// recursive flag.
///
/// The flag is [`I8_U`] rather than `I32` because it is a boolean and the ABI
/// has to say that its upper bits are zero, not sign.
pub(crate) const RET_PATH_MODE_RECURSIVE: &[Param] = &[
    Param::Address,
    Param::Address,
    Param::Scalar(I64),
    Param::Scalar(I32),
    Param::Scalar(I8_U),
];

/// A return list of a status, a descriptor, a path address and an options word.
pub(crate) const RET_PATH_OPTIONS: &[Param] = &[
    Param::Address,
    Param::Address,
    Param::Scalar(I64),
    Param::Scalar(I32),
];

/// A return list for a pipe copy: a status, the two descriptors and offsets it
/// names, and the byte count moved.
pub(crate) const RET_PIPE_COPY: &[Param] = &[
    Param::Address,
    Param::Scalar(I32),
    Param::Scalar(I64),
    Param::Scalar(I32),
    Param::Scalar(I64),
    Param::Scalar(I64),
];

/// A return list for a pipe read: a status, a descriptor, a buffer address, a
/// length, an offset and a blocking flag.
pub(crate) const RET_PIPE_READ: &[Param] = &[
    Param::Address,
    Param::Scalar(I32),
    Param::Scalar(I64),
    Param::Address,
    Param::Scalar(I64),
    Param::Scalar(I8_U),
];

/// A return list for a sequential pipe operation: a status, a descriptor, a
/// length, an address and a blocking flag.
pub(crate) const RET_PIPE_SEQUENTIAL: &[Param] = &[
    Param::Address,
    Param::Scalar(I32),
    Param::Scalar(I32),
    Param::Scalar(I64),
    Param::Scalar(I8_U),
];

/// A return list for a pipe write: a status, a descriptor, a length, a buffer
/// address, an offset and a blocking flag.
pub(crate) const RET_PIPE_WRITE: &[Param] = &[
    Param::Address,
    Param::Address,
    Param::Scalar(I32),
    Param::Scalar(I64),
    Param::Scalar(I64),
    Param::Scalar(I8_U),
];

/// A return list for a random fill: a status, a length and a buffer address.
pub(crate) const RET_RANDOM_FILL: &[Param] =
    &[Param::Address, Param::Address, Param::Scalar(I64)];

/// A return list for a sleep: a status, the nanoseconds requested and the
/// remaining count.
pub(crate) const RET_SLEEP: &[Param] =
    &[Param::Address, Param::Scalar(I64), Param::Scalar(I32)];

/// A return list for a socket receive: a status, a descriptor, a length, a
/// buffer address and a blocking flag.
pub(crate) const RET_SOCKET_READ: &[Param] = &[
    Param::Address,
    Param::Scalar(I32),
    Param::Address,
    Param::Scalar(I64),
    Param::Scalar(I8_U),
];

/// A return list for a socket send: a status, a descriptor, a length, a buffer
/// address and a blocking flag.
pub(crate) const RET_SOCKET_WRITE: &[Param] = &[
    Param::Address,
    Param::Address,
    Param::Scalar(I32),
    Param::Scalar(I64),
    Param::Scalar(I8_U),
];

/// An argument list of three machine words.
///
/// The shape of the ePipe transfers: a buffer address, a length and an
/// endpoint.
pub(crate) const THREE_I64: &[Param] =
    &[Param::Scalar(I64), Param::Scalar(I64), Param::Scalar(I64)];

/// The encoded bytes of one work record's fixed header.
///
/// The seven `u32` fields a work lifecycle names (its id, the records that
/// begin, step and end it, and the counts that follow) at four bytes each. The
/// JSON payload follows at the length the header gives.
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
/// while this one is spelled `HEADER_SIZE` the file named two different
/// headers with one obvious name between them.
pub(crate) const WORK_TABLE_HEADER_SIZE: usize = 12;

/// The number of distinct atomic operations the PolyASM ISA spells.
///
/// Load, store, compare-and-swap, add, sub, and, nand, or, xor, exchange, and
/// the four signed and unsigned minimum and maximum forms. Together with
/// [`ATOMIC_SPELLINGS`] it is what sizes the opcode run the registry lays the
/// atomics out in, so the count is written here rather than derived from the
/// enum: a fifteenth operation added without widening the run would silently
/// overlap whatever follows it.
const ATOMIC_OPERATIONS: u16 = 14;

/// One unsigned eight-bit ABI parameter.
///
/// The only sub-word parameter the syscall table uses, and it is explicitly
/// unsigned because an eight-bit value passed in a machine register has to say
/// how the upper bits are filled; a signed spelling would sign-extend a boolean
/// flag into all ones. It is the shape every boolean syscall argument takes.
const I8_U: AbiParam =
    AbiParam::new(ScalarType::I8, Extension::Unsigned, Purpose::Normal, None);

/// Holds the atomic run to the order [`FIRST_ATOMIC_OPCODE`] describes.
///
/// The arithmetic that recovers an operation and a spelling from an opcode is
/// only correct while the registry numbers them operation-major and
/// spelling-minor, in ascending width with little-endian before big. Nothing
/// else states that; the registry is a list of names and numbers, and a
/// reordering of it would leave every atomic decoding as its neighbour with
/// no test failing, because the arithmetic and the reordered table would
/// agree with each other and with nothing else.
///
/// The opcodes are named rather than computed here on purpose. Computing them
/// would check the arithmetic against itself. Naming the first spelling of
/// the first two operations, the last spelling of the first operation, and
/// the fence pins the stride, the order within an operation and the end of
/// the run, which is every degree of freedom the layout has.
const _: () = {
    let first = FIRST_ATOMIC_OPCODE.tag();
    assert!(Opcode::AtomicLoadI8.tag() == first);
    assert!(Opcode::AtomicLoadI16Little.tag() == first + 1);
    assert!(Opcode::AtomicLoadI16Big.tag() == first + 2);
    assert!(Opcode::AtomicLoadI32Little.tag() == first + 3);
    assert!(Opcode::AtomicLoadI32Big.tag() == first + 4);
    assert!(Opcode::AtomicLoadI64Little.tag() == first + 5);
    assert!(Opcode::AtomicLoadI64Big.tag() == first + ATOMIC_SPELLINGS - 1);
    assert!(Opcode::AtomicStoreI8.tag() == first + ATOMIC_SPELLINGS);
    assert!(LAST_ATOMIC_OPCODE.tag() == Opcode::AtomicFence.tag());
};

/// Holds the atomic opcode block to the product the two counts declare.
///
/// The opcode of an atomic is its operation and its spelling read off one
/// contiguous run, and [`crate::executable::AtomicOperation::from_opcode`]
/// divides by [`ATOMIC_SPELLINGS`] to recover them. The fence closes the run,
/// so the distance from the first atomic to it is exactly the product of the
/// two counts. If the registry ever grew a spelling without the count moving,
/// that division would answer a neighbouring operation instead of failing.
const _: () = assert!(
    LAST_ATOMIC_OPCODE.tag() - FIRST_ATOMIC_OPCODE.tag()
        == ATOMIC_OPERATIONS * ATOMIC_SPELLINGS
);
