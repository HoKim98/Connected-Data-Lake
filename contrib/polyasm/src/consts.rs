//! Every constant this crate defines.
//!
//! Two kinds of value. The `.poly` record sizes -- how many bytes a function
//! header, a hint, a location or a debug record occupies -- which are the
//! wire format's own and are shared by every producer and consumer so that a
//! writer and a reader can never disagree by a byte. And the module limits,
//! each of which is the largest count the field that carries it can express,
//! so a limit is a consequence of the encoding rather than a policy anyone
//! chose. The two compile-time assertions at the end are what hold the
//! declared sizes against the types that realise them. Each name is
//! re-exported from the module that owns its subject, so the public paths are
//! unchanged.

use crate::instruction::{Instruction, Register, ValueType};

/// Stable report bits allowed in serialized [`AlwaysScope`] metadata.
///
/// This mask validates the format only; it does not make reported bits trusted
/// proof evidence for execution or target admission.
pub const ALWAYS_CAPABILITY_MASK: u32 = u16::MAX as u32;

/// The encoded size of one PolyASM instruction.
///
/// An opcode byte, a value-type byte, three `u16` register operands and an
/// `i64` immediate: sixteen bytes, and a power of two, so instruction `n` of a
/// function is found by shifting rather than multiplying and no instruction
/// straddles a cache line it need not. The assertion at the end of this file
/// holds the in-memory [`Instruction`] to the same size, so the decoded form
/// and the wire form cannot drift apart.
pub const INSTRUCTION_SIZE: usize = 16;

/// The fixed address used for hosted PolyASM guest memory.
///
/// The 64-bit address lies in the low canonical range of x86-64, AArch64
/// with a 39-bit userspace VA, and RISC-V Sv39 -- that is, it is an address
/// every supported host can actually map, which is what lets the base be
/// fixed rather than negotiated at startup. A fixed base is what makes a
/// guest address resolvable by one addition with no bounds register.
/// Thirty-two-bit hosts get a smaller base for the same reason. The
/// assertion at the end of this file holds it to a [`PAGE_SIZE`] multiple and
/// inside the narrowest supported virtual address range.
pub const LINEAR_MEMORY_BASE: usize = if usize::BITS >= 64 {
    0x0000_0020_0000_0000_u64 as usize
} else {
    0x4000_0000
};

/// Maximum compiler-issued `Always` scopes in one function.
///
/// One more than [`MAX_CODE`], because a scope may begin at any instruction
/// and one may also begin just past the last one; deriving it rather than
/// writing a number keeps it exactly one ahead however the instruction bound
/// moves.
pub const MAX_ALWAYS_SCOPES: usize = MAX_CODE + 1;

/// Maximum instructions in one function.
///
/// 2^24. The instruction count is a `u32` on the wire, so the encoding would
/// permit more; this is the tighter bound the verifier enforces, and it is
/// chosen so that a function's whole instruction array -- 2^24 entries at
/// [`INSTRUCTION_SIZE`] bytes -- stays inside 256 MiB and so cannot be used
/// to make a decoder allocate without bound.
pub const MAX_CODE: usize = 16_777_216;

/// Maximum place projections in one debug variable.
///
/// The projection count in a debug variable's header is a `u16`, so this is
/// what that field can express.
pub const MAX_DEBUG_PROJECTIONS: usize = u16::MAX as usize;

/// Maximum live ranges in one debug variable.
///
/// The range count in a debug variable's header is a `u16`, so this is what
/// that field can express.
pub const MAX_DEBUG_RANGES: usize = u16::MAX as usize;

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

/// Maximum functions in one module.
///
/// A function is named by a `u16` index wherever one function refers to
/// another, so the bound is what that index can express. Writing it as
/// `u16::MAX` rather than as 65,535 keeps it tied to the field that actually
/// constrains it.
pub const MAX_FUNCTIONS: usize = u16::MAX as usize;

/// Maximum optimization hints in one function.
///
/// 2^20. Hints are advisory, so the bound exists to stop a module from
/// costing a decoder unbounded work rather than to express anything the
/// encoding requires; a million hints on one function is already far past
/// what any compiler emits.
pub const MAX_HINTS: usize = 1_048_576;

/// Maximum debug locations in one function.
///
/// 2^22, four times [`MAX_HINTS`], because a location may be attached to
/// every instruction while a hint covers a range of them. It is still well
/// under [`MAX_CODE`], so a fully annotated maximal function is not
/// representable -- which is the intent: debug data is not allowed to be the
/// largest thing in a module.
pub const MAX_LOCATIONS: usize = 4_194_304;

/// Maximum fixed linear-memory pages.
///
/// 2^16 pages of [`PAGE_SIZE`] bytes is exactly four gibibytes, so the bound
/// is the whole of a thirty-two-bit address space and not a byte more. That
/// is what lets a guest address be held in a `u32` throughout.
pub const MAX_MEMORY_PAGES: u32 = 65_536;

/// Maximum parameter registers in one function.
///
/// The parameter count in a function header is a `u16`, so this is what that
/// field can express. A parameter is a register, so it is also bounded in
/// practice by [`MAX_REGISTERS`].
pub const MAX_PARAMETERS: usize = u16::MAX as usize;

/// Maximum bytes in a source path.
///
/// The path length in a source header is a `u16`, so this is what that field
/// can express -- comfortably above any filesystem's own path limit.
pub const MAX_PATH_BYTES: usize = u16::MAX as usize;

/// Maximum encoded payload bytes, excluding the container header.
///
/// The payload length in the container header is a `u32`, so this is what
/// that field can express. The header is excluded because it is what carries
/// the length, and a length cannot describe itself.
pub const MAX_PAYLOAD_BYTES: usize = u32::MAX as usize;

/// Maximum virtual registers in one function.
///
/// A register operand is a `u16`, so this is what that field can express --
/// and it stops one short of `u16::MAX + 1`, which leaves
/// [`UNUSED_REGISTER`] available as the sentinel for an operand an
/// instruction does not use.
pub const MAX_REGISTERS: usize = u16::MAX as usize;

/// Maximum source records in one module.
///
/// A function names its source by index and that index is a `u16`, so this is
/// what the reference can express.
pub const MAX_SOURCES: usize = u16::MAX as usize;

/// Maximum exact source bytes in one debug record.
///
/// 2^28, a quarter gibibyte. The contents length is a `u32` on the wire, so
/// the encoding would permit sixteen times more; this is the tighter bound,
/// set where no real source file reaches it but a hostile module cannot make
/// a decoder reserve gigabytes for one record.
pub const MAX_SOURCE_BYTES: usize = 268_435_456;

/// The WebAssembly-compatible virtual page size.
///
/// Sixty-four kibibytes, which is WebAssembly's page rather than the host's,
/// so a module's declared memory size means the same number of bytes whether
/// it runs here or under a wasm engine. It is deliberately a multiple of
/// every host page size in use, which is what lets a guest page be protected
/// by the host without splitting it.
pub const PAGE_SIZE: usize = 65_536;

/// A sentinel used when an instruction has no register operand.
///
/// Every instruction writes all three register fields whether or not it uses
/// them, so an unused field needs a value no real register can take.
/// `Register::MAX` is that value, and it is available because
/// [`MAX_REGISTERS`] stops one below it. Keeping the sentinel in band is what
/// lets the instruction stay a fixed [`INSTRUCTION_SIZE`] with no per-opcode
/// operand count on the wire.
pub const UNUSED_REGISTER: Register = Register::MAX;

/// The encoded bytes of one `Always` scope record.
///
/// One kind byte, three bytes of padding that align what follows, then the
/// block, the instruction and the capability mask as three `u32`s: sixteen
/// bytes. The padding is there so every `u32` field lands on a four-byte
/// boundary, which lets a reader take the record as a whole rather than byte
/// at a time. Both the encoder and the verifier size the section from this
/// one declaration, so a record cannot be written at one width and measured
/// at another.
pub(crate) const ALWAYS_SCOPE_SIZE: usize = 16;

/// The encoded bytes of one debug place projection.
///
/// A tag byte, a flags byte, two bytes of padding, then three `u32` value
/// slots: sixteen bytes. Every projection is written at this one width even
/// though most kinds use fewer than three of the slots, because a fixed
/// stride makes the projection list of a variable an indexed array rather
/// than a walk.
pub(crate) const DEBUG_PROJECTION_SIZE: usize = 16;

/// The encoded bytes of one debug live range.
///
/// A range is a start and an end instruction index, one `u32` each, so eight
/// bytes and no padding is needed. The ranges of a variable follow its header
/// as a dense array at this stride.
pub(crate) const DEBUG_RANGE_SIZE: usize = 8;

/// The encoded bytes of one lexical debug scope.
///
/// A scope carries only its parent's index, so it is a single `u32` and four
/// bytes. A scope with no parent writes `u32::MAX` rather than being omitted,
/// which is what keeps the scope table a flat array addressable by index.
pub(crate) const DEBUG_SCOPE_SIZE: usize = 4;

/// The encoded bytes of one debug variable's fixed header.
///
/// Four `u16`s -- the name length, the projection count, the range count and
/// the register -- then the scope and the local as `u32`s and one reserved
/// `u32`: twenty bytes. It is a header rather than a whole record because the
/// name, the projections and the ranges follow it at variable length, and the
/// three counts in the header are what say how far.
pub(crate) const DEBUG_VARIABLE_HEADER_SIZE: usize = 20;

/// The parameter types of every eDMA syscall.
///
/// Four `u64`s, because an eDMA transfer names a source, a destination, a
/// length and a flag word, and each is a full machine word. Read and write
/// share the one signature, so it is declared once and both name it: a
/// direction that changed the parameter list would be a different call, not
/// the same call with a different table entry.
pub(crate) const EDMA_PARAMETERS: [ValueType; 4] = [
    ValueType::U64,
    ValueType::U64,
    ValueType::U64,
    ValueType::U64,
];

/// The parameter types of every ePipe syscall.
///
/// Three `u64`s: a buffer offset, a length, and the endpoint the transfer is
/// on. Send and receive share the one signature for the same reason the eDMA
/// pair does, and the types are all `U64` because every one of them is a
/// guest-address-sized quantity.
pub(crate) const EPIPE_PARAMETERS: [ValueType; 3] =
    [ValueType::U64, ValueType::U64, ValueType::U64];

/// The encoded bytes of one function's fixed header.
///
/// Name length and parameter count as `u16`s, the result type and one
/// reserved byte, the register count as a `u16`, then seven `u32`s: the
/// instruction, scope, hint and location counts, the source index, and the
/// debug scope and variable counts. That sums to thirty-six. Everything of
/// variable length -- the name, the parameter types, the instructions --
/// follows, and the counts in this header are the only thing that says how
/// much.
pub(crate) const FUNCTION_HEADER_SIZE: usize = 36;

/// The encoded bytes of one optimization hint.
///
/// A kind byte, three bytes of padding, the start and end instruction indices
/// as `u32`s, and a `u64` value: twenty bytes. The padding buys the `u64` its
/// natural alignment inside the record, which is what lets a reader load the
/// value directly rather than reassembling it.
pub(crate) const HINT_SIZE: usize = 20;

/// The encoded bytes of one debug location.
///
/// Four `u32`s -- the program counter, the source index, the line and the
/// column -- and nothing else, so sixteen bytes with no padding. Locations
/// are the most numerous debug record a function carries, which is why the
/// layout is kept to four aligned words with no tag.
pub(crate) const LOCATION_SIZE: usize = 16;

/// The encoded bytes of one source record's fixed header.
///
/// A language byte, one reserved byte, the path length as a `u16` and the
/// contents length as a `u32`: eight bytes. The path and the contents follow
/// it, and their two lengths are what a reader advances by, which is why the
/// header is fixed while the record is not.
pub(crate) const SOURCE_HEADER_SIZE: usize = 8;

/// Holds the in-memory instruction to the width the wire format declares.
///
/// [`INSTRUCTION_SIZE`] is what every encoder, decoder and verifier advances
/// by, and [`Instruction`] is what the decoded form occupies. If a field were
/// added to one without the other, every offset in the crate would be wrong
/// by the difference; this fails the build instead.
const _: () = assert!(size_of::<Instruction>() == INSTRUCTION_SIZE);

/// Holds the guest memory base to what the hosts and the format both allow.
///
/// The base has to be a whole number of guest pages, or a guest page would
/// straddle the boundary and could not be protected as a unit; and on a
/// 64-bit host it has to stay below 2^38, which is inside the userspace range
/// of the narrowest supported virtual addressing -- AArch64 with a 39-bit VA
/// and RISC-V Sv39. Either violation would only show up as an unmappable
/// address at startup, so it is caught here instead.
const _: () = {
    assert!(LINEAR_MEMORY_BASE.is_multiple_of(PAGE_SIZE));
    assert!(usize::BITS < 64 || LINEAR_MEMORY_BASE < 1_usize << 38);
};
