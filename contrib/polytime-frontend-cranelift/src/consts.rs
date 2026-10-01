//! Every constant this crate defines.
//!
//! Three kinds of value meet here. A handful fix how this frontend spells
//! Cranelift IR, the namespace references are named in, the word type every
//! local carries, the register ceiling a record may name. A handful more fix
//! the surface syntax [`crate::source`] reads, one keyword per name, so the
//! reader and any test that writes a source unit agree on the spelling exactly
//! once. Each name is re-exported from the module that owns its subject, so the
//! public paths are unchanged.

use ::cranelift_codegen::ir::types;

/// The alias region every guest access is lowered into.
///
/// `heap`, because a guest access reaches linear memory and `AliasRegion::Heap`
/// is the region Cranelift's alias analysis reserves for exactly that. Naming
/// it is what lets the mid-end forward a load from a store it can prove reached
/// it: accesses in one region are compared against each other, and accesses in
/// none are compared against everything. [`crate::build::flags`] holds the four
/// spellings this maps onto, and a name outside them is refused there.
pub const ALIAS_REGION: &str = "heap";

/// The local every record's first parameter is bound to.
///
/// A record is entered with one argument, the base of the memory it addresses,
/// and the reader binds it before it reads a single statement so that `base` is
/// local zero in every body. That is what lets a source unit write `load word
/// base 0` without a declaration form for parameters: the one parameter has a
/// spelling every record agrees on.
pub const BASE_LOCAL: &str = "base";

/// Bytes moved by one lowered word copy.
///
/// Eight, because [`WORD`] is `I64` and a copy is lowered as whole-word loads
/// and stores. A length that is not a multiple of this is refused rather than
/// finished with a narrower tail, so the two values have to agree, changing one
/// without the other turns every copy into a refusal.
pub const COPY_WORD_BYTES: u32 = 8;

/// The register file width a record is lowered against unless another is
/// named.
///
/// Thirty-two matches [`REGISTER_LIMIT`], the widest file the PolyASM record
/// format can name, so the default lowering is never the thing that runs a
/// body out of registers. A caller that wants to see spilling asks for a
/// narrower file explicitly.
pub const DEFAULT_REGISTERS: usize = 32;

/// The token that closes a record or a repeat.
///
/// One keyword closes both, because the reader tracks which construct it is
/// inside and does not need the closer to say. Keeping it a shared spelling
/// is what lets a `repeat` be nested in a record without a second vocabulary.
pub const END_KEYWORD: &str = "end";

/// The record ordinal the emitted image is entered at.
///
/// Zero, the first record a unit declares, because the surface syntax has no
/// way to mark an entry and a unit is a flat sequence of records. Nothing
/// here can infer which one is meant, so a unit whose entry is not first
/// says so through the option.
pub const ENTRY_RECORD: u32 = 0;

/// The token that declares a host record a `call` may name.
///
/// A host record has no body in the unit (it is resolved outside), so it needs
/// a declaration form distinct from [`RECORD_KEYWORD`]. This is that form, and
/// it is what makes the set of host calls a unit may make readable from the
/// head of the source rather than from its call sites.
pub const HOST_KEYWORD: &str = "host";

/// The fixed symbol a host-owned ePipe command is lowered from.
///
/// The symbol names the official eDMA builtin
/// `wasm-direct::interface::e-pipe::run-host-raw`, which `wasm-direct-core`
/// declares in `src/builtins/epipe.rs`, serves through
/// `EPipeModule::__run_host_raw`, and starts with `EDMABuilder::boot`. The
/// sanctuary crates `wasm-direct-core` and `wasm-direct-http` stay exactly as
/// written and are the sole authority for every host operation: a dedicated
/// instruction lives exactly as long as its operation stands there, and an
/// operation the sanctuary lacks was removed on purpose together with every
/// instruction, lowering and symbol built on it.
pub(crate) const EPIPE_RUN_HOST_SYMBOL: &[u8] =
    b"wasm-direct::interface::e-pipe::run-host-raw";

/// The effectful predicate that proves one contiguous packet prefix.
pub(crate) const PACKET_DATA_RANGE_SYMBOL: &[u8] =
    b"__polyasm_packet_data_range";

/// The fixed symbol that reads the current runtime work identifier.
pub(crate) const RUNTIME_WORK_READ_SYMBOL: &[u8] =
    b"wasm-direct::runtime::current::id";

/// The fixed symbol that aborts one runtime work item.
pub(crate) const RUNTIME_WORK_ABORT_SYMBOL: &[u8] =
    b"wasm-direct::runtime::abort";

/// The fixed symbol that wakes one runtime work item.
pub(crate) const RUNTIME_WORK_WAKE_SYMBOL: &[u8] =
    b"wasm-direct::runtime::wake";

/// The fixed symbol that wakes the current runtime work item.
pub(crate) const RUNTIME_WORK_WAKE_CURRENT_SYMBOL: &[u8] =
    b"wasm-direct::runtime::current::wake";

/// The Cranelift ISA whose mid-end pipeline a raised function is optimized
/// under.
///
/// This chooses the optimizer, not the output: what this frontend emits is
/// PolyASM, and the ISA only decides which legalizations and which cost model
/// the mid-end runs with. `x86_64` because it is the most exercised of
/// Cranelift's backends and so the one whose mid-end behaviour is the most
/// predictable; naming another changes which rewrites fire and therefore what
/// the emitted PolyASM looks like.
pub const ISA: &str = "x86_64";

/// The name of the language this frontend accepts.
///
/// It is carried into the emitted artifact so a consumer can say which
/// frontend produced a record. `polysrc` is the spelling every other lane in
/// the tree uses for this surface syntax, so it is written once here rather
/// than repeated at each place a language has to be declared.
pub const LANGUAGE: &str = "polysrc";

/// How many bytes of linear memory the emitted container declares.
///
/// One guest page, because this frontend lowers records and never allocates
/// guest memory: nothing it emits addresses a byte it did not receive, so the
/// smallest honest declaration is the right default. The header carries this
/// figure and a loader reads it before any record runs, so it has to be
/// declared at all, a guest that needs more says so through the option rather
/// than having it guessed here.
///
/// It is spelled in bytes because the header is: the wire format carries one
/// unit for the size of a memory, and a second unit here would be a number
/// that has to agree with it.
pub const MEMORY_BYTES: u64 = 65_536;

/// Whether a guest access is lowered as one the machine may not trap on.
///
/// True, because an access that may fault is a barrier: Cranelift will
/// neither reorder one nor forward a load across it. The flag is a statement
/// about this lowering, so a build that cannot make that promise turns it
/// off and pays for it in the mid-end.
pub const NOTRAP_ACCESSES: bool = true;

/// The virtual bytes one opcode tag advances a record's program counter.
///
/// The opcode tag is one byte on the wire, so the counter moves by one before
/// the operands are read. It is named rather than written inline because the
/// same value has to be added by the lowering that emits a frame and by any
/// reader that walks one, and the two must agree exactly.
pub const OPCODE_ADVANCE: u16 = 1;

/// The wire offset every operand sequence starts at inside its frame.
///
/// One, because exactly one byte (the opcode tag) precedes the operands in a
/// frame. It is the same distance [`OPCODE_ADVANCE`] moves the counter, named
/// separately because one is a position within a frame and the other is a step
/// of the program counter, and a future encoding could change one without the
/// other.
pub const OPERAND_OFFSET: u16 = 1;

/// The Cranelift optimization level the mid-end runs at.
///
/// `speed`, because the mid-end is the whole reason this frontend raises to
/// Cranelift IR at all: a lowering that ran the optimizer at `none` would emit
/// the shape the reader built, and every claim this crate's tests make about
/// what survives translation is a claim about what the mid-end left. The three
/// spellings Cranelift accepts are `none`, `speed` and `speed_and_size`, and
/// [`crate::build`] hands this to the settings builder, which refuses a fourth.
pub const OPT_LEVEL: &str = "speed";

/// Whether the ISA is asked for a stack probe on entry.
///
/// Off, because what this frontend emits is PolyASM and a PolyASM frame is
/// taken by a directive whose size the emitter states. A probe exists to
/// touch guard pages of a native stack that grows under the machine's feet;
/// there is no such stack here, so turning it on would ask the mid-end to
/// legalize a prologue whose output this lowering discards.
pub const PROBESTACK: bool = false;

/// The alignment every emitted record declares.
///
/// One, meaning none is required, because a PolyASM record is entered by
/// ordinal rather than by a computed address, nothing in this frontend's output
/// depends on where a record's bytes begin. A larger value is a request passed
/// through to the emitter, not something this lowering needs.
pub const RECORD_ALIGNMENT: u32 = 1;

/// The token that opens a record body.
///
/// The head of the one statement that declares a body, followed by the name the
/// record answers to. It is spelled apart from [`HOST_KEYWORD`] because a host
/// record is resolved outside the unit and carries no body, so the reader
/// settles which of the two it is holding from the head alone.
pub const RECORD_KEYWORD: &str = "record";

/// The Cranelift external-name namespace every record reference is named in.
///
/// A `UserExternalName` is a namespace and an index; this frontend puts every
/// record in namespace zero and uses the index as the record number, so a
/// reference carries no other encoding. Zero because there is exactly one
/// namespace in use, a second would only be needed if references to something
/// other than records had to be told apart from them.
pub const RECORD_NAMESPACE: u32 = 0;

/// The widest register file a PolyASM record may name.
///
/// Thirty-two is the format's own ceiling, set by the width of the register
/// field in an operand byte, not a choice made here. It is what
/// [`DEFAULT_REGISTERS`] is set to and what a narrower request is checked
/// against, so a record that would name a thirty-third register is refused at
/// lowering rather than producing an operand the format cannot encode.
pub const REGISTER_LIMIT: usize = 32;

/// What a line has to begin with to be read as a remark.
///
/// A semicolon, which is what Cranelift IR itself marks a comment with, so a
/// source unit and the CLIF this frontend raises it into are annotated the
/// same way. It is tested against the trimmed line, so a remark indents to the
/// depth of the statements around it. The reader drops such a line whole,
/// which is why this is a prefix of a line and never a token inside one: a
/// statement carrying a trailing remark would make every operand position
/// depend on where the remark began.
pub const REMARK_PREFIX: &str = ";";

/// The token that opens a repeated block.
///
/// Followed by a trip count, and closed by [`END_KEYWORD`] like a record is.
/// A repeat is the surface syntax's only construct that carries a body inside
/// another body, and it is what lets a unit ask for a loop without spelling one
/// out of branches, so the reader can hold a record's shape to what the source
/// declared rather than to what a hand-written branch happened to form.
pub const REPEAT_KEYWORD: &str = "repeat";

/// The register one record answers its result in, and takes its first
/// argument in.
///
/// Zero, because the PolyASM convention this frontend lowers to passes the
/// first argument and the result in the same register, and register zero is
/// the one both ends of a call can name without agreeing on anything else.
/// The allocator reads this to keep the answer where a caller will look.
pub const RESULT_REGISTER: &str = "0";

/// How many registers at the top of the file the lowering keeps back.
///
/// Two, and each has a job the other cannot do. The topmost breaks a cycle of
/// edge moves, because a swap between two registers has no spelling without a
/// third; the one beneath it holds an immediate that a PolyASM spelling wants
/// in a register. Both are reserved for every record, because the allocator
/// cannot know in advance which records will need them. Zero is accepted and
/// turns the cycle case into a refusal, with no wrong lowering behind it.
pub const SCRATCH_REGISTERS: u8 = 2;

/// The largest repeat count still raised as straight-line IR.
///
/// Eight. Below it a repeat is unrolled and the record's length follows its
/// trip count; at it and above, the repeat is raised as a loop and the record's
/// length stops following the count at all. Both halves are what
/// `a_repeat_is_not_paid_for_by_its_trip_count` holds: a thousand-iteration
/// repeat and a million-iteration one emit the same instructions, which is true
/// only while this stays under a thousand.
pub const UNROLL_LIMIT: u64 = 8;

/// Whether Cranelift's own IR verifier runs over the raised function.
///
/// Off, because it checks the IR this frontend has just built rather than the
/// PolyASM it emits: what it catches is a malformed `cranelift-frontend`
/// construction, which is a bug in this crate and not a property of any
/// guest. A build that is chasing one turns it on.
pub const VERIFIER: bool = false;

/// The Cranelift type every local carries.
///
/// `I64`, uniformly, because a PolyASM register is sixty-four bits wide and
/// this frontend gives every local a register's worth. Using one type for
/// every local is what lets `cranelift-frontend` build the SSA form without
/// this module deciding anything about widths, and it means no local ever
/// needs a frame cell.
pub const WORD: types::Type = types::I64;
