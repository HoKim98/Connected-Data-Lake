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
/// `heap`, because a guest access reaches the linear memory the record is
/// entered with, and Cranelift forwards a load from a store only where it can
/// prove the two touch the same region. Naming one is what makes that proof
/// possible at all: leaving accesses unregioned makes every store opaque to
/// every load, and the redundant-load scenario stops being one.
pub const ALIAS_REGION: &str = "heap";

/// The name of the local every record is entered with.
///
/// A record's first parameter is always the guest's linear-memory base, and
/// the source language gives it this fixed name rather than letting a body
/// declare its own, so every `load` and `store` in every scenario addresses
/// off the same spelling. The reader binds it before it reads a body, which
/// is why the name has to be one declaration shared with the parser.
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
/// `speed` rather than `speed_and_size`, because this frontend's output is
/// judged by what the emitted PolyASM costs to run and never by how many
/// bytes it occupies: a size term would trade away the very inlining and
/// unrolling the scenarios exist to observe. `none` is what a caller names to
/// see the unoptimized lowering.
pub const OPT_LEVEL: &str = "speed";

/// Whether the ISA is asked for a stack probe on entry.
///
/// Off, because a record lowered here takes no frame: every local is a
/// register and none needs a frame cell, which is what
/// `no_scenario_ever_names_the_stack_pointer` pins. A probe would emit a
/// prologue for a stack that is never grown.
pub const PROBESTACK: bool = false;

/// The alignment every emitted record declares.
///
/// One, meaning none is required, because a PolyASM record is entered by
/// ordinal rather than by a computed address, nothing in this frontend's output
/// depends on where a record's bytes begin. A larger value is a request passed
/// through to the emitter, not something this lowering needs.
pub const RECORD_ALIGNMENT: u32 = 1;

/// The token that opens a record.
///
/// A unit is a flat sequence of records, so this keyword is the only thing
/// that starts one; anything else at the top level of a unit is a
/// declaration or an error. Naming it once keeps the reader and every
/// scenario source in this crate spelling it the same way.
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

/// The character that opens a source remark.
///
/// A semicolon, following assembler convention, which keeps a remark
/// visually distinct from the comment forms of the languages around it and
/// from Rust source when a unit is embedded in one, as every scenario in this
/// module is.
pub const REMARK_PREFIX: char = ';';

/// The token that opens a counted repeat.
///
/// The language has no general loop: a `repeat` takes a literal count and is
/// closed by [`END_KEYWORD`]. That is deliberate, because it makes every body
/// in this crate terminating by construction, and it is what the `-1000x`
/// scenarios are written with.
pub const REPEAT_KEYWORD: &str = "repeat";

/// The register one record answers its result in, and takes its first
/// argument in.
///
/// Zero, because the PolyASM convention this frontend lowers to passes the
/// first argument and the result in the same register, and register zero is
/// the one both ends of a call can name without agreeing on anything else.
/// The allocator reads this to keep the answer where a caller will look.
pub const RESULT_REGISTER: u8 = 0;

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
/// Above this a `repeat` is raised as a loop, so a record's length stops
/// following its trip count, which is what keeps a thousand-iteration scenario
/// from raising a thousand copies of its body and timing the frontend instead
/// of the guest. The boundary is what matters here; the particular figure is
/// not recorded anywhere this crate can point at, so a caller comparing
/// unrolled against looped output names its own.
pub const UNROLL_LIMIT: u64 = 4;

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

/// How many bytes one branch or call target occupies in an operand list.
///
/// Four: PolyASM spells every relative target as a little-endian `i32`, so a
/// branch whose distance is resolved after the fact writes exactly this many
/// bytes back into the operand list it left room in.
pub(crate) const TARGET_BYTES: usize = 4;
