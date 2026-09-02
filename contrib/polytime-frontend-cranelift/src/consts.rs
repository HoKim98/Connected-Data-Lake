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

/// The alignment every emitted record declares.
///
/// One, meaning none is required, because a PolyASM record is entered by
/// ordinal rather than by a computed address, nothing in this frontend's output
/// depends on where a record's bytes begin. A larger value is a request passed
/// through to the emitter, not something this lowering needs.
pub const RECORD_ALIGNMENT: u32 = 1;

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
