//! Every constant this crate defines.
//!
//! The crate answers two source languages, and each keeps its numbers in a
//! module of its own. [`interchange`] names the language of the compiler's
//! relocatable objects and the Pulley spellings the reframe reads; the object
//! format's own numbers are `polyasm`'s. [`polysrc`] fixes how the textual
//! source frontend spells Cranelift IR and the surface syntax
//! [`crate::source`] reads. Each name is re-exported from the module that
//! owns its subject.

/// The interchange language: the compiler's relocatable objects and the
/// Pulley byte stream inside them.
pub(crate) mod interchange {
    /// The name of the language the interchange frontend accepts.
    ///
    /// `pobj`, the magic every relocatable object opens with, spelled the way
    /// a language is named.
    pub const LANGUAGE: &str = "pobj";

    /// The extended Pulley payloads the reframe restates as PolyASM vector
    /// rows.
    pub(crate) mod pulley {
        /// `vband128`.
        pub const VBAND128: u16 = 166;

        /// `vbitmask8x16`.
        pub const VBITMASK8X16: u16 = 171;

        /// `vbor128`.
        pub const VBOR128: u16 = 167;

        /// `veq8x16`.
        pub const VEQ8X16: u16 = 240;

        /// `vload128_o32`.
        pub const VLOAD128_O32: u16 = 36;

        /// `vload128_z`.
        pub const VLOAD128_Z: u16 = 38;

        /// `vmov`.
        pub const VMOV: u16 = 43;

        /// `vshli8x16`.
        pub const VSHLI8X16: u16 = 142;

        /// `vshri8x16_s`.
        pub const VSHRI8X16_S: u16 = 146;

        /// `vshri8x16_u`.
        pub const VSHRI8X16_U: u16 = 150;

        /// `vshuffle`.
        pub const VSHUFFLE: u16 = 291;

        /// `vsplatx8`.
        pub const VSPLATX8: u16 = 154;

        /// `vstore128_le_o32`.
        pub const VSTORE128_LE_O32: u16 = 37;

        /// `vstore128_le_z`.
        pub const VSTORE128_LE_Z: u16 = 39;

        /// `vswizzlei8x16`.
        pub const VSWIZZLEI8X16: u16 = 292;
    }
}

/// The textual source frontend: how it spells Cranelift IR and the surface
/// syntax it reads.
#[cfg(feature = "polysrc")]
pub(crate) mod polysrc {
    use ::cranelift_codegen::ir::types;

    /// The alias region every guest access is lowered into.
    ///
    /// `heap`, because a guest access reaches linear memory and
    /// `AliasRegion::Heap` is the region Cranelift's alias analysis reserves
    /// for exactly that. Naming it is what lets the mid-end forward a load
    /// from a store it can prove reached it: accesses in one region are
    /// compared against each other, and accesses in none are compared against
    /// everything. [`crate::build::flags`] holds the four spellings this maps
    /// onto, and a name outside them ends the translation there.
    pub const ALIAS_REGION: &str = "heap";

    /// The local every record's first parameter is bound to.
    ///
    /// A record is entered with one argument, the base of the memory it
    /// addresses, and the reader binds it before it reads a single statement
    /// so that `base` is local zero in every body. That is what lets a source
    /// unit write `load word base 0` with no declaration form for parameters:
    /// the one parameter has a spelling every record agrees on.
    pub const BASE_LOCAL: &str = "base";

    /// Bytes moved by one lowered word copy.
    ///
    /// Eight, because [`WORD`] is `I64` and a copy is lowered as whole-word
    /// loads and stores. A length that is a multiple of this is the length a
    /// copy takes, so the two values agree: changing one alone ends every
    /// copy's translation.
    pub const COPY_WORD_BYTES: u32 = 8;

    /// The register file width a record is lowered against unless another is
    /// named.
    ///
    /// Thirty-two matches [`REGISTER_LIMIT`], the widest file the PolyASM
    /// record format can name, so the default lowering always has the whole
    /// file to allocate from. A caller that wants to see spilling asks for a
    /// narrower file explicitly.
    pub const DEFAULT_REGISTERS: usize = 32;

    /// The token that closes a record or a repeat.
    ///
    /// One keyword closes both, because the reader tracks which construct it
    /// is inside and the closer carries no name. Keeping it a shared spelling
    /// is what lets a `repeat` nest in a record with one vocabulary.
    pub const END_KEYWORD: &str = "end";

    /// The record ordinal the emitted image is entered at.
    ///
    /// Zero, the first record a unit declares, because the surface syntax
    /// marks no entry and a unit is a flat sequence of records. A unit whose
    /// entry stands elsewhere names it through the option.
    pub const ENTRY_RECORD: u32 = 0;

    /// The token that declares a host record a `call` may name.
    ///
    /// A host record resolves outside the unit and carries no body, so it
    /// takes a declaration form of its own beside [`RECORD_KEYWORD`]. This is
    /// that form, and it is what makes the set of host calls a unit may make
    /// readable from the head of the source rather than from its call sites.
    pub const HOST_KEYWORD: &str = "host";

    /// The Cranelift ISA whose mid-end pipeline a raised function is
    /// optimized under.
    ///
    /// This chooses the optimizer and leaves the output to PolyASM: the ISA
    /// decides which legalizations and which cost model the mid-end runs with.
    /// `x86_64` because it is the most exercised of Cranelift's backends and
    /// so the one whose mid-end behaviour is the most predictable; naming
    /// another changes which rewrites fire and therefore what the emitted
    /// PolyASM looks like.
    pub const ISA: &str = "x86_64";

    /// The name of the language this frontend accepts.
    ///
    /// It is carried into the emitted artifact so a consumer can say which
    /// frontend produced a record. `polysrc` is the spelling every other lane
    /// in the tree uses for this surface syntax, so it is written once here.
    pub const LANGUAGE: &str = "polysrc";

    /// How many bytes of linear memory the emitted container declares.
    ///
    /// One guest page, because this frontend lowers records and leaves guest
    /// memory to the guest: everything it emits addresses bytes it received,
    /// so the smallest honest declaration is the right default. The header
    /// carries this figure and a loader reads it before any record runs, so a
    /// guest that needs more says so through the option.
    ///
    /// It is spelled in bytes because the header is: the wire format carries
    /// one unit for the size of a memory.
    pub const MEMORY_BYTES: u64 = 65_536;

    /// Whether a guest access is lowered as one the machine may not trap on.
    ///
    /// True, because an access that may fault is a barrier: Cranelift keeps
    /// its order and forwards no load across it. The flag is a statement
    /// about this lowering, so a build that cannot make that promise turns it
    /// off and pays for it in the mid-end.
    pub const NOTRAP_ACCESSES: bool = true;

    /// The virtual bytes one opcode tag advances a record's program counter.
    ///
    /// The opcode tag is one byte on the wire, so the counter moves by one
    /// before the operands are read. It is named because the same value is
    /// added by the lowering that emits a frame and by any reader that walks
    /// one, and the two agree exactly.
    pub const OPCODE_ADVANCE: u16 = 1;

    /// The wire offset every operand sequence starts at inside its frame.
    ///
    /// One, because exactly one byte (the opcode tag) precedes the operands in
    /// a frame. It is the same distance [`OPCODE_ADVANCE`] moves the counter,
    /// named separately because one is a position within a frame and the other
    /// is a step of the program counter.
    pub const OPERAND_OFFSET: u16 = 1;

    /// The Cranelift optimization level the mid-end runs at.
    ///
    /// `speed`, because the mid-end is the whole reason this frontend raises
    /// to Cranelift IR: every property this crate states about what survives
    /// translation is a property of what the mid-end left. The three spellings
    /// Cranelift takes are `none`, `speed` and `speed_and_size`, and
    /// [`crate::build`] hands this to the settings builder.
    pub const OPT_LEVEL: &str = "speed";

    /// Whether the ISA is asked for a stack probe on entry.
    ///
    /// Off, because what this frontend emits is PolyASM and a PolyASM frame is
    /// taken by a directive whose size the emitter states. A probe touches the
    /// guard pages of a native stack that grows under the machine's feet; a
    /// PolyASM frame has none, so the prologue stays the emitter's.
    pub const PROBESTACK: bool = false;

    /// The alignment every emitted record declares.
    ///
    /// One, the alignment of any byte, because a PolyASM record is entered by
    /// ordinal rather than by a computed address and this frontend's output
    /// reads the same wherever a record's bytes begin. A larger value is a
    /// request passed through to the emitter.
    pub const RECORD_ALIGNMENT: u32 = 1;

    /// The token that opens a record body.
    ///
    /// The head of the one statement that declares a body, followed by the
    /// name the record answers to. It is spelled apart from [`HOST_KEYWORD`]
    /// because a host record resolves outside the unit and carries no body, so
    /// the reader settles which of the two it holds from the head alone.
    pub const RECORD_KEYWORD: &str = "record";

    /// The Cranelift external-name namespace every record reference is named
    /// in.
    ///
    /// A `UserExternalName` is a namespace and an index; this frontend puts
    /// every record in namespace zero and uses the index as the record number,
    /// so a reference carries one encoding. Zero because exactly one namespace
    /// is in use.
    pub const RECORD_NAMESPACE: u32 = 0;

    /// The widest register file a PolyASM record may name.
    ///
    /// Thirty-two is the format's own ceiling, set by the width of the
    /// register field in an operand byte. It is what [`DEFAULT_REGISTERS`] is
    /// set to and what a narrower request is checked against, so a record
    /// naming a thirty-third register ends its lowering with an error, ahead
    /// of an operand the format cannot encode.
    pub const REGISTER_LIMIT: usize = 32;

    /// What a line has to begin with to be read as a remark.
    ///
    /// A semicolon, which is what Cranelift IR itself marks a comment with, so
    /// a source unit and the CLIF this frontend raises it into are annotated
    /// the same way. It is tested against the trimmed line, so a remark
    /// indents to the depth of the statements around it. The reader drops such
    /// a line whole, which is why this is a prefix of a line and always a
    /// whole line: a statement carrying a trailing remark would make every
    /// operand position depend on where the remark began.
    pub const REMARK_PREFIX: &str = ";";

    /// The token that opens a repeated block.
    ///
    /// Followed by a trip count, and closed by [`END_KEYWORD`] like a record
    /// is. A repeat is the surface syntax's only construct that carries a body
    /// inside another body, and it is what lets a unit ask for a loop with no
    /// branch spelled out, so the reader holds a record's shape to what the
    /// source declared.
    pub const REPEAT_KEYWORD: &str = "repeat";

    /// The register one record answers its result in, and takes its first
    /// argument in.
    ///
    /// Zero, because the PolyASM convention this frontend lowers to passes the
    /// first argument and the result in the same register, and register zero
    /// is the one both ends of a call name with nothing else agreed. The
    /// allocator reads this to keep the answer where a caller looks.
    pub const RESULT_REGISTER: &str = "0";

    /// How many registers at the top of the file the lowering keeps back.
    ///
    /// Two, and each has a job of its own. The topmost breaks a cycle of edge
    /// moves, because a swap between two registers takes a third; the one
    /// beneath it holds an immediate that a PolyASM spelling wants in a
    /// register. Both are reserved for every record, because the allocator
    /// learns which records need them only while it allocates. Zero is taken
    /// as well, and a record with a cycle then ends its lowering with an error.
    pub const SCRATCH_REGISTERS: u8 = 2;

    /// The largest repeat count still raised as straight-line IR.
    ///
    /// Eight. Below it a repeat is unrolled and the record's length follows
    /// its trip count; at it and above, the repeat is raised as a loop and the
    /// record's length stays the same whatever the count: a thousand-iteration
    /// repeat and a million-iteration one emit the same instructions.
    pub const UNROLL_LIMIT: u64 = 8;

    /// Whether Cranelift's own IR verifier runs over the raised function.
    ///
    /// Off, because it checks the IR this frontend has just built and leaves
    /// the PolyASM it emits alone: what it catches is a malformed
    /// `cranelift-frontend` construction, a defect of this crate and a
    /// property of no guest. A build chasing one turns it on.
    pub const VERIFIER: bool = false;

    /// The Cranelift type every local carries.
    ///
    /// `I64`, uniformly, because a PolyASM register is sixty-four bits wide
    /// and this frontend gives every local a register's worth. One type for
    /// every local is what lets `cranelift-frontend` build the SSA form with
    /// every width decided here, and it keeps every local out of the frame.
    pub const WORD: types::Type = types::I64;
}

/// The guest bodies [`crate::scenario`] names: one source unit per shape a
/// frontend lowers.
#[cfg(feature = "polysrc")]
pub(crate) mod scenario {
    use crate::scenario::Scenario;

    /// The `allocate-zero-bytes-uninitialized` guest body: an allocation of
    /// zero bytes.
    ///
    /// A zero-byte request is the degenerate one: nothing is
    /// returned to write to, so what it isolates is the allocator's bookkeeping
    /// and the call around it, with no cost from the block itself.
    /// It asks `host-allocate`, so the block comes back with whatever is in it.
    /// It is held as source text, so a reader reaches the exact body it
    /// translates.
    const MALLOC_0_UNINIT: &str = "\
host host-allocate

record allocate-zero-bytes-uninitialized
  const bytes 0
  call block host-allocate bytes
  ret block
end
";

    /// The `allocate-zero-bytes-uninitialized-in-loop` guest body: an
    /// allocation of zero bytes.
    ///
    /// A zero-byte request is the degenerate one: nothing is
    /// returned to write to, so what it isolates is the allocator's bookkeeping
    /// and the call around it, with no cost from the block itself.
    /// It asks `host-allocate`, so the block comes back with whatever is in it.
    ///
    /// The body repeats the request a thousand times, so the measurement
    /// divides out the fixed cost of entering the record and leaves the
    /// per-call cost. It is held as source text, so a reader reaches the
    /// exact body it translates.
    const MALLOC_0_UNINIT_1000X: &str = "\
host host-allocate

record allocate-zero-bytes-uninitialized-in-loop
  const bytes 0
  repeat 1000
    call block host-allocate bytes
  end
  ret block
end
";

    /// The `allocate-zero-bytes-zeroed` guest body: an allocation of zero
    /// bytes.
    ///
    /// A zero-byte request is the degenerate one: nothing is
    /// returned to write to, so what it isolates is the allocator's bookkeeping
    /// and the call around it, with no cost from the block itself.
    /// It asks `host-allocate-zeroed`, so the allocator owes the block a write
    /// before it answers; paired against the `uninit` body of the same size,
    /// the difference is what zeroing costs.
    /// It is held as source text, so a reader reaches the exact body it
    /// translates.
    const MALLOC_0_ZEROED: &str = "\
host host-allocate-zeroed

record allocate-zero-bytes-zeroed
  const bytes 0
  call block host-allocate-zeroed bytes
  ret block
end
";

    /// The `allocate-zero-bytes-zeroed-in-loop` guest body: an allocation of
    /// zero bytes.
    ///
    /// A zero-byte request is the degenerate one: nothing is
    /// returned to write to, so what it isolates is the allocator's bookkeeping
    /// and the call around it, with no cost from the block itself.
    /// It asks `host-allocate-zeroed`, so the allocator owes the block a write
    /// before it answers; paired against the `uninit` body of the same size,
    /// the difference is what zeroing costs.
    ///
    /// The body repeats the request a thousand times, so the measurement
    /// divides out the fixed cost of entering the record and leaves the
    /// per-call cost. It is held as source text, so a reader reaches the
    /// exact body it translates.
    const MALLOC_0_ZEROED_1000X: &str = "\
host host-allocate-zeroed

record allocate-zero-bytes-zeroed-in-loop
  const bytes 0
  repeat 1000
    call block host-allocate-zeroed bytes
  end
  ret block
end
";

    /// The `allocate-one-word-uninitialized` guest body: an allocation of eight
    /// bytes.
    ///
    /// Eight bytes is one word, the smallest request that still
    /// carries a value, so the cost is almost entirely the allocator's fixed
    /// path rather than work on the block.
    /// It asks `host-allocate`, so the block comes back with whatever is in it.
    /// It is held as source text, so a reader reaches the exact body it
    /// translates.
    const MALLOC_8_UNINIT: &str = "\
host host-allocate

record allocate-one-word-uninitialized
  const bytes 8
  call block host-allocate bytes
  ret block
end
";

    /// The `allocate-one-word-uninitialized-in-loop` guest body: an allocation
    /// of eight bytes.
    ///
    /// Eight bytes is one word, the smallest request that still
    /// carries a value, so the cost is almost entirely the allocator's fixed
    /// path rather than work on the block.
    /// It asks `host-allocate`, so the block comes back with whatever is in it.
    ///
    /// The body repeats the request a thousand times, so the measurement
    /// divides out the fixed cost of entering the record and leaves the
    /// per-call cost. It is held as source text, so a reader reaches the
    /// exact body it translates.
    const MALLOC_8_UNINIT_1000X: &str = "\
host host-allocate

record allocate-one-word-uninitialized-in-loop
  const bytes 8
  repeat 1000
    call block host-allocate bytes
  end
  ret block
end
";

    /// The `allocate-one-word-zeroed` guest body: an allocation of eight bytes.
    ///
    /// Eight bytes is one word, the smallest request that still
    /// carries a value, so the cost is almost entirely the allocator's fixed
    /// path rather than work on the block.
    /// It asks `host-allocate-zeroed`, so the allocator owes the block a write
    /// before it answers; paired against the `uninit` body of the same size,
    /// the difference is what zeroing costs.
    /// It is held as source text, so a reader reaches the exact body it
    /// translates.
    const MALLOC_8_ZEROED: &str = "\
host host-allocate-zeroed

record allocate-one-word-zeroed
  const bytes 8
  call block host-allocate-zeroed bytes
  ret block
end
";

    /// The `allocate-one-word-zeroed-in-loop` guest body: an allocation of
    /// eight bytes.
    ///
    /// Eight bytes is one word, the smallest request that still
    /// carries a value, so the cost is almost entirely the allocator's fixed
    /// path rather than work on the block.
    /// It asks `host-allocate-zeroed`, so the allocator owes the block a write
    /// before it answers; paired against the `uninit` body of the same size,
    /// the difference is what zeroing costs.
    ///
    /// The body repeats the request a thousand times, so the measurement
    /// divides out the fixed cost of entering the record and leaves the
    /// per-call cost. It is held as source text, so a reader reaches the
    /// exact body it translates.
    const MALLOC_8_ZEROED_1000X: &str = "\
host host-allocate-zeroed

record allocate-one-word-zeroed-in-loop
  const bytes 8
  repeat 1000
    call block host-allocate-zeroed bytes
  end
  ret block
end
";

    /// The `allocate-one-cache-line-uninitialized` guest body: an allocation of
    /// sixty-four bytes.
    ///
    /// Sixty-four bytes is one cache line, the point at
    /// which a request first costs a whole line to bring in.
    /// It asks `host-allocate`, so the block comes back with whatever is in it.
    /// It is held as source text, so a reader reaches the exact body it
    /// translates.
    const MALLOC_64_UNINIT: &str = "\
host host-allocate

record allocate-one-cache-line-uninitialized
  const bytes 64
  call block host-allocate bytes
  ret block
end
";

    /// The `allocate-one-cache-line-uninitialized-in-loop` guest body: an
    /// allocation of sixty-four bytes.
    ///
    /// Sixty-four bytes is one cache line, the point at
    /// which a request first costs a whole line to bring in.
    /// It asks `host-allocate`, so the block comes back with whatever is in it.
    ///
    /// The body repeats the request a thousand times, so the measurement
    /// divides out the fixed cost of entering the record and leaves the
    /// per-call cost. It is held as source text, so a reader reaches the
    /// exact body it translates.
    const MALLOC_64_UNINIT_1000X: &str = "\
host host-allocate

record allocate-one-cache-line-uninitialized-in-loop
  const bytes 64
  repeat 1000
    call block host-allocate bytes
  end
  ret block
end
";

    /// The `allocate-one-cache-line-zeroed` guest body: an allocation of
    /// sixty-four bytes.
    ///
    /// Sixty-four bytes is one cache line, the point at
    /// which a request first costs a whole line to bring in.
    /// It asks `host-allocate-zeroed`, so the allocator owes the block a write
    /// before it answers; paired against the `uninit` body of the same size,
    /// the difference is what zeroing costs.
    /// It is held as source text, so a reader reaches the exact body it
    /// translates.
    const MALLOC_64_ZEROED: &str = "\
host host-allocate-zeroed

record allocate-one-cache-line-zeroed
  const bytes 64
  call block host-allocate-zeroed bytes
  ret block
end
";

    /// The `allocate-one-cache-line-zeroed-in-loop` guest body: an allocation
    /// of sixty-four bytes.
    ///
    /// Sixty-four bytes is one cache line, the point at
    /// which a request first costs a whole line to bring in.
    /// It asks `host-allocate-zeroed`, so the allocator owes the block a write
    /// before it answers; paired against the `uninit` body of the same size,
    /// the difference is what zeroing costs.
    ///
    /// The body repeats the request a thousand times, so the measurement
    /// divides out the fixed cost of entering the record and leaves the
    /// per-call cost. It is held as source text, so a reader reaches the
    /// exact body it translates.
    const MALLOC_64_ZEROED_1000X: &str = "\
host host-allocate-zeroed

record allocate-one-cache-line-zeroed-in-loop
  const bytes 64
  repeat 1000
    call block host-allocate-zeroed bytes
  end
  ret block
end
";

    /// The `allocate-one-page-uninitialized` guest body: an allocation of four
    /// kibibytes.
    ///
    /// Four kibibytes is one page, the point at which a
    /// request is large enough that the allocator may go to the host for it.
    /// It asks `host-allocate`, so the block comes back with whatever is in it.
    /// It is held as source text, so a reader reaches the exact body it
    /// translates.
    const MALLOC_4KIB_UNINIT: &str = "\
host host-allocate

record allocate-one-page-uninitialized
  const bytes 4096
  call block host-allocate bytes
  ret block
end
";

    /// The `allocate-one-page-uninitialized-in-loop` guest body: an allocation
    /// of four kibibytes.
    ///
    /// Four kibibytes is one page, the point at which a
    /// request is large enough that the allocator may go to the host for it.
    /// It asks `host-allocate`, so the block comes back with whatever is in it.
    ///
    /// The body repeats the request a thousand times, so the measurement
    /// divides out the fixed cost of entering the record and leaves the
    /// per-call cost. It is held as source text, so a reader reaches the
    /// exact body it translates.
    const MALLOC_4KIB_UNINIT_1000X: &str = "\
host host-allocate

record allocate-one-page-uninitialized-in-loop
  const bytes 4096
  repeat 1000
    call block host-allocate bytes
  end
  ret block
end
";

    /// The `allocate-one-page-zeroed` guest body: an allocation of four
    /// kibibytes.
    ///
    /// Four kibibytes is one page, the point at which a
    /// request is large enough that the allocator may go to the host for it.
    /// It asks `host-allocate-zeroed`, so the allocator owes the block a write
    /// before it answers; paired against the `uninit` body of the same size,
    /// the difference is what zeroing costs.
    /// It is held as source text, so a reader reaches the exact body it
    /// translates.
    const MALLOC_4KIB_ZEROED: &str = "\
host host-allocate-zeroed

record allocate-one-page-zeroed
  const bytes 4096
  call block host-allocate-zeroed bytes
  ret block
end
";

    /// The `allocate-one-page-zeroed-in-loop` guest body: an allocation of four
    /// kibibytes.
    ///
    /// Four kibibytes is one page, the point at which a
    /// request is large enough that the allocator may go to the host for it.
    /// It asks `host-allocate-zeroed`, so the allocator owes the block a write
    /// before it answers; paired against the `uninit` body of the same size,
    /// the difference is what zeroing costs.
    ///
    /// The body repeats the request a thousand times, so the measurement
    /// divides out the fixed cost of entering the record and leaves the
    /// per-call cost. It is held as source text, so a reader reaches the
    /// exact body it translates.
    const MALLOC_4KIB_ZEROED_1000X: &str = "\
host host-allocate-zeroed

record allocate-one-page-zeroed-in-loop
  const bytes 4096
  repeat 1000
    call block host-allocate-zeroed bytes
  end
  ret block
end
";

    /// Every source unit the benchmarks and the emission checks translate.
    ///
    /// Each entry names a shape a frontend has to lower, and every entry is
    /// reached by its own name. A position in this slice names nothing: it
    /// carries no record number, no guest export and no ordering any caller
    /// relies on, so an entry added anywhere in it leaves every other entry's
    /// meaning as it stands.
    ///
    /// The shapes carry names of their own, and a guest export name stays the
    /// guest's. What `contrib/polyasm-bench-guest` declares is a workload set
    /// of its own (`copy-8`, `malloc-64-uninit-1000x`, `regex-stage-1`),
    /// which this slice shares no name with. Each entry's `record` names a
    /// record its own `source` defines.
    pub const SCENARIOS: &[Scenario] = &[
        Scenario {
            name: "constant-return",
            record: "constant-return",
            source: "\
record constant-return
  const status 0
  ret status
end
",
        },
        Scenario {
            name: "host-call-zero-immediate",
            record: "host-call-zero-immediate",
            source: "\
host host-op

record host-call-zero-immediate
  const zero 0
  call status host-op zero
  ret status
end
",
        },
        Scenario {
            name: "host-call-nonzero-immediate",
            record: "host-call-nonzero-immediate",
            source: "\
host host-timed-op

record host-call-nonzero-immediate
  const nanoseconds 1
  call status host-timed-op nanoseconds
  ret status
end
",
        },
        Scenario {
            name: "copy-one-word",
            record: "copy-one-word",
            source: "\
record copy-one-word
  copy base 4096 base 0 8
  const status 0
  ret status
end
",
        },
        Scenario {
            name: "copy-one-word-in-loop",
            record: "copy-one-word-in-loop",
            source: "\
record copy-one-word-in-loop
  repeat 1000
    copy base 4096 base 0 8
  end
  const status 0
  ret status
end
",
        },
        Scenario {
            name: "copy-one-cache-line",
            record: "copy-one-cache-line",
            source: "\
record copy-one-cache-line
  copy base 4096 base 0 64
  const status 0
  ret status
end
",
        },
        Scenario {
            name: "copy-one-cache-line-in-loop",
            record: "copy-one-cache-line-in-loop",
            source: "\
record copy-one-cache-line-in-loop
  repeat 1000
    copy base 4096 base 0 64
  end
  const status 0
  ret status
end
",
        },
        Scenario {
            name: "copy-one-page",
            record: "copy-one-page",
            source: "\
record copy-one-page
  copy base 8192 base 0 4096
  const status 0
  ret status
end
",
        },
        Scenario {
            name: "copy-one-page-in-loop",
            record: "copy-one-page-in-loop",
            source: "\
record copy-one-page-in-loop
  repeat 1000
    copy base 8192 base 0 4096
  end
  const status 0
  ret status
end
",
        },
        Scenario {
            name: "allocate-zero-bytes-uninitialized",
            record: "allocate-zero-bytes-uninitialized",
            source: MALLOC_0_UNINIT,
        },
        Scenario {
            name: "allocate-zero-bytes-uninitialized-in-loop",
            record: "allocate-zero-bytes-uninitialized-in-loop",
            source: MALLOC_0_UNINIT_1000X,
        },
        Scenario {
            name: "allocate-zero-bytes-zeroed",
            record: "allocate-zero-bytes-zeroed",
            source: MALLOC_0_ZEROED,
        },
        Scenario {
            name: "allocate-zero-bytes-zeroed-in-loop",
            record: "allocate-zero-bytes-zeroed-in-loop",
            source: MALLOC_0_ZEROED_1000X,
        },
        Scenario {
            name: "allocate-one-word-uninitialized",
            record: "allocate-one-word-uninitialized",
            source: MALLOC_8_UNINIT,
        },
        Scenario {
            name: "allocate-one-word-uninitialized-in-loop",
            record: "allocate-one-word-uninitialized-in-loop",
            source: MALLOC_8_UNINIT_1000X,
        },
        Scenario {
            name: "allocate-one-word-zeroed",
            record: "allocate-one-word-zeroed",
            source: MALLOC_8_ZEROED,
        },
        Scenario {
            name: "allocate-one-word-zeroed-in-loop",
            record: "allocate-one-word-zeroed-in-loop",
            source: MALLOC_8_ZEROED_1000X,
        },
        Scenario {
            name: "allocate-one-cache-line-uninitialized",
            record: "allocate-one-cache-line-uninitialized",
            source: MALLOC_64_UNINIT,
        },
        Scenario {
            name: "allocate-one-cache-line-uninitialized-in-loop",
            record: "allocate-one-cache-line-uninitialized-in-loop",
            source: MALLOC_64_UNINIT_1000X,
        },
        Scenario {
            name: "allocate-one-cache-line-zeroed",
            record: "allocate-one-cache-line-zeroed",
            source: MALLOC_64_ZEROED,
        },
        Scenario {
            name: "allocate-one-cache-line-zeroed-in-loop",
            record: "allocate-one-cache-line-zeroed-in-loop",
            source: MALLOC_64_ZEROED_1000X,
        },
        Scenario {
            name: "allocate-one-page-uninitialized",
            record: "allocate-one-page-uninitialized",
            source: MALLOC_4KIB_UNINIT,
        },
        Scenario {
            name: "allocate-one-page-uninitialized-in-loop",
            record: "allocate-one-page-uninitialized-in-loop",
            source: MALLOC_4KIB_UNINIT_1000X,
        },
        Scenario {
            name: "allocate-one-page-zeroed",
            record: "allocate-one-page-zeroed",
            source: MALLOC_4KIB_ZEROED,
        },
        Scenario {
            name: "allocate-one-page-zeroed-in-loop",
            record: "allocate-one-page-zeroed-in-loop",
            source: MALLOC_4KIB_ZEROED_1000X,
        },
        Scenario {
            name: "host-call-result-returned",
            record: "host-call-result-returned",
            source: "\
host host-producer

record host-call-result-returned
  const pattern 0
  call program host-producer pattern
  ret program
end
",
        },
        Scenario {
            name: "host-call-then-scan",
            record: "host-call-then-scan",
            source: "\
host host-producer

record host-call-then-scan
  const pattern 0
  call program host-producer pattern
  scan hits base 0 4096 112
  ret hits
end
",
        },
        Scenario {
            name: "host-call-handle-returned",
            record: "host-call-handle-returned",
            source: "\
host host-open

record host-call-handle-returned
  const zero 0
  call command host-open zero
  ret command
end
",
        },
        Scenario {
            name: "chained-host-calls",
            record: "chained-host-calls",
            source: "\
host host-consume
host host-open

record chained-host-calls
  const zero 0
  call command host-open zero
  call status host-consume command
  ret status
end
",
        },
        Scenario {
            name: "forwarded-load",
            record: "forwarded-load",
            source: "\
; A store the load beneath it reaches: the load should never be emitted.
record forwarded-load
  const written 42
  store base 0 written
  load read base 0
  ret read
end
",
        },
        Scenario {
            name: "invariant-load",
            record: "invariant-load",
            source: "\
; A read that never changes inside a repeat: it should leave the loop.
record invariant-load
  repeat 1000
    load word base 0
    store base 4096 word
  end
  const status 0
  ret status
end
",
        },
    ];
}
