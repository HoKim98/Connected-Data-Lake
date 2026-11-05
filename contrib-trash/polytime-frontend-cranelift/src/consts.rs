//! Every constant this crate defines.
//!
//! The crate reads Cranelift IR in two spellings, and each keeps its numbers
//! in a module of its own. [`interchange`] names the compiler's relocatable
//! objects and the Pulley spellings the reframe reads; the object format's
//! own numbers are `polyasm`'s. [`polysrc`] fixes how the textual source
//! spells Cranelift IR and the surface syntax its reader takes.

/// The name of the language this frontend accepts.
///
/// `clif`, the name Cranelift gives its own IR: the compiler's objects carry
/// bodies Cranelift compiled, and a textual unit is raised through Cranelift
/// IR, so both spellings this frontend reads are Cranelift IR.
pub(crate) const LANGUAGE: &str = "clif";

/// The interchange language: the compiler's relocatable objects and the
/// Pulley byte stream inside them.
pub(crate) mod interchange {
    /// The pointer width a run of objects is linked at unless the compiler
    /// names another.
    ///
    /// Thirty-two bits, the width of `polyasm32-unknown-unknown`, the tuple
    /// every guest is built for first; the compiler names the width of the
    /// session it publishes from.
    #[cfg(all(feature = "polysrc", not(feature = "hosted")))]
    pub(crate) const WIDTH: ::polyasm_format::syscall::PointerWidth =
        ::polyasm_format::syscall::PointerWidth::Bits32;

    /// The compile side of the interchange: the Cranelift module the Rust
    /// compiler defines one codegen unit into.
    #[cfg(feature = "hosted")]
    pub(crate) mod module {
        /// How many constant offsets stand between a symbol and a load of it.
        ///
        /// `iadd_imm` is the one shape the compiler puts there and it puts at
        /// most one, so the bound only makes the walk end; a longer chain
        /// answers as a non-constant in place of being followed.
        pub(crate) const CONSTANT_ADDRESS_STEPS: u32 = 4;

        /// The namespace `cranelift-module` gives a data object in a user
        /// external name.
        ///
        /// `Module::declare_data_in_func` writes this number and
        /// `DataId::from_name` reads it back, so a symbol carrying any other
        /// namespace names a function and the function table answers for it.
        pub(crate) const DATA_NAMESPACE: u32 = 1;

        /// How many forwarding blocks one branch destination is walked
        /// through.
        ///
        /// A `jump` cycle among empty blocks is a body that stays inside
        /// them, so the walk is bounded in place of running to a fixed point.
        /// The chains the compiler emits are one block long, a MIR arm the
        /// inliner emptied leaving a single `goto`, and the bound only makes
        /// the walk end.
        pub(crate) const FORWARDED_BLOCK_LIMIT: usize = 16;

        /// The namespace a function reference carries in a user external
        /// name.
        pub(crate) const FUNCTION_NAMESPACE: u32 = 0;

        /// The bit of a Cranelift source location that marks a MIR call
        /// site, beside the MIR block number the low bits carry. Cranelift
        /// keeps source locations in 31 bits, so the mark takes bit 30.
        pub(crate) const MIR_CALL_LOCATION: u32 = 0x4000_0000;

        /// The widest atomic access `polyasm-unknown-unknown` publishes, in
        /// bits.
        ///
        /// The target takes `max_atomic_width: Some(64)` from the Wasm base
        /// options, so the helpers spell one, two, four and eight byte
        /// accesses, eight bytes being the widest.
        pub(crate) const MAX_ATOMIC_BITS: u32 = 64;

        /// The callee the compiler names for an eight-byte memory copy.
        pub(crate) const MEMORY_COPY8_INTRINSIC: &str =
            "__rustc_polyasm_memory_copy8";

        /// The callee the compiler names for a sixty-four-byte memory copy.
        pub(crate) const MEMORY_COPY64_INTRINSIC: &str =
            "__rustc_polyasm_memory_copy64";

        /// The namespace a packet range's constant length rides in through
        /// instruction selection.
        pub(crate) const PACKET_RANGE_NAMESPACE: u32 = 2;

        /// The callee the compiler declares for a packet range predicate.
        pub(crate) const PACKET_RANGE_SYMBOL: &str =
            "__polyasm_packet_data_range";

        /// The prefix of every packet access callee the compiler names; an
        /// absolute access carries its displacement after a `.`.
        pub(crate) const PACKET_SYMBOL_PREFIX: &str = "__rustc_polyasm_packet_";

        /// The user trap the compiler writes where MIR states a place is
        /// unreachable.
        pub(crate) const UNREACHABLE_TRAP_CODE: u8 = 1;
    }

    /// The extended Pulley payloads the reframe restates as PolyASM vector
    /// rows.
    pub(crate) mod pulley {
        /// `vband128`.
        pub(crate) const VBAND128: u16 = 166;

        /// `vbitmask8x16`.
        pub(crate) const VBITMASK8X16: u16 = 171;

        /// `vbor128`.
        pub(crate) const VBOR128: u16 = 167;

        /// `veq8x16`.
        pub(crate) const VEQ8X16: u16 = 240;

        /// `vload128_o32`.
        pub(crate) const VLOAD128_O32: u16 = 36;

        /// `vload128_z`.
        pub(crate) const VLOAD128_Z: u16 = 38;

        /// `vmov`.
        pub(crate) const VMOV: u16 = 43;

        /// `vshli8x16`.
        pub(crate) const VSHLI8X16: u16 = 142;

        /// `vshri8x16_s`.
        pub(crate) const VSHRI8X16_S: u16 = 146;

        /// `vshri8x16_u`.
        pub(crate) const VSHRI8X16_U: u16 = 150;

        /// `vshuffle`.
        pub(crate) const VSHUFFLE: u16 = 291;

        /// `vsplatx8`.
        pub(crate) const VSPLATX8: u16 = 154;

        /// `vstore128_le_o32`.
        pub(crate) const VSTORE128_LE_O32: u16 = 37;

        /// `vstore128_le_z`.
        pub(crate) const VSTORE128_LE_Z: u16 = 39;

        /// `vswizzlei8x16`.
        pub(crate) const VSWIZZLEI8X16: u16 = 292;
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
    /// from a store it shows reached it: accesses in one region are
    /// compared against each other, and accesses outside every region are
    /// compared against everything. [`crate::build::flags`] holds the four
    /// spellings this maps onto, and a name outside them ends the
    /// translation there.
    pub(crate) const ALIAS_REGION: &str = "heap";

    /// The local every record's first parameter is bound to.
    ///
    /// A record is entered with one argument, the base of the memory it
    /// addresses, and the reader binds it before it reads a single statement
    /// so that `base` is local zero in every body. That is what lets a source
    /// unit write `load word base 0` with zero declaration forms for
    /// parameters: the one parameter has a spelling every record agrees on.
    pub(crate) const BASE_LOCAL: &str = "base";

    /// Bytes moved by one lowered word copy.
    ///
    /// Eight, because [`WORD`] is `I64` and a copy is lowered as whole-word
    /// loads and stores. A length that is a multiple of this is the length a
    /// copy takes, so the two values agree: changing one alone ends every
    /// copy's translation.
    pub(crate) const COPY_WORD_BYTES: u32 = 8;

    /// The register file width a record is lowered against unless another is
    /// named.
    ///
    /// Thirty-two matches [`REGISTER_LIMIT`], the widest file the PolyASM
    /// record format names, so the default lowering always has the whole
    /// file to allocate from. A caller that wants to see spilling asks for a
    /// narrower file explicitly.
    pub(crate) const DEFAULT_REGISTERS: usize = 32;

    /// The token that closes a record or a repeat.
    ///
    /// One keyword closes both, because the reader tracks which construct it
    /// is inside and the closer carries zero names. Keeping it a shared
    /// spelling is what lets a `repeat` nest in a record with one
    /// vocabulary.
    pub(crate) const END_KEYWORD: &str = "end";

    /// The record ordinal the emitted image is entered at.
    ///
    /// Zero, the first record a unit declares, because the surface syntax
    /// marks zero entries and a unit is a flat sequence of records. A unit
    /// whose entry stands elsewhere names it through the option.
    pub(crate) const ENTRY_RECORD: u32 = 0;

    /// The token that declares a host record a `call` names.
    ///
    /// A host record resolves outside the unit and carries zero bodies, so it
    /// takes a declaration form of its own beside [`RECORD_KEYWORD`]. This is
    /// that form, and it is what makes the set of host calls a unit makes
    /// readable from the head of the source rather than from its call sites.
    pub(crate) const HOST_KEYWORD: &str = "host";

    /// The Cranelift ISA whose mid-end pipeline a raised function is
    /// optimized under.
    ///
    /// This chooses the optimizer and leaves the output to PolyASM: the ISA
    /// decides which legalizations and which cost model the mid-end runs with.
    /// `x86_64` because it is the most exercised of Cranelift's backends and
    /// so the one whose mid-end behaviour is the most predictable; naming
    /// another changes which rewrites fire and therefore what the emitted
    /// PolyASM looks like.
    pub(crate) const ISA: &str = "x86_64";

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
    pub(crate) const MEMORY_BYTES: u64 = 65_536;

    /// Whether a guest access is lowered as one the machine keeps free of
    /// traps.
    ///
    /// True, because an access that faults at times is a barrier: Cranelift
    /// keeps its order and forwards zero loads across it. The flag is a
    /// statement about this lowering, so a build that withholds that
    /// promise turns it off and pays for it in the mid-end.
    pub(crate) const NOTRAP_ACCESSES: bool = true;

    /// The wire offset every operand sequence starts at inside its frame.
    ///
    /// One, because exactly one byte (the opcode tag) precedes the operands in
    /// a frame.
    pub(crate) const OPERAND_OFFSET: u16 = 1;

    /// The Cranelift optimization level the mid-end runs at.
    ///
    /// `speed`, because the mid-end is the whole reason this frontend raises
    /// to Cranelift IR: every property this crate states about what survives
    /// translation is a property of what the mid-end left. The three spellings
    /// Cranelift takes are `none`, `speed` and `speed_and_size`, and
    /// [`crate::build`] hands this to the settings builder.
    pub(crate) const OPT_LEVEL: &str = "speed";

    /// Whether the ISA is asked for a stack probe on entry.
    ///
    /// Off, because what this frontend emits is PolyASM and a PolyASM frame is
    /// taken by a directive whose size the emitter states. A probe touches the
    /// guard pages of a native stack that grows under the machine's feet; a
    /// PolyASM frame has zero guard pages, so the prologue stays the emitter's.
    pub(crate) const PROBESTACK: bool = false;

    /// The alignment every emitted record declares.
    ///
    /// One, the alignment of any byte, because a PolyASM record is entered by
    /// ordinal rather than by a computed address and this frontend's output
    /// reads the same wherever a record's bytes begin. A larger value is a
    /// request passed through to the emitter.
    pub(crate) const RECORD_ALIGNMENT: u32 = 1;

    /// The token that opens a record body.
    ///
    /// The head of the one statement that declares a body, followed by the
    /// name the record answers to. It is spelled apart from [`HOST_KEYWORD`]
    /// because a host record resolves outside the unit and carries zero bodies,
    /// so the reader settles which of the two it holds from the head alone.
    pub(crate) const RECORD_KEYWORD: &str = "record";

    /// The Cranelift external-name namespace every record reference is named
    /// in.
    ///
    /// A `UserExternalName` is a namespace and an index; this frontend puts
    /// every record in namespace zero and uses the index as the record number,
    /// so a reference carries one encoding. Zero because exactly one namespace
    /// is in use.
    pub(crate) const RECORD_NAMESPACE: u32 = 0;

    /// The widest register file a PolyASM record names.
    ///
    /// Thirty-two is the format's own ceiling, set by the width of the
    /// register field in an operand byte. It is what [`DEFAULT_REGISTERS`] is
    /// set to and what a narrower request is checked against, so a record
    /// naming a thirty-third register ends its lowering with an error, ahead
    /// of an operand outside what the format encodes.
    pub(crate) const REGISTER_LIMIT: usize = 32;

    /// What a line has to begin with to be read as a remark.
    ///
    /// A semicolon, which is what Cranelift IR itself marks a comment with, so
    /// a source unit and the CLIF this frontend raises it into are annotated
    /// the same way. It is matched against the trimmed line, so a remark
    /// indents to the depth of the statements around it. The reader drops such
    /// a line whole, which is why this is a prefix of a line and always a
    /// whole line: a statement carrying a trailing remark would make every
    /// operand position depend on where the remark began.
    pub(crate) const REMARK_PREFIX: &str = ";";

    /// The token that opens a repeated block.
    ///
    /// Followed by a trip count, and closed by [`END_KEYWORD`] like a record
    /// is. A repeat is the surface syntax's only construct that carries a body
    /// inside another body, and it is what lets a unit ask for a loop with zero
    /// branch spelled out, so the reader holds a record's shape to what the
    /// source declared.
    pub(crate) const REPEAT_KEYWORD: &str = "repeat";

    /// The register one record answers its result in, and takes its first
    /// argument in.
    ///
    /// Zero, because the PolyASM convention this frontend lowers to passes the
    /// first argument and the result in the same register, and register zero
    /// is the one both ends of a call name with that one fact agreed. The
    /// allocator reads this to keep the answer where a caller looks.
    pub(crate) const RESULT_REGISTER: &str = "0";

    /// How many registers at the top of the file the lowering keeps back.
    ///
    /// Two, and each has a job of its own. The topmost breaks a cycle of edge
    /// moves, because a swap between two registers takes a third; the one
    /// beneath it holds an immediate that a PolyASM spelling wants in a
    /// register. Both are reserved for every record, because the allocator
    /// learns which records need them only while it allocates. Zero is taken
    /// as well, and a record with a cycle then ends its lowering with an error.
    pub(crate) const SCRATCH_REGISTERS: u8 = 2;

    /// The largest repeat count still raised as straight-line IR.
    ///
    /// Eight. Below it a repeat is unrolled and the record's length follows
    /// its trip count; at it and above, the repeat is raised as a loop and the
    /// record's length stays the same whatever the count: a thousand-iteration
    /// repeat and a million-iteration one emit the same instructions.
    pub(crate) const UNROLL_LIMIT: u64 = 8;

    /// Whether Cranelift's own IR checks run over the raised function.
    ///
    /// Off, because they check the IR this frontend has just built and leave
    /// the PolyASM it emits alone: what they catch is a malformed
    /// `cranelift-frontend` construction, a defect of this crate and a
    /// property of zero guests. A build chasing one turns them on.
    pub(crate) const IR_CHECKS: bool = false;

    /// The Cranelift type every local carries.
    ///
    /// `I64`, uniformly, because a PolyASM register is sixty-four bits wide
    /// and this frontend gives every local a register's worth. One type for
    /// every local is what lets `cranelift-frontend` build the SSA form with
    /// every width decided here, and it keeps every local out of the frame.
    pub(crate) const WORD: types::Type = types::I64;

    /// How many source records the emitted container holds.
    ///
    /// Zero: a textual unit lowers into executable records alone, so the
    /// container's source table stays empty.
    pub(crate) const NO_SOURCES: u32 = 0;
}

/// The target half: how PolyASM IR is carried on through Cranelift into a
/// target's code, and the terms that code shares with the host process that
/// loads it.
///
/// The host terms are the guest library's: the symbols a library imports,
/// the entries it publishes and the statuses those entries answer are the
/// ones the host machine defines, so every library one image becomes opens in
/// the same process the same way.
#[cfg(feature = "polysrc")]
pub(crate) mod target {
    /// The Cranelift optimization level target code is compiled at.
    ///
    /// `speed`, because a frontend carries PolyASM IR to a target in order to
    /// run there, and the run is what the level is chosen for.
    pub(crate) const OPT_LEVEL: &str = "speed";

    /// The ISA flags target code is compiled with beyond Cranelift's own
    /// defaults, each `name=value`.
    ///
    /// The x86-64 baseline every host this tree runs on carries: the
    /// rounding, population count and byte shuffles a lowering spells
    /// inline in place of a call.
    pub(crate) const ISA_FLAGS: &[&str] = &[
        "has_sse3=true",
        "has_ssse3=true",
        "has_sse41=true",
        "has_sse42=true",
        "has_popcnt=true",
    ];

    /// The shared Cranelift settings every target is compiled under, each a
    /// name and its value.
    ///
    /// Position-independent code with general-dynamic thread locals, because
    /// the code is linked into a shared library that a host process opens;
    /// the library carries zero unwind tables and zero stack probes, so
    /// Cranelift is asked for zero of both. A record answering more registers
    /// than the return registers hold answers the rest through a return area,
    /// and every loop header, and every function holding one, starts on a
    /// 32-byte boundary, so a loop's code stands in the same instruction
    /// windows wherever the linker places it.
    pub(crate) const SHARED_FLAGS: &[(&str, &str)] = &[
        ("is_pic", "true"),
        ("tls_model", "elf_gd"),
        ("unwind_info", "false"),
        ("enable_probestack", "false"),
        ("enable_multi_ret_implicit_sret", "true"),
        ("log2_loop_alignment", "5"),
    ];

    /// The host entry every elementary row is answered by: the prefix, then
    /// the registry name of the row.
    pub(crate) const ELEMENTARY_SYMBOL_PREFIX: &str =
        "wasm-direct::runtime::polytime::elementary::";

    /// The host entry a dedicated `EpipeRunHost` instruction calls, with the
    /// C ABI `fn(*mut Return, *const u8, u64) -> WorkId`.
    ///
    /// The symbol names the official eDMA builtin
    /// `wasm-direct::interface::e-pipe::run-host-raw` that `wasm-direct-core`
    /// declares in `src/builtins/epipe.rs`.
    pub(crate) const EPIPE_RUN_HOST_SYMBOL: &str =
        "wasm-direct::interface::e-pipe::run-host-raw";

    /// What every host operation target code enters is named under.
    ///
    /// The registered numeric identity of the operation follows the prefix,
    /// and the entry has the C ABI `fn(*mut [u64], *mut u8) -> u64`: the
    /// argument words in, the answer in the first word, and the base of guest
    /// linear memory beside them.
    pub(crate) const HOST_CALL_SYMBOL_PREFIX: &str =
        "wasm-direct::runtime::polytime::host-call::";

    /// The thread-local word target code reads its linear memory base from.
    ///
    /// The host defines it and the library imports it, so a library opens
    /// only in a process that publishes the base.
    pub(crate) const LINEAR_MEMORY_BASE_SYMBOL: &str =
        "wasm-direct::runtime::polytime::linear-memory-base";

    /// What every operator host entry is named under: the prefix, then the
    /// registry name of the row it answers.
    ///
    /// The entry has the C ABI `fn(descriptor: u64, memory: u64) -> u64`.
    pub(crate) const OPERATOR_SYMBOL_PREFIX: &str =
        "wasm-direct::runtime::polytime::operator::";

    /// The host entry a dedicated `RuntimeWorkAbort` instruction calls, with
    /// the C ABI `fn(WorkId)`.
    pub(crate) const RUNTIME_WORK_ABORT_SYMBOL: &str =
        "wasm-direct::runtime::abort";

    /// The host entry a dedicated `RuntimeWorkRead` instruction calls, with
    /// the C ABI `fn() -> WorkId`.
    pub(crate) const RUNTIME_WORK_READ_SYMBOL: &str =
        "wasm-direct::runtime::current::id";

    /// The host entry a dedicated `RuntimeWorkWakeCurrent` instruction calls,
    /// with the C ABI `fn()`.
    pub(crate) const RUNTIME_WORK_WAKE_CURRENT_SYMBOL: &str =
        "wasm-direct::runtime::current::wake";

    /// The host entry a dedicated `RuntimeWorkWake` instruction calls, with
    /// the C ABI `fn(WorkId)`.
    pub(crate) const RUNTIME_WORK_WAKE_SYMBOL: &str =
        "wasm-direct::runtime::wake";

    /// The library entry the host's heap allocation enters, with the C ABI
    /// `fn(*mut [u64; 3]) -> u32`.
    pub(crate) const HEAP_ALLOC_ENTRY: &str = "polytime_heap_alloc";

    /// The library entry the host's heap release enters, with the C ABI
    /// `fn(*mut [u64; 3]) -> u32`.
    pub(crate) const HEAP_DEALLOC_ENTRY: &str = "polytime_heap_dealloc";

    /// The C library's byte copy, which a counted copy enters.
    pub(crate) const MEMORY_COPY_SYMBOL: &str = "memcpy";

    /// The C library's overlapping byte copy, which a counted move enters.
    pub(crate) const MEMORY_MOVE_SYMBOL: &str = "memmove";

    /// The C library's byte fill, which a counted fill enters.
    pub(crate) const MEMORY_SET_SYMBOL: &str = "memset";

    /// The C library's byte comparison, which a counted comparison enters.
    pub(crate) const MEMORY_COMPARE_SYMBOL: &str = "memcmp";

    /// What every record of an image is named in the object it becomes: the
    /// prefix, then the record's own number.
    pub(crate) const RECORD_SYMBOL_PREFIX: &str = "polytime.cranelift.record.";

    /// The local function an indirect call enters, which answers the record
    /// a program counter names.
    pub(crate) const DISPATCH_SYMBOL: &str = "polytime.cranelift.dispatch";

    /// What the published manifest of each work is named under: the prefix,
    /// then the work's ordinal.
    pub(crate) const MANIFEST_SYMBOL_PREFIX: &str = ".guest.work.manifest.";

    /// The slot of an access row that names the value crossing memory.
    pub(crate) const VALUE_SLOT: usize = 0;

    /// The slot of an access row that names the base of the address.
    pub(crate) const ADDRESS_SLOT: usize = 1;

    /// The status a record answers where it returned.
    pub(crate) const STATUS_RETURNED: u32 = 0;

    /// Where the host operation's index stands in one Pulley
    /// `call_indirect_host` instruction: past its opcode byte and its
    /// two-byte extended opcode.
    pub(crate) const HOST_CALL_IMMEDIATE: usize = 3;

    /// The namespace Cranelift's module trait names every declared function
    /// under, which a Pulley relocation names its callee in.
    pub(crate) const PULLEY_FUNCTION_NAMESPACE: u32 = 0;

    /// The status a record answers where it stopped.
    pub(crate) const STATUS_TRAPPED: u32 = 1;

    /// What a start or poll entry answers where its record stopped.
    pub(crate) const POLL_STOPPED: i64 = 2;

    /// How many integer registers the file holds.
    pub(crate) const INTEGER_REGISTERS: u8 = 32;

    /// How many floating registers the file holds.
    pub(crate) const FLOAT_REGISTERS: u8 = 32;

    /// How many bytes one register of the file occupies.
    pub(crate) const REGISTER_BYTES: i32 = 8;

    /// Where the floating registers begin in the file, in bytes.
    ///
    /// Right past the integer registers, which fill the file's head.
    pub(crate) const FLOAT_FILE_OFFSET: i32 = 256;

    /// How many vector registers the file holds.
    pub(crate) const VECTOR_REGISTERS: u8 = 32;

    /// How many bytes one vector register of the file occupies.
    pub(crate) const VECTOR_BYTES: i32 = 16;

    /// Where the vector registers begin in the file, in bytes.
    ///
    /// Right past the floating registers, on a sixteen-byte boundary.
    pub(crate) const VECTOR_FILE_OFFSET: i32 = 512;

    /// How many byte lanes one shuffle mask names: the sixteen of its first
    /// source, then the sixteen of its second.
    pub(crate) const SHUFFLE_LANES: u8 = 32;

    /// How many bytes the whole register file occupies.
    pub(crate) const FILE_BYTES: u32 = 1024;

    /// The alignment of the register file and of every argument array, as
    /// a power of two.
    ///
    /// Sixteen bytes, the width of one vector register.
    pub(crate) const FILE_ALIGNMENT_SHIFT: u8 = 4;

    /// The widest argument or answer list any registered host call names.
    ///
    /// Read from the closed syscall table rather than named again here, so a
    /// call the table grows a longer signature for is still served by a fixed
    /// array.
    pub(crate) const HOST_CALL_WIDTH: usize = {
        let mut widest = 0;
        let mut index = 0;
        while index < ::polyasm_format::syscall::DESCRIPTORS.len() {
            let descriptor = ::polyasm_format::syscall::DESCRIPTORS[index];
            if descriptor.params().len() > widest {
                widest = descriptor.params().len();
            }
            if descriptor.returns().len() > widest {
                widest = descriptor.returns().len();
            }
            index += 1;
        }
        widest
    };

    /// How many bytes the area an indirect call hands the dispatch its
    /// registers in occupies: one word for each of the sixty-four register
    /// bits of the flow, the integer registers first.
    pub(crate) const DISPATCH_AREA_BYTES: u32 = 512;

    /// The fewest bits the dispatch's table of buckets takes.
    pub(crate) const DISPATCH_FIRST_BITS: u32 = 2;

    /// The first multiplier the dispatch folds its counters with: the odd
    /// number nearest `2^32` divided by the golden ratio.
    pub(crate) const DISPATCH_MULTIPLIER: u32 = 0x9e37_79b1;

    /// The step from one multiplier the dispatch weighs to the next.
    pub(crate) const DISPATCH_STEP: u32 = 0x7f4a_7c16;

    /// How many multipliers the dispatch weighs.
    pub(crate) const DISPATCH_TRIES: u32 = 16;

    pub(crate) mod flow {
        /// 게스트 스택 포인터 레지스터 번호
        /// ([`polyasm_format::executable::STACK_POINTER`]).
        pub(crate) const STACK_REGISTER: u8 =
            ::polyasm_format::executable::STACK_POINTER.number();

        /// 호출 너머로 보존되는 레지스터: 프레임 저장 뱅크
        /// ([`polyasm_format::saved`]), 곧 x16..x29 와 x31.
        ///
        /// 호출된 쪽이 이 레지스터의 들어온 값을 읽는 일은 스택에 저장했다가
        /// 돌아가기 전에 되돌려 놓는 일뿐이다. SSA 모델에서는 호출자의
        /// 값이 호출자 쪽에 그대로 남으므로, 이 레지스터는 인자 집합
        /// 밖에 두고 호출된 쪽에서 0 으로 시작한다.
        pub(crate) const PRESERVED_MASK: u64 = {
            let mut mask = 0_u64;
            let mut bit = 0_u32;
            while bit < u32::BITS {
                if let Some(register) = ::polyasm_format::saved::named(bit) {
                    mask |= 1_u64 << register.number();
                }
                bit += 1;
            }
            mask
        };

        /// 호출이 바꾸는 레지스터: 보존 뱅크와 스택 포인터를 뺀 정수 레지스터
        /// 전부 (x0..x15) 와 실수 레지스터 전부 (f0..f31).
        ///
        /// 보존 뱅크는 ABI 가 호출 너머로 지키므로 호출자의 SSA 값이 그대로
        /// 남는다.
        pub(crate) const ANSWER_MASK: u64 = {
            let integer = u64::MAX
                >> (::wasm_direct_core::primitive::ShortPrimitive::to_usize(
                    u64::BITS,
                ) - ::polyasm_format::executable::INTEGER_REGISTERS);
            let float = u64::MAX
                >> (::wasm_direct_core::primitive::ShortPrimitive::to_usize(
                    u64::BITS,
                ) - ::polyasm_format::executable::FLOATING_REGISTERS);
            (integer & !PRESERVED_MASK & !(1_u64 << STACK_REGISTER))
                | (float << 32)
        };
    }
}
