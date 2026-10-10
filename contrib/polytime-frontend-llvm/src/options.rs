//! Every tuning choice this frontend makes, named once.
//!
//! The lowering reads zero literals for anything a caller reasonably wants to
//! move: the pipeline it runs, the register file it allocates out of, the
//! frame it lays out and the instruction pitch it encodes at are all named
//! here, each with a long flag, an environment variable and a default. Both
//! groups are fields of [`crate::LlvmFrontend`], flattened into its own
//! `clap` derive.

use ::std::path::PathBuf;

use ::clap::{ArgAction, Args};

/// What the LLVM frontend is allowed to decide for itself while it lowers a
/// module into PolyASM.
#[derive(Clone, Debug, Args)]
#[group(id = "polytime-frontend-llvm")]
pub(crate) struct LlvmFrontendOptions {
    /// LLVM pipeline level the module is optimized at before selection.
    #[arg(
        id = "llvm-opt-level",
        long = "llvm-opt-level",
        env = "POLYTIME_LLVM_OPT_LEVEL",
        default_value_t = crate::consts::OPTIMIZATION_LEVEL
    )]
    pub(crate) opt_level: u8,

    /// Whether the LLVM pipeline is allowed to unroll a loop.
    #[arg(
        id = "llvm-loop-unrolling",
        long = "llvm-loop-unrolling",
        env = "POLYTIME_LLVM_LOOP_UNROLLING",
        action = ArgAction::Set,
        default_value_t = crate::consts::LOOP_UNROLLING
    )]
    pub(crate) loop_unrolling: bool,

    /// Whether the LLVM pipeline is allowed to vectorize a loop.
    ///
    /// The selection below is scalar, so a vectorized loop is a loop this
    /// frontend has to stop. It is off, and named.
    #[arg(
        id = "llvm-loop-vectorization",
        long = "llvm-loop-vectorization",
        env = "POLYTIME_LLVM_LOOP_VECTORIZATION",
        action = ArgAction::Set,
        default_value_t = crate::consts::LOOP_VECTORIZATION
    )]
    pub(crate) loop_vectorization: bool,

    /// Whether the LLVM pipeline is allowed to vectorize straight-line code.
    #[arg(
        id = "llvm-slp-vectorization",
        long = "llvm-slp-vectorization",
        env = "POLYTIME_LLVM_SLP_VECTORIZATION",
        action = ArgAction::Set,
        default_value_t = crate::consts::SLP_VECTORIZATION
    )]
    pub(crate) slp_vectorization: bool,

    /// Whether the LLVM pipeline is allowed to interleave a loop.
    #[arg(
        id = "llvm-loop-interleaving",
        long = "llvm-loop-interleaving",
        env = "POLYTIME_LLVM_LOOP_INTERLEAVING",
        action = ArgAction::Set,
        default_value_t = crate::consts::LOOP_INTERLEAVING
    )]
    pub(crate) loop_interleaving: bool,

    /// Whether two identical bodies are merged into one record.
    #[arg(
        id = "llvm-merge-functions",
        long = "llvm-merge-functions",
        env = "POLYTIME_LLVM_MERGE_FUNCTIONS",
        action = ArgAction::Set,
        default_value_t = crate::consts::MERGE_FUNCTIONS
    )]
    pub(crate) merge_functions: bool,

    /// Whether LLVM checks the module after every pass.
    #[arg(
        id = "llvm-checked-passes",
        long = "llvm-checked-passes",
        env = "POLYTIME_LLVM_CHECKED_PASSES",
        action = ArgAction::Set,
        default_value_t = crate::consts::CHECKED_PASSES
    )]
    pub(crate) checked_passes: bool,

    /// Where the optimized module's bitcode is written before it is lowered,
    /// absent where it stays in memory alone.
    ///
    /// The module the lowering reads is the one LLVM's pipeline answered, and
    /// that pipeline rewrites what the compiler handed over, so a stop that
    /// names a step names a step of this module; the bitcode written here is
    /// the module to read it in.
    #[arg(
        id = "llvm-optimized-bitcode",
        long = "llvm-optimized-bitcode",
        env = "POLYTIME_LLVM_OPTIMIZED_BITCODE"
    )]
    pub(crate) optimized_bitcode: Option<String>,

    /// Memory-dependency queries one loop-invariant promotion spends.
    #[arg(
        id = "llvm-licm-promotion-cap",
        long = "llvm-licm-promotion-cap",
        env = "POLYTIME_LLVM_LICM_PROMOTION_CAP",
        default_value_t = crate::consts::LICM_PROMOTION_CAP
    )]
    pub(crate) licm_promotion_cap: u32,

    /// Memory-dependency queries one loop-invariant hoist spends.
    #[arg(
        id = "llvm-licm-opt-cap",
        long = "llvm-licm-opt-cap",
        env = "POLYTIME_LLVM_LICM_OPT_CAP",
        default_value_t = crate::consts::LICM_OPT_CAP
    )]
    pub(crate) licm_opt_cap: u32,

    /// Guest registers this lowering allocates out of.
    ///
    /// The default is the register file PolyASM declares, so a narrower one
    /// is a deliberate experiment, with zero assumptions left in the code.
    #[arg(
        id = "llvm-registers",
        long = "llvm-registers",
        env = "POLYTIME_LLVM_REGISTERS",
        default_value_t = crate::consts::REGISTER_LIMIT
    )]
    pub(crate) registers: u8,

    /// Leading registers reserved to carry call arguments and results.
    ///
    /// The default is the count the portable ABI passes integers in. A smaller
    /// one leaves every call as costly as before and rules out every call with
    /// more arguments than that, which is most of a real Rust program once a
    /// pair is spread across two registers.
    #[arg(
        id = "llvm-argument-registers",
        long = "llvm-argument-registers",
        env = "POLYTIME_LLVM_ARGUMENT_REGISTERS",
        default_value_t = crate::consts::ARGUMENT_REGISTERS
    )]
    pub(crate) argument_registers: u8,

    /// Registers held back from the plan for one instruction's own working
    /// values.
    ///
    /// The plan hands a register to everything that outlives the block that
    /// made it. What is left over is what an address computation, a reloaded
    /// spill and a parallel move have to share, so it is named rather than
    /// discovered when the file runs out.
    #[arg(
        id = "llvm-scratch-registers",
        long = "llvm-scratch-registers",
        env = "POLYTIME_LLVM_SCRATCH_REGISTERS",
        default_value_t = crate::consts::SCRATCH_REGISTERS
    )]
    pub(crate) scratch_registers: u8,

    /// Whether a narrowed attempt gives the frame what a register holds for
    /// good.
    ///
    /// A value a turn of a loop carries through and a parameter above the
    /// window of the file are both seats eviction leaves in place, so
    /// narrowing the plan around them keeps every seat as it stands and the
    /// body stops at the same place on every rung. With this on, the
    /// second attempt and every attempt after it gives those values frame
    /// slots at their definition instead. Turning it off is how the cost
    /// of that is read, since a load per reading is what it buys the body
    /// with.
    #[arg(
        id = "llvm-narrowed-frames",
        long = "llvm-narrowed-frames",
        env = "POLYTIME_LLVM_NARROWED_FRAMES",
        action = ArgAction::Set,
        default_value_t = crate::consts::NARROWED_FRAMES
    )]
    pub(crate) narrowed_frames: bool,

    /// Whether the plan seats a value below the bank where every call leaves
    /// it untouched.
    ///
    /// The plan's seat count is capped at the bank in every body that calls
    /// anything, and the cap is what the three hottest bodies of the standing
    /// guest stand at. A value read across zero calls and carried around zero
    /// turns stays intact through every call, so the cap concerns the other
    /// values. Turning this off is how what the cap costs is read.
    #[arg(
        id = "llvm-spared-seats",
        long = "llvm-spared-seats",
        env = "POLYTIME_LLVM_SPARED_SEATS",
        action = ArgAction::Set,
        default_value_t = crate::consts::SPARED_SEATS
    )]
    pub(crate) spared_seats: bool,

    /// Registers one body spends holding constants it uses more than once.
    ///
    /// A constant is immutable, so a register holding one is live everywhere
    /// and stays loaded. Materializing it at every use instead is what makes
    /// an unrolled loop cost far more than the work in it.
    #[arg(
        id = "llvm-constant-registers",
        long = "llvm-constant-registers",
        env = "POLYTIME_LLVM_CONSTANT_REGISTERS",
        default_value_t = crate::consts::CONSTANT_REGISTERS
    )]
    pub(crate) constant_registers: u8,

    /// Whether a constant operand is folded into the instruction reading it.
    #[arg(
        id = "llvm-fold-immediates",
        long = "llvm-fold-immediates",
        env = "POLYTIME_LLVM_FOLD_IMMEDIATES",
        action = ArgAction::Set,
        default_value_t = crate::consts::FOLD_IMMEDIATES
    )]
    pub(crate) fold_immediates: bool,

    /// Whether a constant address computation is folded into the accesses
    /// that read it.
    ///
    /// A GEP with constant indices alone is one addition of a constant to a
    /// pointer, and every access carries a signed displacement of its own
    /// which this frontend filled with nought. With this on the accesses spell
    /// the constant and the addition stays unemitted. Turning it off is how
    /// what the row cost is read.
    #[arg(
        id = "llvm-fold-addresses",
        long = "llvm-fold-addresses",
        env = "POLYTIME_LLVM_FOLD_ADDRESSES",
        action = ArgAction::Set,
        default_value_t = crate::consts::FOLD_ADDRESSES
    )]
    pub(crate) fold_addresses: bool,

    /// Whether a frame slot read back by the very next row is read out of the
    /// register that row would load it into.
    ///
    /// A value with zero seats is written to its slot at its definition and
    /// loaded back at every reading, and the reading that stands immediately
    /// below the writing loads a slot the register beside it still holds. The
    /// load is emitted for the one reason that this frontend keeps its
    /// values in memory. Turning this off is how what that row costs is read.
    #[arg(
        id = "llvm-resident-reloads",
        long = "llvm-resident-reloads",
        env = "POLYTIME_LLVM_RESIDENT_RELOADS",
        action = ArgAction::Set,
        default_value_t = crate::consts::RESIDENT_RELOADS
    )]
    pub(crate) resident_reloads: bool,

    /// Whether a frame slot standing in a register is read out of it for as
    /// long as every step leaves that register unwritten.
    ///
    /// The same reading as `--llvm-resident-reloads` with the row count taken
    /// out of it, so a slot read again further down the block is answered out
    /// of the register it is still standing in. Turning it on leaves the
    /// narrow rule behind, and that is how the two are measured against each
    /// other from one source.
    ///
    /// **It stands on.** The third writer that faulted `regex-stage-1` on the
    /// two stopped arms was the reading answering a register the file had
    /// already given up — a phi's edge store writes a live value's own
    /// register into the phi's slot — and
    /// [`crate::consts::RESIDENT_WINDOW`] says what parts that from the
    /// register a flush withheld. Turning it off leaves the narrow rule,
    /// which is how the two are measured against each other
    /// from one source.
    #[arg(
        id = "llvm-resident-window",
        long = "llvm-resident-window",
        env = "POLYTIME_LLVM_RESIDENT_WINDOW",
        action = ArgAction::Set,
        default_value_t = crate::consts::RESIDENT_WINDOW
    )]
    pub(crate) resident_window: bool,

    /// Whether the register a reading stands on is held out of the file until
    /// the reading is dropped.
    ///
    /// The half of the widened reading that changes what the allocator does.
    /// Turning it off leaves the widened rule asking every question it asks
    /// and forwarding only where the file kept the register free of its own
    /// accord, which is how an arm that faults is told apart from an arm that
    /// holds wrongly.
    ///
    /// **It stands off.** With it off the guest goes 1,320,386 steps to
    /// 1,319,710, with it on to 1,313,475, and the holding arm is the arm
    /// that holds wrongly: [`crate::consts::RESIDENT_HOLD`] names the guests
    /// it faults.
    #[arg(
        id = "llvm-resident-hold",
        long = "llvm-resident-hold",
        env = "POLYTIME_LLVM_RESIDENT_HOLD",
        action = ArgAction::Set,
        default_value_t = crate::consts::RESIDENT_HOLD
    )]
    pub(crate) resident_hold: bool,

    /// Whether a counter's step is folded into the branch that reads it.
    ///
    /// One row where an addition, a comparison and a branch were three. It is
    /// also the one place where the sum holds zero registers of its own until
    /// the branch runs, so turning it off is how a lowering is asked
    /// whether the fold is what moved an answer.
    #[arg(
        id = "llvm-fuse-counted-branches",
        long = "llvm-fuse-counted-branches",
        env = "POLYTIME_LLVM_FUSE_COUNTED_BRANCHES",
        action = ArgAction::Set,
        default_value_t = crate::consts::FUSE_COUNTED_BRANCHES
    )]
    pub(crate) fuse_counted_branches: bool,

    /// Whether a body outside this selection's spellings becomes a trapping
    /// record.
    ///
    /// One instruction lacking a spelling otherwise stops the whole image,
    /// however far from the guest's actual work that instruction sits. A
    /// trapping stub keeps the image buildable and keeps the stop where it
    /// belongs (at the body, when something enters it) rather than at the
    /// link. It stands on by default, and every stubbed record is counted and
    /// named through the tracing facade, so a count above zero is read where
    /// the image is built.
    #[arg(
        id = "llvm-stub-unlowerable",
        long = "llvm-stub-unlowerable",
        env = "POLYTIME_LLVM_STUB_UNLOWERABLE",
        action = ArgAction::Set,
        default_value_t = crate::consts::STUB_UNLOWERABLE
    )]
    pub(crate) stub_unlowerable: bool,

    /// Most frame slots one body keeps for values evicted while it is
    /// selected.
    ///
    /// The plan decides up front what lives in a register, and selection
    /// still needs working registers beyond the plan. When it runs out,
    /// something holding one is written to a slot and read back at its
    /// following use, so running out of registers stands short of a stop. A
    /// body reserves one slot per value it defines, which is the most it ever
    /// evicts; this is the ceiling on that, so a pathological body stops
    /// rather than taking an enormous frame.
    #[arg(
        id = "llvm-spill-slots",
        long = "llvm-spill-slots",
        env = "POLYTIME_LLVM_SPILL_SLOTS",
        default_value_t = crate::consts::SPILL_SLOTS
    )]
    pub(crate) spill_slots: u32,

    /// Byte alignment every frame slot is rounded up to.
    #[arg(
        id = "llvm-frame-align",
        long = "llvm-frame-align",
        env = "POLYTIME_LLVM_FRAME_ALIGN",
        default_value_t = crate::consts::FRAME_ALIGNMENT
    )]
    pub(crate) frame_align: u32,

    /// Align read-only globals at least this large to this byte boundary.
    ///
    /// Zero disables the additional alignment. LLVM's explicit alignment
    /// and the ordinary data alignment remain lower bounds.
    #[arg(
        id = "llvm-readonly-page-align",
        long = "llvm-readonly-page-align",
        env = "POLYTIME_LLVM_READONLY_PAGE_ALIGN",
        default_value_t = crate::consts::READONLY_PAGE_ALIGNMENT
    )]
    pub(crate) readonly_page_align: u32,

    /// Byte alignment every emitted record is given.
    #[arg(
        id = "llvm-record-align",
        long = "llvm-record-align",
        env = "POLYTIME_LLVM_RECORD_ALIGN",
        default_value_t = crate::consts::RECORD_ALIGNMENT
    )]
    pub(crate) record_align: u32,

    /// Virtual bytes between one instruction's start and its operands.
    ///
    /// PolyASM frames an instruction independently and lets the producer say
    /// how wide the opcode is; this is that width, and every `advance` this
    /// frontend writes is this plus the operand length.
    #[arg(
        id = "llvm-operand-offset",
        long = "llvm-operand-offset",
        env = "POLYTIME_LLVM_OPERAND_OFFSET",
        default_value_t = crate::consts::OPERAND_OFFSET
    )]
    pub(crate) operand_offset: u16,

    /// Target triple the module is optimized for.
    #[arg(
        id = "llvm-triple",
        long = "llvm-triple",
        env = "POLYTIME_LLVM_TRIPLE",
        default_value = crate::consts::TARGET_TRIPLE
    )]
    pub(crate) triple: String,

    /// Target CPU the module is optimized for.
    #[arg(
        id = "llvm-cpu",
        long = "llvm-cpu",
        env = "POLYTIME_LLVM_CPU",
        default_value = crate::consts::TARGET_CPU
    )]
    pub(crate) cpu: String,

    /// Target features the module is optimized for.
    #[arg(
        id = "llvm-features",
        long = "llvm-features",
        env = "POLYTIME_LLVM_FEATURES",
        default_value = crate::consts::TARGET_FEATURES
    )]
    pub(crate) features: String,

    /// Guest memory bytes the emitted container declares.
    #[arg(
        id = "llvm-memory-bytes",
        long = "llvm-memory-bytes",
        env = "POLYTIME_LLVM_MEMORY_BYTES",
        default_value_t = crate::consts::MEMORY_BYTES
    )]
    pub(crate) memory_bytes: u64,

    /// Symbol prefix the module's generated lifecycle records carry.
    ///
    /// A frontend translates source into bytecode; which prefix an embedder
    /// puts its exports under is that embedder's convention, outside the
    /// bytecode format. It is named here so a different embedder is a flag,
    /// with zero forks behind it.
    #[arg(
        id = "llvm-guest-prefix",
        long = "llvm-guest-prefix",
        env = "POLYTIME_LLVM_GUEST_PREFIX",
        default_value = crate::consts::GUEST_PREFIX
    )]
    pub(crate) guest_prefix: String,

    /// Symbol the guest heap is allocated through.
    #[arg(
        id = "llvm-heap-alloc",
        long = "llvm-heap-alloc",
        env = "POLYTIME_LLVM_HEAP_ALLOC",
        default_value = crate::consts::HEAP_ALLOC
    )]
    pub(crate) heap_alloc: String,

    /// Symbol the guest heap is released through.
    #[arg(
        id = "llvm-heap-dealloc",
        long = "llvm-heap-dealloc",
        env = "POLYTIME_LLVM_HEAP_DEALLOC",
        default_value = crate::consts::HEAP_DEALLOC
    )]
    pub(crate) heap_dealloc: String,

    /// Import module a host operation names when it names zero others.
    ///
    /// This is the WebAssembly import convention the module is compiled
    /// under, which is the producer's choice rather than the format's.
    #[arg(
        id = "llvm-host-module",
        long = "llvm-host-module",
        env = "POLYTIME_LLVM_HOST_MODULE",
        default_value = crate::consts::DEFAULT_HOST_MODULE
    )]
    pub(crate) host_module: String,

    /// Name of the body the emitted image is entered through.
    ///
    /// An image whose entry names zero records is emitted with zero entries,
    /// which is what a library of records is.
    #[arg(
        id = "llvm-entry",
        long = "llvm-entry",
        env = "POLYTIME_LLVM_ENTRY",
        default_value = crate::consts::TARGET_ENTRY
    )]
    pub(crate) entry: String,
}

impl Default for LlvmFrontendOptions {
    /// Answers the compiled-in tuning every flag defaults to.
    ///
    /// A runner's command line fills the deployed tuning through its own
    /// `clap` struct, which flattens this one, and hands it down.
    #[inline]
    fn default() -> Self {
        Self {
            argument_registers: crate::consts::ARGUMENT_REGISTERS,
            constant_registers: crate::consts::CONSTANT_REGISTERS,
            cpu: String::from(crate::consts::TARGET_CPU),
            entry: String::from(crate::consts::TARGET_ENTRY),
            features: String::from(crate::consts::TARGET_FEATURES),
            fold_addresses: crate::consts::FOLD_ADDRESSES,
            fold_immediates: crate::consts::FOLD_IMMEDIATES,
            frame_align: crate::consts::FRAME_ALIGNMENT,
            fuse_counted_branches: crate::consts::FUSE_COUNTED_BRANCHES,
            guest_prefix: String::from(crate::consts::GUEST_PREFIX),
            heap_alloc: String::from(crate::consts::HEAP_ALLOC),
            heap_dealloc: String::from(crate::consts::HEAP_DEALLOC),
            host_module: String::from(crate::consts::DEFAULT_HOST_MODULE),
            licm_opt_cap: crate::consts::LICM_OPT_CAP,
            licm_promotion_cap: crate::consts::LICM_PROMOTION_CAP,
            loop_interleaving: crate::consts::LOOP_INTERLEAVING,
            loop_unrolling: crate::consts::LOOP_UNROLLING,
            loop_vectorization: crate::consts::LOOP_VECTORIZATION,
            memory_bytes: crate::consts::MEMORY_BYTES,
            merge_functions: crate::consts::MERGE_FUNCTIONS,
            narrowed_frames: crate::consts::NARROWED_FRAMES,
            operand_offset: crate::consts::OPERAND_OFFSET,
            opt_level: crate::consts::OPTIMIZATION_LEVEL,
            readonly_page_align: crate::consts::READONLY_PAGE_ALIGNMENT,
            record_align: crate::consts::RECORD_ALIGNMENT,
            registers: crate::consts::REGISTER_LIMIT,
            resident_hold: crate::consts::RESIDENT_HOLD,
            resident_reloads: crate::consts::RESIDENT_RELOADS,
            resident_window: crate::consts::RESIDENT_WINDOW,
            scratch_registers: crate::consts::SCRATCH_REGISTERS,
            slp_vectorization: crate::consts::SLP_VECTORIZATION,
            spared_seats: crate::consts::SPARED_SEATS,
            spill_slots: crate::consts::SPILL_SLOTS,
            stub_unlowerable: crate::consts::STUB_UNLOWERABLE,
            triple: String::from(crate::consts::TARGET_TRIPLE),
            checked_passes: crate::consts::CHECKED_PASSES,
            optimized_bitcode: None,
        }
    }
}

impl LlvmFrontendOptions {
    /// Answers the pipeline string the module is run through.
    #[inline]
    pub(crate) fn pipeline(&self) -> String {
        format!("default<O{}>", self.opt_level.min(3))
    }

    /// Answers the first register general allocation takes.
    #[inline]
    pub(crate) const fn first_allocatable(&self) -> u8 {
        self.argument_registers
    }
}

/// What the LLVM frontend decides while it translates PolyASM into target
/// code: the last arrow of `source -> PolyASM -> target`.
#[derive(Clone, Debug, Args)]
#[group(id = "polytime-frontend-llvm-target")]
pub(crate) struct TargetOptions {
    /// Target triple PolyASM is translated into, absent where the translation
    /// ends at PolyASM.
    #[arg(
        id = "llvm-target",
        long = "llvm-target",
        env = "POLYTIME_LLVM_TARGET"
    )]
    pub(crate) target: Option<String>,

    /// Target CPU the code is generated for; `native` names this host's CPU
    /// and its features.
    #[arg(
        id = "llvm-target-cpu",
        long = "llvm-target-cpu",
        env = "POLYTIME_LLVM_TARGET_CPU",
        default_value = crate::consts::target::tune::CPU
    )]
    pub(crate) target_cpu: String,

    /// Target features the code is generated with beside a named CPU.
    #[arg(
        id = "llvm-target-features",
        long = "llvm-target-features",
        env = "POLYTIME_LLVM_TARGET_FEATURES",
        default_value = ""
    )]
    pub(crate) target_features: String,

    /// LLVM inline threshold of the hot parts; zero takes LLVM's own default.
    #[arg(
        id = "llvm-target-inline",
        long = "llvm-target-inline",
        env = "POLYTIME_LLVM_TARGET_INLINE",
        default_value_t = crate::consts::target::tune::INLINE
    )]
    pub(crate) target_inline: u32,

    /// Most steps a record function marked `alwaysinline` holds; zero leaves
    /// the attribute off.
    #[arg(
        id = "llvm-target-always",
        long = "llvm-target-always",
        env = "POLYTIME_LLVM_TARGET_ALWAYS",
        default_value_t = 0
    )]
    pub(crate) target_always: u32,

    /// Whether the linear memory base carries its size and alignment.
    #[arg(
        id = "llvm-target-memory",
        long = "llvm-target-memory",
        env = "POLYTIME_LLVM_TARGET_MEMORY",
        action = ArgAction::Set,
        default_value_t = false
    )]
    pub(crate) target_memory: bool,

    /// Whether a promoted frame is filled with zero at entry.
    #[arg(
        id = "llvm-target-zero",
        long = "llvm-target-zero",
        env = "POLYTIME_LLVM_TARGET_ZERO",
        action = ArgAction::Set,
        default_value_t = true
    )]
    pub(crate) target_zero: bool,

    /// Whether a store of a frame address into the frame's own cell keeps
    /// the frame promotable.
    #[arg(
        id = "llvm-target-taint",
        long = "llvm-target-taint",
        env = "POLYTIME_LLVM_TARGET_TAINT",
        action = ArgAction::Set,
        default_value_t = true
    )]
    pub(crate) target_taint: bool,

    /// Whether a trap answers its status up to the entry; the default stops
    /// at the trap site.
    #[arg(
        id = "llvm-target-trap-status",
        long = "llvm-target-trap-status",
        env = "POLYTIME_LLVM_TARGET_TRAP_STATUS",
        action = ArgAction::Set,
        default_value_t = false
    )]
    pub(crate) target_trap_status: bool,

    /// Whether every frame stays in guest memory.
    #[arg(
        id = "llvm-target-guest-frames",
        long = "llvm-target-guest-frames",
        env = "POLYTIME_LLVM_TARGET_GUEST_FRAMES",
        action = ArgAction::Set,
        default_value_t = false
    )]
    pub(crate) target_guest_frames: bool,

    /// What the translation explains through the tracing facade: any value
    /// names every part, `2` adds the largest units, and a value found in a
    /// body name explains that body's frame analysis.
    #[arg(
        id = "llvm-target-explain",
        long = "llvm-target-explain",
        env = "POLYTIME_LLVM_TARGET_EXPLAIN"
    )]
    pub(crate) target_explain: Option<String>,

    /// Directory the emitted IR, every part and every optimized part are
    /// written to.
    #[arg(
        id = "llvm-target-keep",
        long = "llvm-target-keep",
        env = "POLYTIME_LLVM_TARGET_KEEP"
    )]
    pub(crate) target_keep: Option<PathBuf>,

    /// Directory every part object is kept in under the stamp of its text,
    /// and every image's parts under the stamp of its bytes.
    #[arg(
        id = "llvm-target-cache",
        long = "llvm-target-cache",
        env = "POLYTIME_LLVM_TARGET_CACHE"
    )]
    pub(crate) target_cache: Option<PathBuf>,

    /// File of textual IR translated in place of the image, which compares
    /// two split choices or two pipelines over one module.
    #[arg(
        id = "llvm-target-from-ir",
        long = "llvm-target-from-ir",
        env = "POLYTIME_LLVM_TARGET_FROM_IR"
    )]
    pub(crate) target_from_ir: Option<PathBuf>,

    /// Pass pipeline of the hot parts.
    #[arg(
        id = "llvm-target-level",
        long = "llvm-target-level",
        env = "POLYTIME_LLVM_TARGET_LEVEL",
        default_value = crate::consts::target::tune::LEVEL
    )]
    pub(crate) target_level: String,

    /// Pass pipeline of a part that holds one large function free of back
    /// edges.
    #[arg(
        id = "llvm-target-flat",
        long = "llvm-target-flat",
        env = "POLYTIME_LLVM_TARGET_FLAT",
        default_value = crate::consts::target::tune::FLAT
    )]
    pub(crate) target_flat: String,

    /// Code generation level of such a part.
    #[arg(
        id = "llvm-target-flat-codegen",
        long = "llvm-target-flat-codegen",
        env = "POLYTIME_LLVM_TARGET_FLAT_CODEGEN",
        default_value_t = crate::consts::target::tune::FLAT_CODEGEN
    )]
    pub(crate) target_flat_codegen: u8,

    /// LLVM command-line options the translation hands LLVM once.
    #[arg(
        id = "llvm-target-llvm-options",
        long = "llvm-target-llvm-options",
        env = "POLYTIME_LLVM_TARGET_LLVM_OPTIONS"
    )]
    pub(crate) target_llvm_options: Option<String>,

    /// Split choices: `off`, or
    /// `single=6000,import=1200,big=16000,target=16000,cap=20000,flat=20000`.
    #[arg(
        id = "llvm-target-split",
        long = "llvm-target-split",
        env = "POLYTIME_LLVM_TARGET_SPLIT"
    )]
    pub(crate) target_split: Option<String>,
}

impl Default for TargetOptions {
    /// Answers the compiled-in tuning every flag defaults to, with the
    /// translation ending at PolyASM.
    #[inline]
    fn default() -> Self {
        Self {
            target: None,
            target_cpu: String::from(crate::consts::target::tune::CPU),
            target_features: String::new(),
            target_inline: crate::consts::target::tune::INLINE,
            target_always: 0,
            target_memory: false,
            target_zero: true,
            target_taint: true,
            target_trap_status: false,
            target_guest_frames: false,
            target_explain: None,
            target_keep: None,
            target_cache: None,
            target_from_ir: None,
            target_level: String::from(crate::consts::target::tune::LEVEL),
            target_flat: String::from(crate::consts::target::tune::FLAT),
            target_flat_codegen: crate::consts::target::tune::FLAT_CODEGEN,
            target_llvm_options: None,
            target_split: None,
        }
    }
}
