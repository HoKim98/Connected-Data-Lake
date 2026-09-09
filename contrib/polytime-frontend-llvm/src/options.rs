//! Every tuning choice this frontend makes, named once.
//!
//! Nothing in the lowering reads a literal for something a caller could
//! reasonably want to move: the pipeline it runs, the register file it
//! allocates out of, the frame it lays out and the instruction pitch it
//! encodes at are all named here, each with a long flag, an environment
//! variable and a default.

use ::clap::{ArgAction, Parser};

/// What the LLVM frontend is allowed to decide for itself.
#[derive(Clone, Debug, Parser)]
#[command(name = "polytime-frontend-llvm")]
pub struct LlvmFrontendOptions {
    /// LLVM pipeline level the module is optimized at before selection.
    #[arg(
        long = "llvm-opt-level",
        env = "POLYTIME_LLVM_OPT_LEVEL",
        default_value_t = crate::consts::OPTIMIZATION_LEVEL
    )]
    pub opt_level: u8,

    /// Whether the LLVM pipeline is allowed to unroll a loop.
    #[arg(
        long = "llvm-loop-unrolling",
        env = "POLYTIME_LLVM_LOOP_UNROLLING",
        action = ArgAction::Set,
        default_value_t = crate::consts::LOOP_UNROLLING
    )]
    pub loop_unrolling: bool,

    /// Whether the LLVM pipeline is allowed to vectorize a loop.
    ///
    /// The selection below is scalar, so a vectorized loop is a loop this
    /// frontend has to refuse. It is off, and named.
    #[arg(
        long = "llvm-loop-vectorization",
        env = "POLYTIME_LLVM_LOOP_VECTORIZATION",
        action = ArgAction::Set,
        default_value_t = crate::consts::LOOP_VECTORIZATION
    )]
    pub loop_vectorization: bool,

    /// Whether the LLVM pipeline is allowed to vectorize straight-line code.
    #[arg(
        long = "llvm-slp-vectorization",
        env = "POLYTIME_LLVM_SLP_VECTORIZATION",
        action = ArgAction::Set,
        default_value_t = crate::consts::SLP_VECTORIZATION
    )]
    pub slp_vectorization: bool,

    /// Whether the LLVM pipeline is allowed to interleave a loop.
    #[arg(
        long = "llvm-loop-interleaving",
        env = "POLYTIME_LLVM_LOOP_INTERLEAVING",
        action = ArgAction::Set,
        default_value_t = crate::consts::LOOP_INTERLEAVING
    )]
    pub loop_interleaving: bool,

    /// Whether two identical bodies are merged into one record.
    #[arg(
        long = "llvm-merge-functions",
        env = "POLYTIME_LLVM_MERGE_FUNCTIONS",
        action = ArgAction::Set,
        default_value_t = crate::consts::MERGE_FUNCTIONS
    )]
    pub merge_functions: bool,

    /// Whether every pass is asked to verify what it produced.
    #[arg(
        long = "llvm-verify-each",
        env = "POLYTIME_LLVM_VERIFY_EACH",
        action = ArgAction::Set,
        default_value_t = crate::consts::VERIFY_EACH
    )]
    pub verify_each: bool,

    /// Memory-dependency queries one loop-invariant promotion may spend.
    #[arg(
        long = "llvm-licm-promotion-cap",
        env = "POLYTIME_LLVM_LICM_PROMOTION_CAP",
        default_value_t = crate::consts::LICM_PROMOTION_CAP
    )]
    pub licm_promotion_cap: u32,

    /// Memory-dependency queries one loop-invariant hoist may spend.
    #[arg(
        long = "llvm-licm-opt-cap",
        env = "POLYTIME_LLVM_LICM_OPT_CAP",
        default_value_t = crate::consts::LICM_OPT_CAP
    )]
    pub licm_opt_cap: u32,

    /// Guest registers this lowering may allocate out of.
    ///
    /// The default is the register file PolyASM declares, so a narrower one
    /// is a deliberate experiment, with no assumption left in the code.
    #[arg(
        long = "llvm-registers",
        env = "POLYTIME_LLVM_REGISTERS",
        default_value_t = crate::consts::REGISTER_LIMIT
    )]
    pub registers: u8,

    /// Leading registers reserved to carry call arguments and results.
    ///
    /// The default is the count the portable ABI passes integers in. Choosing
    /// a smaller one does not make a call cheaper; it makes a call with more
    /// arguments than that impossible, which is most of a real Rust program
    /// once a pair is spread across two registers.
    #[arg(
        long = "llvm-argument-registers",
        env = "POLYTIME_LLVM_ARGUMENT_REGISTERS",
        default_value_t = crate::consts::ARGUMENT_REGISTERS
    )]
    pub argument_registers: u8,

    /// Registers held back from the plan for one instruction's own working
    /// values.
    ///
    /// The plan hands a register to everything that outlives the block that
    /// made it. What is left over is what an address computation, a reloaded
    /// spill and a parallel move have to share, so it is named rather than
    /// discovered when the file runs out.
    #[arg(
        long = "llvm-scratch-registers",
        env = "POLYTIME_LLVM_SCRATCH_REGISTERS",
        default_value_t = crate::consts::SCRATCH_REGISTERS
    )]
    pub scratch_registers: u8,

    /// Whether a narrowed attempt gives the frame what a register cannot give
    /// back.
    ///
    /// A value a turn of a loop carries through and a parameter the file
    /// cannot hold above its window are both seats no eviction can ever take
    /// back, so narrowing the plan around them changes nothing and the body
    /// is refused at the same place on every rung. With this on, the second
    /// attempt and every attempt after it gives those values frame slots at
    /// their definition instead. Turning it off is how the cost of that is
    /// read, since a load per reading is what it buys the body with.
    #[arg(
        long = "llvm-narrowed-frames",
        env = "POLYTIME_LLVM_NARROWED_FRAMES",
        action = ArgAction::Set,
        default_value_t = crate::consts::NARROWED_FRAMES
    )]
    pub narrowed_frames: bool,

    /// Whether the plan may seat a value below the bank where no call reaches
    /// it.
    ///
    /// The plan's seat count is capped at the bank in every body that calls
    /// anything, and the cap is what the three hottest bodies of the standing
    /// guest stand at. A value read across no call and carried around no turn
    /// is one nothing can destroy, so the cap is not about it. Turning this
    /// off is how what the cap costs is read.
    #[arg(
        long = "llvm-spared-seats",
        env = "POLYTIME_LLVM_SPARED_SEATS",
        action = ArgAction::Set,
        default_value_t = crate::consts::SPARED_SEATS
    )]
    pub spared_seats: bool,

    /// Registers one body may spend holding constants it uses more than once.
    ///
    /// A constant is immutable, so a register holding one is live everywhere
    /// and never has to be reloaded. Materializing it at every use instead is
    /// what makes an unrolled loop cost far more than the work in it.
    #[arg(
        long = "llvm-constant-registers",
        env = "POLYTIME_LLVM_CONSTANT_REGISTERS",
        default_value_t = crate::consts::CONSTANT_REGISTERS
    )]
    pub constant_registers: u8,

    /// Whether a constant operand is folded into the instruction reading it.
    #[arg(
        long = "llvm-fold-immediates",
        env = "POLYTIME_LLVM_FOLD_IMMEDIATES",
        action = ArgAction::Set,
        default_value_t = crate::consts::FOLD_IMMEDIATES
    )]
    pub fold_immediates: bool,

    /// Whether a constant address computation is folded into the accesses
    /// that read it.
    ///
    /// A GEP with none but constant indices is one addition of a constant to
    /// a pointer, and every access carries a signed displacement of its own
    /// which this frontend filled with nought. With this on the accesses
    /// spell the constant and the addition is never emitted. Turning it off
    /// is how what the row cost is read.
    #[arg(
        long = "llvm-fold-addresses",
        env = "POLYTIME_LLVM_FOLD_ADDRESSES",
        action = ArgAction::Set,
        default_value_t = crate::consts::FOLD_ADDRESSES
    )]
    pub fold_addresses: bool,

    /// Whether a frame slot read back by the very next row is read out of the
    /// register that row would load it into.
    ///
    /// A value with no seat is written to its slot at its definition and
    /// loaded back at every reading, and the reading that stands immediately
    /// below the writing loads a slot the register beside it still holds. The
    /// load is emitted for no other reason than that this frontend keeps its
    /// values in memory. Turning this off is how what that row costs is read.
    #[arg(
        long = "llvm-resident-reloads",
        env = "POLYTIME_LLVM_RESIDENT_RELOADS",
        action = ArgAction::Set,
        default_value_t = crate::consts::RESIDENT_RELOADS
    )]
    pub resident_reloads: bool,

    /// Whether a frame slot standing in a register is read out of it for as
    /// long as nothing writes that register.
    ///
    /// The same reading as `--llvm-resident-reloads` with the row count taken
    /// out of it, so a slot read again further down the block is answered out
    /// of the register it is still standing in. Turning it on leaves the
    /// narrow rule behind, and that is how the two are measured against each
    /// other from one source.
    ///
    /// **It stands on.** The third writer that faulted `regex-stage-1` on the
    /// two refused arms was the reading answering a register the file no
    /// longer held — a phi's edge store writes a live value's own register
    /// into the phi's slot — and [`crate::consts::RESIDENT_WINDOW`] says what
    /// parts that from the register a flush withheld. Turning it off leaves
    /// the narrow rule, which is how the two are measured against each other
    /// from one source.
    #[arg(
        long = "llvm-resident-window",
        env = "POLYTIME_LLVM_RESIDENT_WINDOW",
        action = ArgAction::Set,
        default_value_t = crate::consts::RESIDENT_WINDOW
    )]
    pub resident_window: bool,

    /// Whether the register a reading stands on is held out of the file until
    /// the reading is dropped.
    ///
    /// The half of the widened reading that changes what the allocator does.
    /// Turning it off leaves the widened rule asking every question it asks
    /// and forwarding only where the file kept the register free of its own
    /// accord, which is how an arm that faults is told apart from an arm that
    /// holds wrongly.
    ///
    /// **It stands on.** Neither arm faults, and it is the half that pays:
    /// without it the guest goes 1,320,386 steps to 1,319,710, with it to
    /// 1,313,475.
    #[arg(
        long = "llvm-resident-hold",
        env = "POLYTIME_LLVM_RESIDENT_HOLD",
        action = ArgAction::Set,
        default_value_t = crate::consts::RESIDENT_HOLD
    )]
    pub resident_hold: bool,

    /// Whether a counter's step is folded into the branch that reads it.
    ///
    /// One row where an addition, a comparison and a branch were three. It is
    /// also the one place where the sum has no register of its own until the
    /// branch runs, so turning it off is how a lowering is asked whether the
    /// fold is what moved an answer.
    #[arg(
        long = "llvm-fuse-counted-branches",
        env = "POLYTIME_LLVM_FUSE_COUNTED_BRANCHES",
        action = ArgAction::Set,
        default_value_t = crate::consts::FUSE_COUNTED_BRANCHES
    )]
    pub fuse_counted_branches: bool,

    /// Whether a body this selection cannot spell becomes a trapping record.
    ///
    /// One instruction it has no spelling for otherwise refuses the whole
    /// image, however far from the guest's actual work that instruction sits.
    /// A trapping stub keeps the image buildable and keeps the refusal
    /// where it belongs (at the body, if anything ever enters it) rather
    /// than at the link. It is off by default, because an image full of
    /// traps that nobody counted is worse than one that did not build.
    #[arg(
        long = "llvm-stub-unlowerable",
        env = "POLYTIME_LLVM_STUB_UNLOWERABLE",
        action = ArgAction::Set,
        default_value_t = crate::consts::STUB_UNLOWERABLE
    )]
    pub stub_unlowerable: bool,

    /// Most frame slots one body may keep for values evicted while it is
    /// selected.
    ///
    /// The plan decides up front what lives in a register, but selection
    /// still needs working registers it cannot foresee. When it runs out,
    /// something holding one is written to a slot and read back at its
    /// following use, so running out of registers stands short of a refusal. A
    /// body reserves one slot per value it defines, which is the most it can
    /// ever evict; this is the ceiling on that, so a pathological body is
    /// refused rather than given an enormous frame.
    #[arg(
        long = "llvm-spill-slots",
        env = "POLYTIME_LLVM_SPILL_SLOTS",
        default_value_t = crate::consts::SPILL_SLOTS
    )]
    pub spill_slots: u32,

    /// Byte alignment every frame slot is rounded up to.
    #[arg(
        long = "llvm-frame-align",
        env = "POLYTIME_LLVM_FRAME_ALIGN",
        default_value_t = crate::consts::FRAME_ALIGNMENT
    )]
    pub frame_align: u32,

    /// Align read-only globals at least this large to this byte boundary.
    ///
    /// Zero disables the additional alignment. LLVM's explicit alignment
    /// and the ordinary data alignment remain lower bounds.
    #[arg(
        long = "llvm-readonly-page-align",
        env = "POLYTIME_LLVM_READONLY_PAGE_ALIGN",
        default_value_t = crate::consts::READONLY_PAGE_ALIGNMENT
    )]
    pub readonly_page_align: u32,

    /// Byte alignment every emitted record is given.
    #[arg(
        long = "llvm-record-align",
        env = "POLYTIME_LLVM_RECORD_ALIGN",
        default_value_t = crate::consts::RECORD_ALIGNMENT
    )]
    pub record_align: u32,

    /// Virtual bytes between one instruction's start and its operands.
    ///
    /// PolyASM frames an instruction independently and lets the producer say
    /// how wide the opcode is; this is that width, and every `advance` this
    /// frontend writes is this plus the operand length.
    #[arg(
        long = "llvm-operand-offset",
        env = "POLYTIME_LLVM_OPERAND_OFFSET",
        default_value_t = crate::consts::OPERAND_OFFSET
    )]
    pub operand_offset: u16,

    /// Target triple the module is optimized for.
    #[arg(
        long = "llvm-triple",
        env = "POLYTIME_LLVM_TRIPLE",
        default_value = crate::consts::TARGET_TRIPLE
    )]
    pub triple: String,

    /// Target CPU the module is optimized for.
    #[arg(
        long = "llvm-cpu",
        env = "POLYTIME_LLVM_CPU",
        default_value = crate::consts::TARGET_CPU
    )]
    pub cpu: String,

    /// Target features the module is optimized for.
    #[arg(long = "llvm-features", env = "POLYTIME_LLVM_FEATURES", default_value = crate::consts::TARGET_FEATURES)]
    pub features: String,

    /// Guest memory bytes the emitted container declares.
    #[arg(
        long = "llvm-memory-bytes",
        env = "POLYTIME_LLVM_MEMORY_BYTES",
        default_value_t = crate::consts::MEMORY_BYTES
    )]
    pub memory_bytes: u64,

    /// Symbol prefix the module's generated lifecycle records carry.
    ///
    /// A frontend translates source into bytecode; which prefix an embedder
    /// puts its exports under is that embedder's convention and not something
    /// the bytecode format defines. It is named here so a different embedder
    /// is a flag, with no fork behind it.
    #[arg(
        long = "llvm-guest-prefix",
        env = "POLYTIME_LLVM_GUEST_PREFIX",
        default_value = crate::consts::GUEST_PREFIX
    )]
    pub guest_prefix: String,

    /// Symbol the guest heap is allocated through.
    #[arg(
        long = "llvm-heap-alloc",
        env = "POLYTIME_LLVM_HEAP_ALLOC",
        default_value = crate::consts::HEAP_ALLOC
    )]
    pub heap_alloc: String,

    /// Symbol the guest heap is released through.
    #[arg(
        long = "llvm-heap-dealloc",
        env = "POLYTIME_LLVM_HEAP_DEALLOC",
        default_value = crate::consts::HEAP_DEALLOC
    )]
    pub heap_dealloc: String,

    /// Import module a host operation names when it names no other.
    ///
    /// This is the WebAssembly import convention the module is compiled
    /// under, which is the producer's choice rather than the format's.
    #[arg(
        long = "llvm-host-module",
        env = "POLYTIME_LLVM_HOST_MODULE",
        default_value = crate::consts::DEFAULT_HOST_MODULE
    )]
    pub host_module: String,

    /// Name of the body the emitted image is entered through.
    ///
    /// An image whose entry names nothing is emitted without one, which is
    /// what a library of records is.
    #[arg(long = "llvm-entry", env = "POLYTIME_LLVM_ENTRY", default_value = crate::consts::TARGET_ENTRY)]
    pub entry: String,
}

impl Default for LlvmFrontendOptions {
    /// Reads every default from the flag that declares it.
    ///
    /// The defaults live on the flags, so this parses an empty command line
    /// rather than repeating them.
    #[inline]
    fn default() -> Self {
        Self::parse_from([env!("CARGO_PKG_NAME")])
    }
}

impl LlvmFrontendOptions {
    /// Answers the pipeline string the module is run through.
    #[inline]
    pub fn pipeline(&self) -> String {
        format!("default<O{}>", self.opt_level.min(3))
    }

    /// Answers the first register general allocation may take.
    #[inline]
    pub const fn first_allocatable(&self) -> u8 {
        self.argument_registers
    }
}
