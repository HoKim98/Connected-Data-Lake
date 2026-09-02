//! Every constant this crate defines.
//!
//! A tuning value is a constant, so it lives here rather than beside the flag
//! that exposes it: a reader asking what this frontend assumes reads one file,
//! and a value that came from the PolyASM specification sits next to one that
//! was chosen, where the difference between them is visible.

/// The name given to a global LLVM left unnamed.
///
/// A relocation names its target by symbol, so a numbered private global is
/// one nothing can point at. The prefix is this crate's own so that a name it
/// invents cannot collide with one the guest chose.
pub(crate) const ANONYMOUS_GLOBAL_PREFIX: &str = "polytime.anonymous.";

/// Registers a call passes its leading arguments in.
///
/// This is the count the portable ABI names, imported rather than chosen: a
/// smaller one does not make a call cheaper, it makes a call with more
/// arguments than that impossible.
pub(crate) const ARGUMENT_REGISTERS: u8 =
    ::polytime_portable::portable::abi::INTEGER_ARGUMENT_REGISTERS as u8;

/// Registers one body keeps for constants it reads more than once.
///
/// A constant is immutable, so a register holding one is live everywhere and
/// never reloaded. Four is enough for the multiplier-and-mask shape that
/// dominates unrolled arithmetic without starving general allocation.
pub(crate) const CONSTANT_REGISTERS: u8 = 4;

/// The import module a host operation names when it names no other.
///
/// This is the WebAssembly convention the producer compiled under, not
/// something the PolyASM format defines, so it is a default rather than a
/// rule.
pub(crate) const DEFAULT_HOST_MODULE: &str = "env";

/// Bytes one evicted value occupies in the frame.
///
/// Every slot is one machine word so the evictor need not record a width to
/// find the next slot.
pub(crate) const EVICTION_SLOT_BYTES: u32 = 8;

/// The record an image is entered through when it names no other.
///
/// An image with neither an entry nor a lifecycle table is refused by the
/// loader, so a frontend that left the entry unset would emit a container
/// nothing can load. The first record is the only choice that needs no name.
pub(crate) const FIRST_RECORD: u32 = 0;

/// Whether a constant operand is folded into the instruction reading it.
///
/// PolyASM spells an immediate inside the instruction, so folding costs
/// nothing and not folding costs a register and an instruction per use.
pub(crate) const FOLD_IMMEDIATES: bool = true;

/// Byte alignment every frame slot is rounded up to.
///
/// Sixteen is the widest alignment any PolyASM scalar asks for, so a slot at
/// this alignment holds anything without the layout having to ask what.
pub(crate) const FRAME_ALIGNMENT: u32 = 16;

/// The symbol prefix an embedder puts its generated lifecycle records under.
///
/// Which prefix that is belongs to the embedder, not to the bytecode format,
/// so a different harness is a flag rather than a fork.
pub(crate) const GUEST_PREFIX: &str = "wasm-direct::guest::";

/// The symbol the guest heap is allocated through.
pub(crate) const HEAP_ALLOC: &str = "wasm-direct::alloc::alloc";

/// The symbol the guest heap is released through.
pub(crate) const HEAP_DEALLOC: &str = "wasm-direct::alloc::dealloc";

/// Memory-dependency queries one loop-invariant hoist may spend.
///
/// LLVM's own default, kept so that a pipeline this frontend runs behaves as
/// the pipeline is documented to.
pub(crate) const LICM_OPT_CAP: u32 = 100;

/// Memory-dependency queries one loop-invariant promotion may spend.
///
/// LLVM's own default, for the same reason as [`LICM_OPT_CAP`].
pub(crate) const LICM_PROMOTION_CAP: u32 = 250;

/// Casts and displacements one folded address may be built from.
///
/// A constant expression is a short chain in practice; this bounds the walk so
/// a cycle LLVM should never build cannot become a hang.
pub(crate) const LINK_DEPTH: usize = 16;

/// Whether the pipeline may interleave a loop.
///
/// Interleaving trades registers for parallelism this selection cannot
/// exploit, so it only raises pressure.
pub(crate) const LOOP_INTERLEAVING: bool = false;

/// Whether the pipeline may unroll a loop.
///
/// Unrolling is where LLVM's advantage over a graph optimizer shows, so it is
/// on; a body that unrolls badly is a measurement, not a reason to forbid it.
pub(crate) const LOOP_UNROLLING: bool = true;

/// Whether the pipeline may vectorize a loop.
///
/// The selection below is scalar, so a vectorized loop is one it must refuse.
/// It is off, and named, rather than absent.
pub(crate) const LOOP_VECTORIZATION: bool = false;

/// Guest memory pages the emitted container declares.
///
/// One page is what a body that allocates nothing needs; anything larger is
/// the guest's to ask for.
pub(crate) const MEMORY_PAGES: u32 = 1;

/// Whether two identical bodies are merged into one record.
///
/// Merging deletes the duplicate symbol, and a lifecycle record is reached by
/// name, so merging silently removes works. It is on only because LLVM's own
/// default is, and the guest build turns it off.
pub(crate) const MERGE_FUNCTIONS: bool = true;

/// Virtual bytes between one instruction's start and its operands.
///
/// PolyASM frames an instruction independently and lets the producer say how
/// wide the opcode is; two bytes is that width.
pub(crate) const OPERAND_OFFSET: u16 = 2;

/// The LLVM pipeline level a module is optimized at before selection.
///
/// The whole reason this lane exists is what LLVM does at full optimization,
/// so anything lower is an experiment rather than a default.
pub(crate) const OPTIMIZATION_LEVEL: u8 = 3;

/// Bytes one overflow argument occupies in the caller's frame.
///
/// Every slot is the same width so that the two sides of a call agree on
/// where the next one starts without either re-deriving the types.
pub(crate) const OVERFLOW_STRIDE: u32 = 8;

/// Byte alignment every emitted record is given.
///
/// PolyASM frames each instruction independently, so a record needs no
/// alignment of its own and asking for one only pads the image.
pub(crate) const RECORD_ALIGNMENT: u32 = 1;

/// Registers a PolyASM operand byte may name.
///
/// PolyASM spells a register set as one machine word of bits, so the file is
/// exactly that word wide; the width is imported rather than restated.
pub(crate) const REGISTER_LIMIT: u8 =
    ::polytime_portable::portable::abi::REGISTER_SET_WIDTH as u8;

/// Registers held back from the plan for one instruction's working values.
///
/// An address computation, a reloaded spill and a parallel move have to share
/// these. Six is the widest any single selection here needs, which is the
/// funnel shift.
pub(crate) const SCRATCH_REGISTERS: u8 = 6;

/// Whether straight-line code may be vectorized.
///
/// Off for the same reason as [`LOOP_VECTORIZATION`].
pub(crate) const SLP_VECTORIZATION: bool = false;

/// Most frame slots one body may keep for values evicted while it is selected.
///
/// A body reserves one slot per field it defines, which is the most it can
/// ever evict; this is only the ceiling, so a pathological body is refused
/// rather than given an enormous frame.
pub(crate) const SPILL_SLOTS: u32 = 4096;

/// Whether a body this selection cannot spell becomes a trapping record.
///
/// Off, because an image full of traps that nobody counted is worse than one
/// that did not build.
pub(crate) const STUB_UNLOWERABLE: bool = false;

/// The target triple a module is optimized for when it names none itself.
///
/// A module that states its own target is never retargeted, so this applies
/// only to hand-written input.
pub(crate) const TARGET_CPU: &str = "generic";

/// The target features a module is optimized for when it names none itself.
pub(crate) const TARGET_FEATURES: &str = "";

/// The target triple used for a module that declares none.
pub(crate) const TARGET_TRIPLE: &str = "x86_64-unknown-linux-gnu";

/// Whether every pass is asked to verify what it produced.
///
/// Verification is a debugging aid that multiplies pipeline time, so it is a
/// flag rather than a default.
pub(crate) const VERIFY_EACH: bool = false;

/// Bytes between the two halves of a wide integer.
///
/// A wide integer is two machine words, little end first, which is the shape
/// `Xadd128` already takes its operands in.
pub(crate) const WIDE_HALF_BYTES: i32 = 8;
