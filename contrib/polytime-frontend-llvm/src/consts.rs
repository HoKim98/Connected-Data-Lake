//! Every constant this crate defines.
//!
//! A tuning value is a constant, so it lives here rather than beside the flag
//! that exposes it: a reader asking what this frontend assumes reads one file,
//! and a value that came from the PolyASM specification sits next to one that
//! is chosen, where the difference between them is visible.

use ::wasm_direct_core::primitive::Primitive;

/// The name given to a global LLVM left unnamed.
///
/// A relocation names its target by symbol, so a numbered private global is
/// one nothing can point at. The prefix is this crate's own so that a name it
/// invents cannot collide with one the guest chose.
pub(crate) const ANONYMOUS_GLOBAL_PREFIX: &str = "polytime.anonymous.";

/// Where a thirty-two bit value's sign bit sits.
///
/// A signed overflow shows itself in one bit, so the test that finds it ends
/// by moving that bit down to the ones place rather than by comparing against
/// a zero it would first have to name.
pub(crate) const NARROW_SIGN_SHIFT: u8 = 31;

/// Where a sixty-four bit value's sign bit sits.
///
/// The wide counterpart of [`NARROW_SIGN_SHIFT`], and also the amount that
/// spreads a wide product's sign across every bit so that a narrow product
/// can be asked whether it still sign-extends.
pub(crate) const WIDE_SIGN_SHIFT: u8 = 63;

/// The bit a PolyASM comparison leaves its answer in.
///
/// A comparison answers one or zero, so negating one is flipping this bit
/// rather than comparing it against something.
pub(crate) const FLAG_BIT: i8 = 1;

/// The name given to a function LLVM left unnamed.
///
/// A record is reached by its name, so a function LLVM numbered rather than
/// named is one no record can be built from and no call can name. The prefix
/// is separate from the global one so that the two orderings cannot collide,
/// and it is this crate's own so that neither can collide with a name the
/// guest chose.
pub(crate) const ANONYMOUS_FUNCTION_PREFIX: &str =
    "polytime.anonymous.function.";

/// Registers a call passes its leading arguments in.
///
/// This is the count the portable ABI names, imported rather than chosen: a
/// smaller one does not make a call cheaper, it makes a call with more
/// arguments than that impossible.
///
/// The narrowing is [`Primitive::try_to_u8`], which answers in a `const`
/// context, so the ABI's count is imported at its own width and narrowed
/// here rather than restated. A count past a byte would name more argument
/// registers than an operand byte can spell, so the unreachable arm answers
/// zero: a call passing every argument on the stack, which is slower than
/// the ABI intends but never names a register that cannot be spelled.
pub(crate) const ARGUMENT_REGISTERS: u8 =
    match ::polytime_core::portable::abi::INTEGER_ARGUMENT_REGISTERS.try_to_u8()
    {
        Some(count) => count,
        None => 0,
    };

/// Registers one body keeps for constants it reads more than once.
///
/// A constant is immutable, so a register holding one is live everywhere and
/// never reloaded. Four is enough for the multiplier-and-mask shape that
/// dominates unrolled arithmetic without starving general allocation.
pub(crate) const CONSTANT_REGISTERS: u8 = 4;

/// The import module a host operation names when it names no other.
///
/// This is the WebAssembly convention the producer compiled under, not
/// something the PolyASM format defines, so it is a default a caller may
/// change.
pub(crate) const DEFAULT_HOST_MODULE: &str = "env";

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
/// so a different harness is a flag, with no fork behind it.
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

/// Casts and displacements one folded address can be built from.
///
/// A constant expression is a short chain; this bounds the walk so a cycle
/// LLVM should never build cannot become a hang.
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
/// It is off, and named.
pub(crate) const LOOP_VECTORIZATION: bool = false;

/// Guest memory pages the emitted container declares.
///
/// One page is what a body that allocates nothing needs; anything larger is
/// the guest's to ask for.
pub(crate) const MEMORY_BYTES: u64 = 64 << 10;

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
/// so anything lower is an experiment a caller asks for.
pub(crate) const OPTIMIZATION_LEVEL: u8 = 3;

/// Bytes one overflow argument occupies in the caller's frame.
///
/// Every slot is the same width so that the two sides of a call agree on
/// where the next one starts without either re-deriving the types.
pub(crate) const OVERFLOW_STRIDE: u32 = 8;

/// Plans one body can be selected under before it is refused.
///
/// The plan decides what lives in a register before an instruction is
/// emitted, so it cannot see how many working registers one selection will
/// need at once. When it promises too many, the file runs out somewhere no
/// eviction can help, and the answer is a narrower plan, with no
/// refusal. Six attempts, each withholding one more scratch file's worth,
/// reaches a plan that promises nothing on a file this wide.
pub(crate) const PLAN_ATTEMPTS: usize = 6;

/// Byte alignment every emitted record is given.
///
/// PolyASM frames each instruction independently, so a record needs no
/// alignment of its own and asking for one only pads the image.
pub(crate) const RECORD_ALIGNMENT: u32 = 1;

/// Registers a PolyASM operand byte may name.
///
/// PolyASM spells a register set as one machine word of bits, so the file is
/// exactly that word wide; the width is imported rather than restated.
///
/// The narrowing is [`Primitive::try_to_u8`], which answers in a `const`
/// context, so the ABI's width is imported at its own width and narrowed
/// here rather than restated. A file wider than a byte could name is one no
/// operand byte could address, so the unreachable arm answers [`u8::MAX`]:
/// every name an operand byte can spell stays inside the limit, and the
/// widening the spelling cannot reach is refused where a name is checked.
pub(crate) const REGISTER_LIMIT: u8 =
    match ::polytime_core::portable::abi::REGISTER_SET_WIDTH.try_to_u8() {
        Some(width) => width,
        None => u8::MAX,
    };

/// Registers held back from the plan for one instruction's working values.
///
/// An address computation, a reloaded spill and a parallel move have to share
/// these. Six is the widest any single selection here needs, which is the
/// funnel shift.
pub(crate) const SCRATCH_REGISTERS: u8 = 6;

/// Whether straight-line code can be vectorized.
///
/// Off for the same reason as [`LOOP_VECTORIZATION`].
pub(crate) const SLP_VECTORIZATION: bool = false;

/// Most frame slots one body may keep for values evicted while it is selected.
///
/// A body reserves one slot per field it defines, which is the most it can
/// ever evict; this is only the ceiling, so a pathological body is refused
/// rather than given an enormous frame.
pub(crate) const SPILL_SLOTS: u32 = 4096;

/// Bits one field of a framed aggregate is given a slot for.
///
/// A spread value is read back and written whole, one machine word per field,
/// by the same code that evicts one; the slot is therefore a word wide
/// whatever the field's own width is, because a narrower slot beside a word
/// wide access is how one field becomes its neighbour's.
pub(crate) const SPREAD_SLOT_BITS: u32 = 64;

/// Whether a body this selection cannot spell becomes a trapping record.
///
/// On, for three reasons. A record that is not made is a record nothing can
/// call, and a compiled body calling an absent one leaves the image unlinked;
/// an image that does not finish is worse than one that finishes with a body
/// nobody reaches. Most of what cannot be spelled is unreachable to begin with,
/// the sysroot's `compiler_builtins` carries softfloat bodies for widths no
/// PolyASM instruction produces, so nothing a guest can write makes a value to
/// pass them. And every entry in a `.poly` is trusted with nothing and may end
/// in a refusal, which is what a trapping body is: it stops rather than
/// answering wrongly.
///
/// What made this dangerous is traps nobody counted, so they are counted:
/// the assembly reports how many records it stubbed and names each one as it
/// stubs it. A count drifting from zero means the range this cannot express
/// has widened, and that is the next thing to work on.
pub(crate) const STUB_UNLOWERABLE: bool = true;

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
/// flag a caller turns on.
pub(crate) const VERIFY_EACH: bool = false;

/// Bytes between the two halves of a wide integer.
///
/// A wide integer is two machine words, little end first, which is the shape
/// `Xadd128` takes its operands in.
pub(crate) const WIDE_HALF_BYTES: i32 = 8;

/// Bits one half of a wide integer holds.
///
/// The same quantity as [`WIDE_HALF_BYTES`] counted the way a type's width is
/// counted, so that a signature asking whether a value needs two registers
/// asks it in the units the type answers in.
pub(crate) const WIDE_HALF_BITS: u32 = 64;

/// Halves one wide integer is carried in.
///
/// Two. A width needing more is one no signature carries: the convention
/// names each half, so a third would be a register nothing promised.
pub(crate) const WIDE_HALVES: u32 = 2;

/// Bits one wide value holds.
///
/// Two halves of [`WIDE_HALF_BITS`]. A funnel shift turns a value through this
/// many places, so what one of its two shifts takes is this less what the
/// other takes.
pub(crate) const WIDE_BITS: i32 = 128;

/// Every place a wide value can be turned through.
///
/// A funnel shift is taken modulo the width and the width is a power of two,
/// so the modulus is this mask: one less than [`WIDE_BITS`].
pub(crate) const WIDE_TURN_MASK: i8 = 127;

/// Bits a float narrower than any PolyASM floating register occupies.
///
/// What both a half and a brain float are. The value is carried in the
/// integer bank at that width rather than widened, because widening it would
/// change the bits the softfloat body reading it expects. The count is the
/// storage's own and never a number written here, so it and every mask cut
/// from [`NARROW_FLOAT_BITS_MASK`] state one width between them.
pub(crate) const NARROW_FLOAT_BITS: u32 = u16::BITS;

/// The bits a half infinity holds, sign aside.
///
/// The type answers it, as it does at the two widths that have registers of
/// their own. Nothing here writes an exponent width down.
pub(crate) const HALF_FLOAT_INFINITE: u16 = f16::INFINITY.to_bits();

/// The bits the smallest half normal holds.
///
/// The other bound of [`HALF_FLOAT_INFINITE`], as at the two wider formats.
pub(crate) const HALF_FLOAT_SMALLEST_NORMAL: u16 = f16::MIN_POSITIVE.to_bits();

/// The mantissa bit telling a quiet half NaN from a signalling one.
///
/// The highest bit the mantissa stores, counted the way the two wider
/// formats count it.
pub(crate) const HALF_FLOAT_QUIET: u16 = 1 << (f16::MANTISSA_DIGITS - 2);

/// Bits LLVM states one lane's answer to a comparison in.
///
/// One, which is LLVM's reading and not a width this frontend picks: an
/// `icmp` over a vector answers `<N x i1>` whatever the lanes it compares
/// hold. It is named here so that the one place recognizing a lane mask reads
/// as recognizing LLVM's own spelling of a predicate, which is what it does.
pub(crate) const LANE_PREDICATE_BITS: u32 = 1;

/// The largest thirty-two bit number a signed reading answers.
///
/// A saturating signed operation answers one of the two ends of the range,
/// and which end is the sign of the operand it started from. Both ends come
/// out of this one number: spreading that sign across every bit and taking
/// the exclusive or with it answers this where the sign is clear and the
/// other end where it is set, so the pair never has to be named separately
/// and a lowering cannot reach for one where it meant the other.
pub(crate) const NARROW_SIGNED_LIMIT: i32 = 0x7fff_ffff;

/// The sixty-four bit counterpart of [`NARROW_SIGNED_LIMIT`].
pub(crate) const WIDE_SIGNED_LIMIT: i64 = 0x7fff_ffff_ffff_ffff;

/// Every bit a narrow float occupies, sign and all.
///
/// The mask a value arriving through the integer bank is cut down to before
/// anything reads its sign. A narrow float is carried in a register wider
/// than it is, so what sits above those bits belongs to whatever wrote the
/// register and never to the float. The width is [`NARROW_FLOAT_BITS`] and is
/// never written again here.
///
/// This and the two below say nothing about where an exponent ends, so they
/// hold for a brain float exactly as they hold for a half.
pub(crate) const NARROW_FLOAT_BITS_MASK: i32 =
    (1 << NARROW_FLOAT_BITS).wrapping_sub(1);

/// Every bit of a narrow float but its sign.
///
/// Magnitude is what remains when the sign bit goes, so an absolute value of
/// a float carried as bits is this mask and nothing else.
pub(crate) const NARROW_FLOAT_MAGNITUDE: i32 = NARROW_FLOAT_BITS_MASK >> 1;

/// The one bit of a narrow float [`NARROW_FLOAT_MAGNITUDE`] leaves out.
///
/// A sign is moved by keeping every other bit of one operand and this bit of
/// the other, so the two masks are a pair and neither is any use alone. It is
/// the difference between the two masks above rather than the complement of
/// the magnitude, because a narrow float is carried in a register wider than
/// it is, and complementing a thirty-two bit mask would reach the bits above
/// the float that nothing promises anything about.
pub(crate) const NARROW_FLOAT_SIGN: i32 =
    NARROW_FLOAT_BITS_MASK ^ NARROW_FLOAT_MAGNITUDE;

/// Every bit of a wide float's high half but its sign.
///
/// A quadruple float carried as two halves keeps its sign in the high one, so
/// magnitude clears exactly that bit and leaves the low half alone.
pub(crate) const WIDE_FLOAT_MAGNITUDE: i64 = 0x7fff_ffff_ffff_ffff;

/// Every bit of a single-precision float but its sign.
///
/// A float's sign is the highest bit of the register that holds it, so its
/// magnitude is every bit below that, which is the largest number the same
/// register spells signed. Named rather than written out so that the mask and
/// the width it belongs to cannot drift apart.
pub(crate) const SINGLE_FLOAT_MAGNITUDE: i32 = i32::MAX;

/// The bits a single-precision infinity holds, sign aside.
///
/// Which class a float is in is decided by where its magnitude falls between
/// zero, the smallest normal and infinity, so those two bounds are what a
/// classification reads. Both come from the type itself: a table written here
/// would state an exponent width a second time, and the type states it once.
pub(crate) const SINGLE_FLOAT_INFINITE: i32 = f32::INFINITY.to_bits().cast_signed();

/// The bits the smallest single-precision normal holds.
///
/// The other bound of [`SINGLE_FLOAT_INFINITE`]. A magnitude below it and
/// above zero is subnormal, and one at it or above is normal.
pub(crate) const SINGLE_FLOAT_SMALLEST_NORMAL: i32 =
    f32::MIN_POSITIVE.to_bits().cast_signed();

/// The mantissa bit that tells a quiet single-precision NaN from a signalling
/// one.
///
/// The highest bit the mantissa stores, which is two less than the digits the
/// type counts: the count includes the leading bit the format leaves implicit,
/// and the place of the highest stored bit is one below the number of them.
pub(crate) const SINGLE_FLOAT_QUIET: i32 = 1 << (f32::MANTISSA_DIGITS - 2);

/// The double-precision counterpart of [`SINGLE_FLOAT_MAGNITUDE`].
pub(crate) const DOUBLE_FLOAT_MAGNITUDE: i64 = i64::MAX;

/// The double-precision counterpart of [`SINGLE_FLOAT_INFINITE`].
pub(crate) const DOUBLE_FLOAT_INFINITE: i64 = f64::INFINITY.to_bits().cast_signed();

/// The double-precision counterpart of [`SINGLE_FLOAT_SMALLEST_NORMAL`].
pub(crate) const DOUBLE_FLOAT_SMALLEST_NORMAL: i64 =
    f64::MIN_POSITIVE.to_bits().cast_signed();

/// The double-precision counterpart of [`SINGLE_FLOAT_QUIET`].
pub(crate) const DOUBLE_FLOAT_QUIET: i64 = 1 << (f64::MANTISSA_DIGITS - 2);

/// Where the class a positive float is in sits in a class mask.
///
/// `llvm.is.fpclass` names ten classes in one integer, and the four a positive
/// float can be in stand in a row from a zero upwards: zero, subnormal, normal
/// and infinity. So a positive float's place in the mask is this and how far
/// up that row it stands.
pub(crate) const POSITIVE_CLASS_BASE: u8 = 6;

/// Where the class a negative float is in sits in a class mask.
///
/// The same four classes, in the other order: the mask counts upwards from a
/// negative infinity, so a negative float's place is this less how far up the
/// row it stands. The row is read the other way round because the mask is
/// written in the order the numbers themselves fall in, from a negative
/// infinity to a positive one.
pub(crate) const NEGATIVE_CLASS_BASE: i32 = 5;
