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
/// one every relocation leaves unaddressed. The prefix is this crate's own so
/// that a name it invents stays apart from every name the guest chose.
pub(crate) const ANONYMOUS_GLOBAL_PREFIX: &str = "polytime.anonymous.";

/// The name of the language this frontend accepts.
///
/// `llvm-ir`, the name LLVM gives the textual form of a module, which covers
/// its bitcode as well: both spell one module.
pub(crate) const LANGUAGE: &str = "llvm-ir";

/// Where a thirty-two bit value's sign bit sits.
///
/// A signed overflow shows itself in one bit, so the check that finds it ends
/// by moving that bit down to the ones place rather than by comparing against
/// a zero it would first have to name.
pub(crate) const NARROW_SIGN_SHIFT: u8 = 31;

/// Where a sixty-four bit value's sign bit sits.
///
/// The wide counterpart of [`NARROW_SIGN_SHIFT`], and also the amount that
/// spreads a wide product's sign across every bit so that a narrow product
/// answers whether it still sign-extends.
pub(crate) const WIDE_SIGN_SHIFT: u8 = 63;

/// The bit a PolyASM comparison leaves its answer in.
///
/// A comparison answers one or zero, so negating one is flipping this bit
/// rather than comparing it against something.
pub(crate) const FLAG_BIT: i8 = 1;

/// The name given to a function LLVM left unnamed.
///
/// A record is reached by its name, so a function LLVM numbered rather than
/// named is one every record and every call leaves aside. The prefix is
/// separate from the global one so that the two orderings stay apart, and it
/// is this crate's own so that both stay apart from every name the guest
/// chose.
pub(crate) const ANONYMOUS_FUNCTION_PREFIX: &str =
    "polytime.anonymous.function.";

/// Registers a call passes its leading arguments in.
///
/// This is the count the portable ABI names, imported rather than chosen: a
/// smaller one leaves every call as costly as before and rules out every call
/// with more arguments than that.
///
/// The narrowing is [`Primitive::try_to_u8`], which answers in a `const`
/// context, so the ABI's count is imported at its own width and narrowed
/// here rather than restated. A count past a byte would name more argument
/// registers than an operand byte spells, so the unreachable arm answers
/// zero: a call passing every argument on the stack, which is slower than
/// the ABI intends and names only registers an operand byte spells.
pub(crate) const ARGUMENT_REGISTERS: u8 =
    match ::polytime_core::portable::abi::INTEGER_ARGUMENT_REGISTERS.try_to_u8()
    {
        Some(count) => count,
        None => 0,
    };

/// Registers one body keeps for constants it reads more than once.
///
/// A constant is immutable, so a register holding one is live everywhere and
/// stays loaded. Four covers the multiplier-and-mask shape that dominates
/// unrolled arithmetic and leaves general allocation its file.
pub(crate) const CONSTANT_REGISTERS: u8 = 4;

/// The prefix LLVM reserves for the operations it defines itself.
///
/// A name under it is an intrinsic: LLVM gives it zero bodies, so it reaches a
/// record only where this frontend or the loader supplies one. Written once
/// because a stop that says an intrinsic is missing and the check that
/// decides whether one is have to mean the same names.
pub(crate) const INTRINSIC_PREFIX: &str = "llvm.";

/// The import module a host operation names when it names zero others.
///
/// This is the WebAssembly convention the producer compiled under, outside
/// what the PolyASM format defines, so it is a default a caller changes.
pub(crate) const DEFAULT_HOST_MODULE: &str = "env";

/// The record a pair's unsigned division is answered by.
///
/// PolyASM's divide names one register on each side, so a division of two
/// halves is a body rather than a step. The sysroot's `compiler_builtins` is
/// compiled into every guest and already carries that body under the name
/// every other target reaches it by, so this frontend enters it rather than
/// writing a long division out again at each place a guest divides: the
/// body is one record however many divisions the image holds, and upstream
/// keeps it correct.
pub(crate) const DIVIDE_PAIR_UNSIGNED: &str = "__udivti3";

/// The record a pair's signed division is answered by.
///
/// The signed body is its own record rather than a sign fix around the
/// unsigned one, because the sign of a quotient differs from the sign of
/// either operand alone and the most negative pair has zero positives to be
/// taken to.
pub(crate) const DIVIDE_PAIR_SIGNED: &str = "__divti3";

/// The record a pair's unsigned remainder is answered by.
pub(crate) const REMAINDER_PAIR_UNSIGNED: &str = "__umodti3";

/// The record a pair's signed remainder is answered by.
///
/// A remainder takes the sign of the dividend, which is why it is a record
/// of its own beside [`DIVIDE_PAIR_SIGNED`] rather than that record's
/// leftover.
pub(crate) const REMAINDER_PAIR_SIGNED: &str = "__modti3";

/// The record a half's sum is answered by.
///
/// A half has zero PolyASM registers and so zero steps add two of them. What
/// every other soft-float target does is enter the body `compiler_builtins`
/// already compiles for the guest, under the name that library and every other
/// compiler reach it by, and that is what this does. Rounding a half is one
/// rounding and `a + b` at a wider format is two, so spelling it wider would
/// answer a different number at every value whose sum falls between two
/// halves; the record is the one right answer.
///
/// This and the nine below are reached through one call, so a name the image
/// leaves out stops the translation by that name rather than by a claim about
/// what a half is. `__divhf3` is exactly such a name.
pub(crate) const HALF_SUM: &str = "__addhf3";

/// The record a half's difference is answered by.
pub(crate) const HALF_DIFFERENCE: &str = "__subhf3";

/// The record a half's product is answered by.
pub(crate) const HALF_PRODUCT: &str = "__mulhf3";

/// The record a half's quotient is answered by.
///
/// Named beside the other three, though the images of this tree leave it out,
/// so that dividing two halves stops by the name it is answered by rather
/// than by a claim about halves.
///
/// The three records beside it widen to single precision, operate there and
/// narrow back, and a quotient opens the same way: every pair of halves,
/// taken at single precision and at double precision and narrowed from each,
/// answers the same bits, because a double keeps fifty-three bits against a
/// half's eleven, which is the width at which one rounding of a quotient and
/// two are the same answer. What is left is the spelling: three records
/// entered around one step, with two answers standing across a call, which
/// is a bank rather than a scratch register.
pub(crate) const HALF_QUOTIENT: &str = "__divhf3";

/// The record widening a half to single precision is answered by.
pub(crate) const HALF_INTO_SINGLE: &str = "__extendhfsf2";

/// The record widening a half to double precision is answered by.
pub(crate) const HALF_INTO_DOUBLE: &str = "__extendhfdf2";

/// The record widening a half to quadruple precision is answered by.
pub(crate) const HALF_INTO_QUAD: &str = "__extendhftf2";

/// The record narrowing single precision to a half is answered by.
pub(crate) const SINGLE_INTO_HALF: &str = "__truncsfhf2";

/// The record narrowing double precision to a half is answered by.
pub(crate) const DOUBLE_INTO_HALF: &str = "__truncdfhf2";

/// The record narrowing quadruple precision to a half is answered by.
pub(crate) const QUAD_INTO_HALF: &str = "__trunctfhf2";

/// The record a quadruple float's sum is answered by.
///
/// The other end of [`HALF_SUM`]. A quadruple float has zero PolyASM registers
/// too, for the same reason a half has zero: the floating file publishes
/// single and double precision and that pair alone. What a
/// quadruple carries beyond a half is a width the integer file already holds
/// as two halves, which is why its bodies take their operands there and
/// answer there.
///
/// Spelling this as two doubles would be a different number rather than a
/// slower one: a quadruple's significand is wider than any agreed meaning of
/// two doubles put together, and the format defines a quadruple as a value
/// of its own. So this is a record or it is a stop.
pub(crate) const QUAD_SUM: &str = "__addtf3";

/// The record a quadruple float's difference is answered by.
pub(crate) const QUAD_DIFFERENCE: &str = "__subtf3";

/// The record a quadruple float's product is answered by.
pub(crate) const QUAD_PRODUCT: &str = "__multf3";

/// The record a quadruple float's quotient is answered by.
pub(crate) const QUAD_QUOTIENT: &str = "__divtf3";

/// The record widening single precision to a quadruple is answered by.
pub(crate) const SINGLE_INTO_QUAD: &str = "__extendsftf2";

/// The record widening double precision to a quadruple is answered by.
pub(crate) const DOUBLE_INTO_QUAD: &str = "__extenddftf2";

/// The record narrowing a quadruple to single precision is answered by.
pub(crate) const QUAD_INTO_SINGLE: &str = "__trunctfsf2";

/// The record narrowing a quadruple to double precision is answered by.
pub(crate) const QUAD_INTO_DOUBLE: &str = "__trunctfdf2";

/// The record reading a signed word as a quadruple is answered by.
///
/// Every conversion between the integer file and a float with zero registers of
/// its own is one of these, and the twelve names below are the whole of that
/// table for a quadruple. Which of them a conversion reaches is decided by
/// three things together: which side is the float, how wide the integer is,
/// and whether the integer is read with a sign. A table that dropped any one
/// of the three would send a conversion to a record that answers a different
/// number for exactly the values the dropped question separates.
pub(crate) const NARROW_INTO_QUAD: &str = "__floatsitf";

/// The record reading a signed register as a quadruple is answered by.
pub(crate) const WORD_INTO_QUAD: &str = "__floatditf";

/// The record reading a signed pair as a quadruple is answered by.
pub(crate) const PAIR_INTO_QUAD: &str = "__floattitf";

/// The record reading an unsigned word as a quadruple is answered by.
pub(crate) const NARROW_UNSIGNED_INTO_QUAD: &str = "__floatunsitf";

/// The record reading an unsigned register as a quadruple is answered by.
pub(crate) const WORD_UNSIGNED_INTO_QUAD: &str = "__floatunditf";

/// The record reading an unsigned pair as a quadruple is answered by.
pub(crate) const PAIR_UNSIGNED_INTO_QUAD: &str = "__floatuntitf";

/// The record reading a quadruple as a signed word is answered by.
pub(crate) const QUAD_INTO_NARROW: &str = "__fixtfsi";

/// The record reading a quadruple as a signed register is answered by.
pub(crate) const QUAD_INTO_WORD: &str = "__fixtfdi";

/// The record reading a quadruple as a signed pair is answered by.
pub(crate) const QUAD_INTO_PAIR: &str = "__fixtfti";

/// The record reading a quadruple as an unsigned word is answered by.
pub(crate) const QUAD_INTO_NARROW_UNSIGNED: &str = "__fixunstfsi";

/// The record reading a quadruple as an unsigned register is answered by.
pub(crate) const QUAD_INTO_WORD_UNSIGNED: &str = "__fixunstfdi";

/// The record reading a quadruple as an unsigned pair is answered by.
pub(crate) const QUAD_INTO_PAIR_UNSIGNED: &str = "__fixunstfti";

/// The record reading a signed pair as single precision is answered by.
///
/// A pair has zero registers too, and that is enough to put its conversions
/// here beside the quadruple's even though the float on the other side of
/// them is one PolyASM does spell. The step that reads an integer as a float
/// names one register on the integer side, so a pair reaching it would hand
/// it one of its two halves and answer a number built out of half the value.
pub(crate) const PAIR_INTO_SINGLE: &str = "__floattisf";

/// The record reading a signed pair as double precision is answered by.
pub(crate) const PAIR_INTO_DOUBLE: &str = "__floattidf";

/// The record reading an unsigned pair as single precision is answered by.
pub(crate) const PAIR_UNSIGNED_INTO_SINGLE: &str = "__floatuntisf";

/// The record reading an unsigned pair as double precision is answered by.
pub(crate) const PAIR_UNSIGNED_INTO_DOUBLE: &str = "__floatuntidf";

/// The record reading single precision as a signed pair is answered by.
pub(crate) const SINGLE_INTO_PAIR: &str = "__fixsfti";

/// The record reading double precision as a signed pair is answered by.
pub(crate) const DOUBLE_INTO_PAIR: &str = "__fixdfti";

/// The record reading single precision as an unsigned pair is answered by.
pub(crate) const SINGLE_INTO_PAIR_UNSIGNED: &str = "__fixunssfti";

/// The record reading double precision as an unsigned pair is answered by.
pub(crate) const DOUBLE_INTO_PAIR_UNSIGNED: &str = "__fixunsdfti";

/// The record telling whether two quadruples are equal.
///
/// The seven records below answer a comparison of quadruples the way the
/// soft-float convention states it: a whole number whose sign and whose being
/// zero say how the two stand, rather than a bit. Six of them answer about
/// values that are numbers and read alike when either is a NaN, which is why
/// the seventh is separate: whether a pair is unordered at all is its own
/// question and every ordering leaves it open.
///
/// Which of the seven a predicate reaches, and what the number it answers is
/// then held against, is one table in the selection. Writing it as fourteen
/// separate readings is how a predicate ends up reaching the negation of the
/// record it meant.
pub(crate) const QUAD_EQUAL: &str = "__eqtf2";

/// The record telling whether two quadruples differ.
pub(crate) const QUAD_UNEQUAL: &str = "__netf2";

/// The record telling whether one quadruple stands below another.
pub(crate) const QUAD_BELOW: &str = "__lttf2";

/// The record telling whether one quadruple stands at or below another.
pub(crate) const QUAD_AT_OR_BELOW: &str = "__letf2";

/// The record telling whether one quadruple stands above another.
pub(crate) const QUAD_ABOVE: &str = "__gttf2";

/// The record telling whether one quadruple stands at or above another.
pub(crate) const QUAD_AT_OR_ABOVE: &str = "__getf2";

/// The record telling whether two quadruples are unordered.
pub(crate) const QUAD_UNORDERED: &str = "__unordtf2";

/// The record a floating remainder of two doubles is answered by.
///
/// PolyASM spells four floating operations and a remainder is a fifth, and
/// the four put together fall short of it too: what `frem` answers is the
/// exact remainder of a truncating division, which is a rounding of its own
/// rather than a subtraction of a rounded product. So this is a record or it
/// is a stop. The name is `libm`'s, which is what `compiler_builtins`
/// compiles the body under for a target with zero system libraries.
pub(crate) const DOUBLE_REMAINDER: &str = "fmod";

/// The record a floating remainder of two singles is answered by.
pub(crate) const SINGLE_REMAINDER: &str = "fmodf";

/// The record a double's fused multiply and add is answered by.
///
/// A fused multiply and add is one rounding of `a * b + c` rather than a
/// rounding of the product followed by a rounding of the sum, so a lowering
/// that spelled it as a multiplication and an addition answers a different
/// number wherever the exact product needs more bits than the format keeps.
/// PolyASM has zero steps that round once, so this is a record or it is a
/// stop, and it stays one record.
///
/// The name is `libm`'s, which is what `compiler_builtins` compiles the body
/// under for a target with zero system libraries, and it is reached rather than
/// declared: an image carrying zero such bodies stops by this name.
pub(crate) const DOUBLE_FUSED: &str = "fma";

/// The record a single-precision fused multiply and add is answered by.
///
/// The single-precision counterpart of [`DOUBLE_FUSED`], under the name the
/// same library gives it.
pub(crate) const SINGLE_FUSED: &str = "fmaf";

/// Whether a constant operand is folded into the instruction reading it.
///
/// PolyASM spells an immediate inside the instruction, so folding costs
/// zero rows and leaving it unfolded costs a register and an instruction per
/// use.
pub(crate) const FOLD_IMMEDIATES: bool = true;

/// Whether a constant address computation is folded into the accesses that
/// read it.
///
/// Every access PolyASM spells carries a signed byte displacement beside its
/// base, and this frontend filled that field with nought and built the sum in
/// a row of its own. Folding gives the field the constant the row would have
/// added and emits zero rows.
pub(crate) const FOLD_ADDRESSES: bool = true;

/// How many sweeps the address fold takes before it folds zero addresses.
///
/// A GEP standing on a GEP folds exactly when the one above it folds, so the
/// set is settled by asking again over what is left until a sweep drops
/// zero members. The set only shrinks, so the walk ends on its own and this is
/// a bound rather than the answer: a module that reaches it is one whose last
/// sweep's sums disagree with its last sweep's set, and it folds zero
/// addresses rather than folding by an unchecked number.
pub(crate) const FOLD_SWEEP_CEILING: usize = 64;

/// Whether a frame slot read back by the very next row is read out of the
/// register that row would load it into.
///
/// Every value this frontend leaves unseated lives in a frame slot: its
/// definition writes the slot and every reading of it loads the slot back.
/// Where a reading stands immediately below the writing, with zero rows of any
/// kind between them, the register the writing stored out of still holds
/// exactly the bytes the load would answer — zero rows emitted in between
/// write a register or a slot — and the load is a row that moves a value
/// onto itself.
///
/// The condition is read off the body's own row count: one row pushed between
/// the two ends it, a label bound between them ends it, and a register handed
/// to anything else ends it. So this reaches exactly the readings a branch
/// arrives at from the writing above them alone.
///
/// The reading further down the same block is [`RESIDENT_WINDOW`]'s: a row
/// that writes the register it reads (`XLoad32LeO32 R10 R10`, which
/// [`Lowering::define`] produces by handing a result the register of an
/// operand it has just retired) ends a reading by **register**, and
/// [`::polyasm_format::written::written`] states which register each row
/// writes.
pub(crate) const RESIDENT_RELOADS: bool = true;

/// Whether a frame slot standing in a register is read out of it for as long
/// as every step leaves that register unwritten.
///
/// [`RESIDENT_RELOADS`] answers the reading that stands with zero rows
/// between it and the writing. This is the same rule with the row count taken
/// out of it: the register answers until something writes it, however many
/// rows stand in between.
///
/// # What replaces the row count
///
/// Two questions, because there are two kinds of writer.
///
/// - Every destination this frontend names came out of its own register file,
///   so *did any row write this register* is *did the file give this register
///   away*, which the file records at the one door every hand-out passes
///   through. The argument window and the stack pointer stand outside the file
///   and outside the resident registers, so what they write stays outside this
///   question.
/// - A restore writes the bank it preserved and a call writes what the
///   convention lets a callee destroy, and both leave their registers unnamed
///   in an operand. [`::polyasm_format::written::written`] answers those two —
///   `Unnamed` and `Called` — off the row's own schema, and the body is asked
///   it for every row pushed since the writing.
///
/// A branch between the two keeps the rule standing, because a path arriving
/// from anywhere but the writing arrives at a bound label and every site that
/// binds one drops the reading.
///
/// # The register a reading answers
///
/// Three kinds of site write a value into a frame slot. A flush is done with
/// the register and hands it back; the prologue's parameter store hands it
/// back on the next line; a phi's edge store writes a **live** value's own
/// register into the phi's slot and that value goes on standing in it. So a
/// reading owns its register at the first two sites alone, and the file
/// still owns it at the third.
///
/// [`Resident::held`] parts them: the answer is the file's wherever the file
/// still has the register, the reading's own only where
/// [`Lowering::flushed`] withheld it, and an absent register otherwise.
///
/// # What it is worth
///
/// Over `wasm-direct-example-polyasm-bench-guest` with [`RESIDENT_HOLD`] the
/// image takes about half a percent fewer steps, and the thousandfold mallocs
/// run between a tenth of a percent and four percent faster; the holding is
/// the half that pays.
pub(crate) const RESIDENT_WINDOW: bool = true;

/// Whether the register a reading stands on is held out of the file until the
/// reading is dropped.
///
/// # Why the widened rule wants it
///
/// The file hands out the end of its list and a released register goes to
/// that end, so the register a value was just stored out of is the very next
/// one a working value takes. Released, a reading standing on it is destroyed
/// by the first load of the next operand, and [`RESIDENT_WINDOW`] would then
/// answer a sliver beyond what the row count already answers.
///
/// # Why it is its own handle
///
/// It is the half of the widened rule that changes what the *allocator* does,
/// where the rest changes what a reading answers. Two handles make that a
/// question a bake settles: with this off, the widened rule still asks every
/// question it asks and forwards only where the file keeps the register free
/// of its own accord, so an arm that faults with this off is an arm whose
/// clearing is wrong, and an arm that faults only with it on is an arm
/// whose holding is.
///
/// It costs a register for as long as a reading stands, which is until the
/// next store or the next label. With it off the widened rule forwards almost
/// a sliver; with it on the image takes about half a percent fewer steps.
///
/// # Why it stands off
///
/// It is an arm whose holding is wrong, read off the bake above: over
/// `polylogy`, five of the seven lowerings that hold fault and every lowering
/// that releases runs. With it on, `polylogy status` drops a `Vec` whose
/// buffer a joined future has since written, on the stepping lane and the
/// compiled lane alike, the log-filter route reaches `panic_fmt` and
/// `python-hello` loops on its imports. With it off and every other handle as
/// it stands, all three answer, and so does the completion route of the
/// served model. So the reading stands on and the hold stands off.
pub(crate) const RESIDENT_HOLD: bool = false;

/// Whether a counter's step is folded into the branch that reads it.
///
/// The fused row steps a register in place and branches on what it wrote,
/// which is one step where an addition, a comparison and a branch were three.
/// A body whose step is folded holds zero registers for the sum until the
/// branch runs, so this is also the one door through which a reading of that
/// sum answers the wrong number, and turning it off is how a lowering is asked
/// whether the fold is what moved an answer.
pub(crate) const FUSE_COUNTED_BRANCHES: bool = true;

/// Operand index of the block a conditional branch reaches on a true
/// condition.
///
/// LLVM 23's `CondBrInst` keeps its condition at operand 0 and its successors
/// in order behind it, the true successor first.
pub(crate) const BRANCH_TAKEN: u32 = 1;

/// Operand index of the block a conditional branch reaches on a false
/// condition, the successor behind [`BRANCH_TAKEN`].
pub(crate) const BRANCH_UNTAKEN: u32 = 2;

/// Operand index of a switch's first arm block.
///
/// LLVM 23's `SwitchInst` keeps its condition at operand 0, its default block
/// at operand 1 and one block per arm behind them; each arm's value stands
/// beside the operands, read by the arm's successor index.
pub(crate) const SWITCH_FIRST_ARM: u32 = 2;

/// Byte alignment every frame slot is rounded up to.
///
/// Sixteen is the widest alignment any PolyASM scalar asks for, so a slot at
/// this alignment holds anything while the layout asks zero questions about it.
pub(crate) const FRAME_ALIGNMENT: u32 = 16;

/// The first frame extent a fused frame-save row's word leaves out.
///
/// `polyasm-format`'s `saved` module packs the extent into the low half of
/// one 32-bit word and the preserved bank into the high half, so an extent
/// stands below this. A body whose frame stays below it opens its frame and
/// saves its bank in one row, and the eviction arena a first plan reserves
/// stays inside it so that reserving the arena keeps that one row.
pub(crate) const FRAME_SAVE_EXTENT_CEILING: u32 = 1 << (u32::BITS / 2);

/// Boundary used for read-only objects at least one such page in size.
///
/// Large immutable arrays are common copy sources. Keeping their first byte
/// at a page boundary avoids a partial leading page on every traversal.
pub(crate) const READONLY_PAGE_ALIGNMENT: u32 = 4096;

/// The symbol prefix an embedder puts its generated lifecycle records under.
///
/// The default is `polyasm-format`'s own prefix, the one every frontend reads
/// its works by, and an embedder with a prefix of its own names it through a
/// flag.
pub(crate) const GUEST_PREFIX: &str =
    ::polyasm_format::work::GUEST_SYMBOL_PREFIX;

/// The suffix a work's declared manifest bytes are named under.
///
/// A work's five lifecycle roles are records and this is a data object, so
/// the two are spelled apart: a role is entered to run the work, and these
/// bytes are read to describe it. The suffix follows the work's own label, so
/// the object a work declares is `wasm-direct::guest::rpc::http::manifest`
/// for the work `rpc::http`, and one image carries one declaration per work.
pub(crate) const MANIFEST_KIND: &str = "::manifest";

/// The symbol the guest heap is allocated through.
pub(crate) const HEAP_ALLOC: &str = ::polyasm_format::work::HEAP_ALLOC_SYMBOL;

/// The symbol the guest heap is released through.
pub(crate) const HEAP_DEALLOC: &str =
    ::polyasm_format::work::HEAP_DEALLOC_SYMBOL;

/// Memory-dependency queries one loop-invariant hoist spends.
///
/// LLVM's own default, kept so that a pipeline this frontend runs behaves as
/// the pipeline is documented to.
pub(crate) const LICM_OPT_CAP: u32 = 100;

/// Memory-dependency queries one loop-invariant promotion spends.
///
/// LLVM's own default, for the same reason as [`LICM_OPT_CAP`].
pub(crate) const LICM_PROMOTION_CAP: u32 = 250;

/// Casts and displacements one folded address is built from at most.
///
/// A constant expression is a short chain; this bounds the walk so a cycle
/// LLVM keeps out of its output ends rather than hangs.
pub(crate) const LINK_DEPTH: usize = 16;

/// Whether the pipeline interleaves a loop.
///
/// Interleaving trades registers for parallelism beyond this selection's
/// reach, so it only raises pressure.
pub(crate) const LOOP_INTERLEAVING: bool = false;

/// Whether the pipeline unrolls a loop.
///
/// Unrolling is where LLVM's advantage over a graph optimizer shows, so it is
/// on; a body that unrolls badly is a measurement to read.
pub(crate) const LOOP_UNROLLING: bool = true;

/// Whether the pipeline vectorizes a loop.
///
/// The selection below is scalar, so a vectorized loop is one it stops. It is
/// off, and named.
pub(crate) const LOOP_VECTORIZATION: bool = false;

/// Guest memory pages the emitted container declares.
///
/// One page is what a body that allocates zero bytes needs; anything larger is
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
/// where the next one starts while both read the types once.
pub(crate) const OVERFLOW_STRIDE: u32 = 8;

/// Plans one body is selected under before it stops.
///
/// The plan decides what lives in a register before an instruction is
/// emitted, so it sees one selection's working registers late. When it
/// promises too many, the file runs out at a site eviction leaves alone, and
/// the answer is a narrower plan, with zero stops. Six attempts, each
/// withholding one more scratch file's worth, reach a plan that promises zero
/// seats on a file this wide.
pub(crate) const PLAN_ATTEMPTS: usize = 6;

/// Byte alignment every emitted record is given.
///
/// PolyASM frames each instruction independently, so a record needs zero
/// alignment of its own and asking for one only pads the image.
pub(crate) const RECORD_ALIGNMENT: u32 = 1;

/// Registers a PolyASM operand byte names.
///
/// PolyASM spells a register set as one machine word of bits, so the file is
/// exactly that word wide; the width is imported rather than restated.
///
/// The narrowing is [`Primitive::try_to_u8`], which answers in a `const`
/// context, so the ABI's width is imported at its own width and narrowed
/// here rather than restated. A file wider than a byte names is one every
/// operand byte falls short of, so the unreachable arm answers [`u8::MAX`]:
/// every name an operand byte spells stays inside the limit, and the rest stop
/// where a name is checked.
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

/// Whether a narrowed attempt gives the frame what a register holds for
/// good.
///
/// On, because the values a turn of a loop carries through and the parameters
/// above the window of a file are the two things every rung of the narrowing
/// ladder otherwise leaves in place, and a body stopped for them is answered
/// by a trapping stub. It is named so the two arms are measured against each
/// other on one build, which is how a stop that moves is told apart from an
/// answer that moves.
pub(crate) const NARROWED_FRAMES: bool = true;

/// Whether the plan seats a value below the bank where every call leaves it
/// untouched.
///
/// A body that calls anything has its plan capped at the fifteen registers a
/// callee gives back, because a seat is held from entry to exit. What the cap
/// leaves unused is the volatile half of the file, and a value every call
/// leaves untouched needs zero bank seats: seating it there costs the body a
/// promise it makes for zero gain and leaves the value it took the seat from in
/// the frame.
///
/// It is named so the two arms are baked from one emitter on one host, which
/// is the one way to tell the frame traffic it takes back from the noise a
/// second build carries.
pub(crate) const SPARED_SEATS: bool = true;

/// Whether straight-line code is vectorized.
///
/// Off for the same reason as [`LOOP_VECTORIZATION`].
pub(crate) const SLP_VECTORIZATION: bool = false;

/// Most frame slots one body keeps for values evicted while it is selected.
///
/// A body reserves one slot per field it defines, which is the most it ever
/// evicts; this is the ceiling, so a pathological body stops rather than
/// taking an enormous frame.
pub(crate) const SPILL_SLOTS: u32 = 4096;

/// Bits one field of a framed aggregate is given a slot for.
///
/// A spread value is read back and written whole, one machine word per field,
/// by the same code that evicts one; the slot is therefore a word wide
/// whatever the field's own width is, because a narrower slot beside a word
/// wide access is how one field becomes its neighbour's.
pub(crate) const SPREAD_SLOT_BITS: u32 = 64;

/// Whether a body outside this selection's spellings becomes a trapping
/// record.
///
/// On, for three reasons. A missing record is a record every call leaves aside,
/// and a compiled body calling an absent one leaves the image unlinked; an
/// image that stops short is worse than one that finishes with a body every
/// path leaves unreached. reaches. Most of what lacks a spelling is unreachable
/// to begin with: the sysroot's `compiler_builtins` carries softfloat bodies
/// for widths every PolyASM instruction leaves unproduced, so every value a
/// guest writes stays clear of them. And every entry in a `.poly` is trusted
/// with zero authority and ends in a stop at worst, which is what a trapping
/// body is: it stops rather than answering wrongly.
///
/// The danger is uncounted traps, so they are counted: the assembly reports
/// how many records it stubbed and names each one as it stubs it. A count
/// drifting from zero means the range outside the spellings has widened, and
/// that is the next thing to work on.
pub(crate) const STUB_UNLOWERABLE: bool = true;

/// The target triple a module is optimized for when it names zero triples
/// itself.
///
/// A module that states its own target keeps it, so this applies to
/// hand-written input alone.
pub(crate) const TARGET_CPU: &str = "generic";

/// The body an emitted image is entered through when every option leaves it
/// unnamed.
///
/// Empty, because a library of records is entered through zero of them and
/// that is the ordinary case for a module this frontend is handed. It is
/// declared here rather than borrowed from another flag's default: the entry
/// flag read [`TARGET_FEATURES`], which is empty for a reason of its own and
/// would have carried a feature string into the entry name the day anybody
/// gave the target one.
pub(crate) const TARGET_ENTRY: &str = "";

/// The target features a module is optimized for when it names zero features
/// itself.
pub(crate) const TARGET_FEATURES: &str = "";

/// The target triple used for a module that declares zero triples.
pub(crate) const TARGET_TRIPLE: &str = "x86_64-unknown-linux-gnu";

/// Whether LLVM checks the module after every pass.
///
/// The check is a debugging aid that multiplies pipeline time, so it is a
/// flag a caller turns on.
pub(crate) const CHECKED_PASSES: bool = false;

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
/// Two. A width needing more is one every signature leaves out: the convention
/// names each half, so a third would be a register every promise leaves out.
pub(crate) const WIDE_HALVES: u32 = 2;

/// Halves one broad integer is carried in.
///
/// A broad integer is a pair of pairs, so it is counted as one: the four is
/// written down here alone, and a spread width this frontend leaves out is one
/// the arithmetic below leaves alone.
///
/// Broad rather than quad: every `QUAD_` name in this file is the hundred and
/// twenty-eight bit *float*, which is a pair, and a word that named both
/// would make a census of one read as a census of the other.
///
/// The second spread width and the last. It comes from LLVM's own expansion
/// of a pair divided by a constant into a multiplication by that constant's
/// reciprocal, which names this width, and `core` names it there alone. So
/// the shapes it answers are the four that expansion writes rather than every
/// operation an integer has.
pub(crate) const BROAD_HALVES: u32 = WIDE_HALVES + WIDE_HALVES;

/// The base LLVM states a constant's digits in.
///
/// Ten, and written once. A reading that undoes a printing agrees with it
/// about the base, and one place naming it keeps the two in agreement.
pub(crate) const PRINTED_BASE: u8 = 10;

/// Bits one wide value holds.
///
/// Two halves of [`WIDE_HALF_BITS`]. A funnel shift turns a value through this
/// many places, so what one of its two shifts takes is this less what the
/// other takes.
pub(crate) const WIDE_BITS: i32 = 128;

/// Every place a wide value is turned through.
///
/// A funnel shift is taken modulo the width and the width is a power of two,
/// so the modulus is this mask: one less than [`WIDE_BITS`].
pub(crate) const WIDE_TURN_MASK: i8 = 127;

/// Bits a float narrower than every PolyASM floating register occupies.
///
/// What both a half and a brain float are. The value is carried in the
/// integer bank at that width rather than widened, because widening it would
/// change the bits the softfloat body reading it expects. The count is the
/// storage's own, written here once, so it and every mask cut from
/// [`NARROW_FLOAT_BITS_MASK`] state one width between them.
pub(crate) const NARROW_FLOAT_BITS: u32 = u16::BITS;

/// The bits a half infinity holds, sign aside.
///
/// The type answers it, as it does at the two widths that have registers of
/// their own. Every reading here leaves the exponent width to the type.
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
/// One, which is LLVM's reading rather than a width this frontend picks: an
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
/// other end where it is set, so the pair is named once and a lowering
/// reaches for the end it means.
pub(crate) const NARROW_SIGNED_LIMIT: i32 = 0x7fff_ffff;

/// The sixty-four bit counterpart of [`NARROW_SIGNED_LIMIT`].
pub(crate) const WIDE_SIGNED_LIMIT: i64 = 0x7fff_ffff_ffff_ffff;

/// Every bit a narrow float occupies, sign and all.
///
/// The mask a value arriving through the integer bank is cut down to before
/// anything reads its sign. A narrow float is carried in a register wider
/// than it is, so what sits above those bits belongs to whatever wrote the
/// register rather than to the float. The width is [`NARROW_FLOAT_BITS`],
/// written once.
///
/// This and the two below leave where an exponent ends aside, so they hold
/// for a brain float exactly as they hold for a half.
pub(crate) const NARROW_FLOAT_BITS_MASK: i32 =
    (1 << NARROW_FLOAT_BITS).wrapping_sub(1);

/// Every bit of a narrow float but its sign.
///
/// Magnitude is what remains when the sign bit goes, so an absolute value of
/// a float carried as bits is this mask alone.
pub(crate) const NARROW_FLOAT_MAGNITUDE: i32 = NARROW_FLOAT_BITS_MASK >> 1;

/// The one bit of a narrow float [`NARROW_FLOAT_MAGNITUDE`] leaves out.
///
/// A sign is moved by keeping every other bit of one operand and this bit of
/// the other, so the two masks are a pair and each serves only beside the
/// other. It is the difference between the two masks above rather than the
/// complement of the magnitude, because a narrow float is carried in a register
/// wider than it is, and complementing a thirty-two bit mask would reach the
/// bits above the float that every promise leaves out.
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
/// the width it belongs to stay one statement.
pub(crate) const SINGLE_FLOAT_MAGNITUDE: i32 = i32::MAX;

/// The bits a single-precision infinity holds, sign aside.
///
/// Which class a float is in is decided by where its magnitude falls between
/// zero, the smallest normal and infinity, so those two bounds are what a
/// classification reads. Both come from the type itself: a table written here
/// would state an exponent width a second time, and the type states it once.
pub(crate) const SINGLE_FLOAT_INFINITE: i32 =
    f32::INFINITY.to_bits().cast_signed();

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
pub(crate) const DOUBLE_FLOAT_INFINITE: i64 =
    f64::INFINITY.to_bits().cast_signed();

/// The double-precision counterpart of [`SINGLE_FLOAT_SMALLEST_NORMAL`].
pub(crate) const DOUBLE_FLOAT_SMALLEST_NORMAL: i64 =
    f64::MIN_POSITIVE.to_bits().cast_signed();

/// The double-precision counterpart of [`SINGLE_FLOAT_QUIET`].
pub(crate) const DOUBLE_FLOAT_QUIET: i64 = 1 << (f64::MANTISSA_DIGITS - 2);

/// The quadruple counterpart of [`SINGLE_FLOAT_MAGNITUDE`], as a whole.
///
/// Stated at the format's own width rather than as the two halves a register
/// file holds it in, because a bound belongs to the format and the halving
/// belongs to the machine. Where the halves are wanted the value is split at
/// the point of use, by the same reading that splits any wide constant.
pub(crate) const QUAD_FLOAT_MAGNITUDE: u128 = i128::MAX.cast_unsigned();

/// The quadruple counterpart of [`SINGLE_FLOAT_INFINITE`].
pub(crate) const QUAD_FLOAT_INFINITE: u128 = f128::INFINITY.to_bits();

/// The quadruple counterpart of [`SINGLE_FLOAT_SMALLEST_NORMAL`].
pub(crate) const QUAD_FLOAT_SMALLEST_NORMAL: u128 =
    f128::MIN_POSITIVE.to_bits();

/// The quadruple counterpart of [`SINGLE_FLOAT_QUIET`].
pub(crate) const QUAD_FLOAT_QUIET: u128 = 1 << (f128::MANTISSA_DIGITS - 2);

/// Where the class a positive float is in sits in a class mask.
///
/// `llvm.is.fpclass` names ten classes in one integer, and the four a positive
/// float takes stand in a row from a zero upwards: zero, subnormal, normal and
/// infinity. So a positive float's place in the mask is this and how far up
/// that row it stands.
pub(crate) const POSITIVE_CLASS_BASE: u8 = 6;

/// Where the class a negative float is in sits in a class mask.
///
/// The same four classes, in the other order: the mask counts upwards from a
/// negative infinity, so a negative float's place is this less how far up the
/// row it stands. The row is read the other way round because the mask is
/// written in the order the numbers themselves fall in, from a negative
/// infinity to a positive one.
pub(crate) const NEGATIVE_CLASS_BASE: i32 = 5;

/// Symbol suffixes of rustc's global allocator entry points:
/// `__rust_alloc(bytes, align)`, `__rust_alloc_zeroed(bytes, align)`,
/// `__rust_realloc(pointer, bytes, align, new_bytes)` and
/// `__rust_dealloc(pointer, bytes, align)`, which Box, Vec and String take and
/// release their heap bytes through.
pub(crate) const RUST_HEAP_ENTRIES: [&str; 4] = [
    "__rust_alloc",
    "__rust_alloc_zeroed",
    "__rust_realloc",
    "__rust_dealloc",
];

/// The widest constant fill a body spells as exact scalar stores rather
/// than a runtime loop.
pub(crate) const MAX_INLINE_BYTES: u64 = 64;

/// The function attribute that keeps both LLVM vectorizers off a body.
///
/// `noimplicitfloat` states that the body takes zero floating or vector
/// operations a pass invents on its own, and the loop and straight-line
/// vectorizers both read it as their stop.
pub(crate) const IMPLICIT_FLOAT_FENCE: &str = "noimplicitfloat";

/// The constants of the translation into target code in [`crate::target`].
pub(crate) mod target {
    pub(crate) mod cache {
        /// 조각 객체 디렉터리가 담는 파일 수 상한. 넘으면 먼저 쓴 것부터 지워
        /// 상한의 4 분의 3 으로 줄인다.
        pub(crate) const PART_LIMIT: usize = 8192;
    }

    pub(crate) mod codegen {
        /// 조각 객체 열쇠에 넣는 코드 생성 규칙 판. 링크한 LLVM, 명령줄 기본값,
        /// 객체를 만드는 방식이 바뀌면 이 문장을 바꾼다.
        pub(crate) const REVISION: &str = "llvm-23.1|parts-4|align-all-functions=6|x86-innermost-loop-align=6|inlinecold=inline|pic|two-entry-phi-fold=2";

        /// 두 갈래가 만나는 phi 를 `select` 로 접는 SimplifyCFG 비용 상한 (LLVM
        /// 기본값 4).
        ///
        /// 프레임 칸이 레지스터로 올라가면 반복자 상태의 "다 썼음" 표시 같은
        /// 값이 반복을 건너는 phi 가 된다. 기본 상한은 그 갈래를
        /// `select`, `and`, `or` 사슬로 접어 반복마다 도는 의존 사슬을
        /// 만들고, 가지 예측으로 끝나던 반복이
        /// 사슬의 지연만큼 느려진다. 상한 2 는 작은 갈래만 접는다.
        pub(crate) const TWO_ENTRY_PHI_FOLDING: &str =
            "-two-entry-phi-node-folding-threshold";

        /// 가장 안쪽 반복의 머리 정렬(2 의 거듭제곱 지수)을 정하는 LLVM X86
        /// 명령줄 선택지.
        pub(crate) const INNERMOST_LOOP_ALIGNMENT: &str =
            "-x86-experimental-pref-innermost-loop-alignment";
    }

    pub(crate) mod dispatch {
        /// 분배 표의 가장 작은 비트 수.
        pub(crate) const DISPATCH_FIRST_BITS: u32 = 2;

        /// 첫 곱셈 후보: 2^32 를 황금비로 나눈 홀수.
        pub(crate) const DISPATCH_MULTIPLIER: u32 = 0x9e37_79b1;

        /// 다음 곱셈 후보로 가는 걸음.
        pub(crate) const DISPATCH_STEP: u32 = 0x7f4a_7c16;

        /// 견주는 곱셈 후보 수.
        pub(crate) const DISPATCH_TRIES: u32 = 16;
    }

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

    pub(crate) mod frame {
        /// 옮기는 프레임의 가장 큰 바이트 수.
        pub(crate) const FRAME_LIMIT: i64 = 4096;

        /// 32 비트 값의 가장 큰 값.
        pub(crate) const LOW: u64 = 0xffff_ffff;

        /// [`Passed::from`] 이 자기 프레임임을 나타내는 값.
        pub(crate) const OWN: u8 = u8::MAX;

        /// 부르는 자리마다 사본을 두는 특수화 인스턴스의 단계 수 상한.
        pub(crate) const CLONE_STEPS: u32 = 400;

        /// 사본을 두는 특수화 인스턴스의 부르는 자리 수 상한.
        pub(crate) const CLONE_SITES: usize = 8;

        /// 합류 한 곳에서 한 레지스터의 범위가 이만큼 넓어지면 범위를 버린다.
        pub(crate) const WIDEN: u8 = 6;

        /// [`reaches`] 가 범위를 넓히는 바퀴 수 상한.
        pub(crate) const REACH_ROUNDS: usize = 64;
    }

    pub(crate) mod lower {
        /// Symbol suffix of rustc's global allocator release,
        /// `__rust_dealloc(pointer, bytes, align)`: Box, Vec and String
        /// release their heap bytes through it whatever allocator the
        /// guest installs.
        pub(crate) const RUST_HEAP_RELEASE: &str = "__rust_dealloc";

        /// Width from which a bulk copy or fill asks the host access gate: a
        /// narrower range meets the page protection of device-held bytes alone.
        /// The C library copies and fills this wide with string
        /// instructions, and a range this wide spans several steps.
        pub(crate) const BULK_GATE_BYTES: u64 = 2048;
    }

    pub(crate) mod root {
        /// 조각 나누기를 쓰는 최소 스레드 수.
        pub(crate) const MIN_SPLIT_THREADS: usize = 4;

        /// 상주 호출 묶음이 있는 대상 코드가 내보내는 진입점. 부르면 칸 표의
        /// 주소를 돌려준다. 표는 묶음마다 [`SLOT_FIELDS`] 칸을 차지하고,
        /// 번역이 표의 초기값으로 묶음의 값을 써 넣는다. 방출한 코드는 진입점,
        /// 문맥, 접근 관문 주소를 모두 이 표에서 읽으므로 코드는 실행마다 같고,
        /// 값이 바뀌면 표를 담은 조각 하나만 다시 컴파일한다.
        pub(crate) const SLOTS_SYMBOL: &str = "polytime_offload_slots";

        /// 묶음 하나가 칸 표에서 차지하는 칸 수.
        pub(crate) const SLOT_FIELDS: usize = 6;

        /// 칸 표 전역의 이름.
        pub(crate) const SLOTS: &str = "@polytime.offload.slots";

        /// 조각 디렉터리 안에서 이미지 지문별 조각 객체 묶음이 드는 곳.
        pub(crate) const IMAGES: &str = "images";

        /// 조각 디렉터리 안에서 조각 문장 지문별 객체가 드는 곳.
        pub(crate) const PARTS: &str = "parts";

        /// 이미지 지문 디렉터리 안에서 조각 수를 적는 파일.
        pub(crate) const PART_COUNT: &str = "count";
    }

    pub(crate) mod split {
        /// 인라인하는 호출로 쓰였다.
        pub(crate) const INLINE_CALL: u8 = 1;

        /// 호출 밖의 쓰임(주소, `noinline` 호출)으로 쓰였다.
        pub(crate) const OTHER: u8 = 2;

        /// 반복 안의 인라인 가능 호출로 쓰였다.
        pub(crate) const LOOP_CALL: u8 = 4;

        /// 뿌리다: 부모 자리가 비었다.
        pub(crate) const NONE: u32 = u32::MAX;
    }

    pub(crate) mod tune {
        /// 기본 인라인 문턱.
        ///
        /// 게스트 몸체는 작은 레코드가 많고, 반복자 `next` 같은 레코드가 호출자
        /// 안으로 들어가야 반복문이 한 덩어리가 된다. 1000 에서 W1, W2 가 가장
        /// 빠르고 방출 시간은 LLVM 기본값보다 약 20 초 길다.
        pub(crate) const INLINE: u32 = 1000;

        /// 이 호스트의 CPU 와 기능을 고르는 CPU 이름.
        pub(crate) const NATIVE: &str = "native";

        /// 큰 단위 목록까지 적는 설명 값.
        pub(crate) const UNITS: &str = "2";

        /// 기본 대상 CPU.
        pub(crate) const CPU: &str = NATIVE;

        /// 뜨거운 조각의 기본 패스 파이프라인.
        pub(crate) const LEVEL: &str = "default<O3>";

        /// 되돌이 가지가 0 개인 큰 함수 조각의 기본 패스 파이프라인.
        pub(crate) const FLAT: &str = "default<O1>";

        /// 그 조각의 기본 코드 생성 수준: 빠른 명령 선택. 되돌이 가지가 0 개인
        /// 큰 함수는 한 번 지나가므로 코드 품질보다 코드 생성 시간이 크다.
        pub(crate) const FLAT_CODEGEN: u8 = 0;

        /// 레코드 함수의 기본 호출 규약.
        pub(crate) const CONVENTION: &str = "fastcc";

        /// 인자를 레지스터 열둘에 싣는 호출 규약을 쓰는 구조의 레코드 함수
        /// 호출 규약. 분배 함수가 인자 레지스터를 그대로 대상에 넘겨 꼬리
        /// 호출로 들어가고, 간접 호출 한 번이 호출 한 번이 된다.
        pub(crate) const WIDE_CONVENTION: &str = "preserve_nonecc";

        /// [`WIDE_CONVENTION`] 을 쓰는 구조: 삼중항의 첫 마디.
        pub(crate) const WIDE_ARCHITECTURES: &[&str] = &["x86_64"];
    }

    pub(crate) mod twin {
        /// 두 벌로 옮기는 반복 하나의 단계 수 상한.
        pub(crate) const MOST_STEPS: usize = 1024;

        /// 32 비트 값의 가장 큰 값.
        pub(crate) const LOW: u64 = 0xffff_ffff;
    }

    pub(crate) mod zero {
        /// 진입 0 채우기 범위를 하나로 잇는 틈의 최대 바이트 수. 틈의 바이트를
        /// 더 채우는 일은 결과를 그대로 두고 채우기 수를 줄인다.
        pub(crate) const GAP: i64 = 8;
    }
}
