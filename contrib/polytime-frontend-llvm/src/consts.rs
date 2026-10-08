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

/// The prefix LLVM reserves for the operations it defines itself.
///
/// A name under it is an intrinsic: LLVM gives it no body, so it reaches a
/// record only where this frontend or the loader supplies one. Written once
/// because a stop that says an intrinsic is missing and the test that
/// decides whether one is have to mean the same names.
pub(crate) const INTRINSIC_PREFIX: &str = "llvm.";

/// The import module a host operation names when it names no other.
///
/// This is the WebAssembly convention the producer compiled under, not
/// something the PolyASM format defines, so it is a default a caller may
/// change.
pub(crate) const DEFAULT_HOST_MODULE: &str = "env";

/// The record a pair's unsigned division is answered by.
///
/// PolyASM's divide names one register on each side, so a division of two
/// halves is a body and never a step. The sysroot's `compiler_builtins` is
/// compiled into every guest and already carries that body under the name
/// every other target reaches it by, so this frontend enters it rather than
/// writing a long division out again at each place a guest divides: the
/// body is one record however many divisions the image holds, and it is a
/// body upstream keeps correct rather than one this tree would have to.
pub(crate) const DIVIDE_PAIR_UNSIGNED: &str = "__udivti3";

/// The record a pair's signed division is answered by.
///
/// The signed body is its own record rather than a sign fix around the
/// unsigned one, because the sign of a quotient is not the sign of either
/// operand alone and the most negative pair has no positive to be taken to.
pub(crate) const DIVIDE_PAIR_SIGNED: &str = "__divti3";

/// The record a pair's unsigned remainder is answered by.
pub(crate) const REMAINDER_PAIR_UNSIGNED: &str = "__umodti3";

/// The record a pair's signed remainder is answered by.
///
/// A remainder takes the sign of the dividend, which is why it is a record
/// of its own beside [`DIVIDE_PAIR_SIGNED`] and not that record's leftover.
pub(crate) const REMAINDER_PAIR_SIGNED: &str = "__modti3";

/// The record a half's sum is answered by.
///
/// A half has no PolyASM register and so no step adds two of them. What every
/// other soft-float target does is enter the body `compiler_builtins` already
/// compiles for the guest, under the name that library and every other
/// compiler reach it by, and that is what this does. Rounding a half is one
/// rounding and `a + b` at a wider format is two, so spelling it wider would
/// answer a different number at every value whose sum falls between two
/// halves; the record is not a shortcut, it is the only right answer.
///
/// This and the nine below are reached through one call, so a name the image
/// happens not to carry is stopped by that name rather than by a claim about
/// what a half is. `__divhf3` is exactly such a name today.
pub(crate) const HALF_SUM: &str = "__addhf3";

/// The record a half's difference is answered by.
pub(crate) const HALF_DIFFERENCE: &str = "__subhf3";

/// The record a half's product is answered by.
pub(crate) const HALF_PRODUCT: &str = "__mulhf3";

/// The record a half's quotient is answered by.
///
/// Named beside the other three though no image in this tree carries it, so
/// that dividing two halves is stopped by the name it would be answered by
/// and not by a claim that a half cannot be divided.
///
/// The three records beside it widen to single precision, operate there and
/// narrow back, and a quotient could be opened the same way. What stood
/// against it was that it rounds twice where the format rounds once, and that
/// is no longer an argument: every pair of halves there is, four thousand two
/// hundred and ninety-four million of them, has been walked with the quotient
/// taken at single precision and at double precision and narrowed from each,
/// and the two answer the same bits at every pair
/// (`benchmarks/progressing/agent-llvm-half-divide-rounding.sh`). A double
/// keeps fifty-three bits against a half's eleven, which is the width at
/// which one rounding of a quotient and two are the same answer, so the
/// double route is the correctly rounded quotient and the single route is it
/// too. What is left is the spelling: three records entered around one step,
/// with two answers standing across a call, which is a bank and not a
/// scratch register.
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
/// The other end of [`HALF_SUM`]. A quadruple float has no PolyASM register
/// either, and the reason it has none is the same reason a half has none: the
/// floating file publishes single and double precision and nothing outside
/// that pair. What a quadruple carries that a half does not is a width the
/// integer file already holds as two halves, which is why its bodies take
/// their operands there and answer there.
///
/// Spelling this as two doubles would be a different number and not a slower
/// one: a quadruple's significand is wider than two doubles' put together
/// have any agreed meaning as, and nothing in the format says a quadruple is
/// a pair of anything. So this is a record or it is a stop.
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
/// Every conversion between the integer file and a float with no register of
/// its own is one of these, and the twelve names below are the whole of that
/// table for a quadruple. Which of them a conversion reaches is decided by
/// three things and never by two: which side is the float, how wide the
/// integer is, and whether the integer is read with a sign. A table that
/// dropped any one of the three would send a conversion to a record that
/// answers a different number for exactly the values the dropped question
/// separates.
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
/// A pair has no register either, and that is enough to put its conversions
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
/// zero say how the two stand, and never a bit. Six of them answer only about
/// values that are numbers and read alike when either is not, which is why
/// the seventh is separate: whether a pair is unordered at all is its own
/// question and no ordering answers it.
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
/// PolyASM spells four floating operations and a remainder is none of them,
/// and it is not the four put together either: what `frem` answers is the
/// exact remainder of a truncating division, which is a rounding of its own
/// and not a subtraction of a rounded product. So this is a record or it is a
/// stop. The name is `libm`'s, which is what `compiler_builtins` compiles
/// the body under for a target with no system library.
pub(crate) const DOUBLE_REMAINDER: &str = "fmod";

/// The record a floating remainder of two singles is answered by.
pub(crate) const SINGLE_REMAINDER: &str = "fmodf";

/// The record a double's fused multiply and add is answered by.
///
/// A fused multiply and add is one rounding of `a * b + c` and not a rounding
/// of the product followed by a rounding of the sum, so a lowering that
/// spelled it as a multiplication and an addition answers a different number
/// wherever the exact product needs more bits than the format keeps. There is
/// no PolyASM step that rounds once, so this is a record or it is a stop,
/// and it is never the two steps.
///
/// The name is `libm`'s, which is what `compiler_builtins` compiles the body
/// under for a target with no system library, and it is reached rather than
/// declared: an image carrying no such body stops by this name.
pub(crate) const DOUBLE_FUSED: &str = "fma";

/// The record a single-precision fused multiply and add is answered by.
///
/// The single-precision counterpart of [`DOUBLE_FUSED`], under the name the
/// same library gives it.
pub(crate) const SINGLE_FUSED: &str = "fmaf";

/// Whether a constant operand is folded into the instruction reading it.
///
/// PolyASM spells an immediate inside the instruction, so folding costs
/// nothing and not folding costs a register and an instruction per use.
pub(crate) const FOLD_IMMEDIATES: bool = true;

/// Whether a constant address computation is folded into the accesses that
/// read it.
///
/// Every access PolyASM spells carries a signed byte displacement beside its
/// base, and this frontend filled that field with nought and built the sum in
/// a row of its own. Folding gives the field the constant the row would have
/// added and emits no row at all.
pub(crate) const FOLD_ADDRESSES: bool = true;

/// How many sweeps the address fold is allowed before it folds nothing.
///
/// A GEP standing on a GEP folds exactly when the one above it folds, so the
/// set is settled by asking again over what is left until a sweep drops
/// nothing. The set only shrinks, so the walk ends on its own and this is a
/// bound and never the answer: a module that reached it is one whose last
/// sweep's sums do not match its last sweep's set, and nothing is folded
/// there at all rather than folded by a number nothing checked.
pub(crate) const FOLD_SWEEP_CEILING: usize = 64;

/// Whether a frame slot read back by the very next row is read out of the
/// register that row would load it into.
///
/// Every value this frontend does not seat lives in a frame slot: its
/// definition writes the slot and every reading of it loads the slot back.
/// Where a reading stands immediately below the writing, with no row of any
/// kind between them, the register the writing stored out of still holds
/// exactly the bytes the load would answer — nothing has been emitted that
/// could write a register or a slot — and the load is a row that moves a
/// value onto itself.
///
/// The condition is read off the body's own row count and not off a guess:
/// one row pushed between the two ends it, a label bound between them ends
/// it, and a register handed to anything else ends it. So this never reaches
/// a reading that a branch could arrive at from anywhere but the writing
/// above it.
///
/// Measured static, one lowering of the standing guest: 21,555 of 1,316,520
/// image steps, and 160 of the 3,763 steps of the two `dlmalloc` bodies the
/// thousandfold mallocs retire three quarters of their time in.
///
/// # The reading further down, and what it took to answer it
///
/// What is left after this rule is the slot read again later in the same
/// block: 150 of the 3,603 steps the two hot bodies stand at with this on,
/// 118 of them into and out of registers the machine already seats in a host
/// register and still reloads from the frame. Keeping the register for the
/// block instead was built, baked and stopped twice, and the image says why.
///
/// `XLoad32LeO32 R10 R10` and `Xband32S8 R6 R6` are rows of the standing
/// image that write the register they read, because [`Lowering::define`]
/// hands a result the register of an operand it has just retired — its own
/// paragraph says so. A register a reading is answered with is therefore not
/// read-only, and both stopped arms invalidated by *slot* and were blind to
/// it: the regex builder read four bytes below nought and the guest faulted.
///
/// The invalidation a row that writes what it reads answers to is by
/// **register**, and what that needed was a statement of which register each
/// row writes. [`::polyasm_format::written::written`] is that statement, and
/// [`RESIDENT_WINDOW`] is the rule it lets stand.
pub(crate) const RESIDENT_RELOADS: bool = true;

/// Whether a frame slot standing in a register is read out of it for as long
/// as nothing writes that register.
///
/// [`RESIDENT_RELOADS`] answers the reading that stands with no row at all
/// between it and the writing. This is the same rule with the row count taken
/// out of it: the register answers until something writes it, however many
/// rows stand in between.
///
/// # What replaces the row count
///
/// Two questions, because there are two kinds of writer.
///
/// * Every destination this frontend names came out of its own register file,
///   so *did any row write this register* is *did the file give this register
///   away*, which the file records at the one door every hand-out passes
///   through. The argument window and the stack pointer stand outside the file
///   and are never a resident register, so what they write is not this
///   question.
/// * A restore writes the bank it preserved and a call writes what the
///   convention lets a callee destroy, and neither names a register in an
///   operand. [`::polyasm_format::written::written`] answers those two —
///   `Unnamed` and `Called` — off the row's own schema, and the body is asked
///   it for every row pushed since the writing.
///
/// A branch between the two ends nothing, because a path arriving from
/// anywhere but the writing arrives at a bound label and every site that
/// binds one drops the reading.
///
/// # The third writer, and what it was
///
/// Two were found and closed before it — the rows that write registers they
/// do not name, which [`::polyasm_format::written::written`] answers, and the
/// file's own floor, which [`Registers::reserve`] moves per body to that
/// body's widest call and which was being read as the ABI's floor. The third
/// faulted `regex-stage-1` on both stopped arms and it was not a writer of
/// rows at all: **the reading answered a register the file no longer held**.
///
/// Three kinds of site write a value into a frame slot. A flush is done with
/// the register and hands it back; the prologue's parameter store hands it
/// back on the next line; a phi's edge store writes a **live** value's own
/// register into the phi's slot and that value goes on standing in it. The
/// widened arm answered all three as if the reading owned the register, so
/// the reader wrote a live value's register and gave it back to the file as
/// its own, and the next value served was served a register something was
/// standing in. The narrow arm never met it because
/// [`Registers::claimed`] stopped exactly those and the slot was loaded.
///
/// [`Resident::held`] parts them: the answer is the file's wherever the file
/// still has the register, the reading's own only where
/// [`Lowering::flushed`] withheld it, and nothing otherwise.
///
/// # What it is worth
///
/// Measured over `wasm-direct-example-polyasm-bench-guest`, one emitter binary,
/// two bakes one handle apart, all arms `stubbed 0 of 5363`, `regex-stage-1`
/// and `malloc-64-uninit-1000-x` entered on every arm and answering `0`. With
/// [`RESIDENT_HOLD`] the image goes 1,320,386 steps to 1,313,475 and the
/// `8dlmalloc` bodies 7,189 to 7,134; without it, to 1,319,710 and 7,188,
/// which is what says the holding is the half that pays.
///
/// Timed on one pinned core against the narrow image built from the same
/// emitter, three alternating rounds, `noop` beside every arm, one host
/// binary copied into the run's own directory and its digest equal before and
/// after. The six thousandfold mallocs answer, at the median of three rounds,
/// **−1.35%, −1.19%, −4.05%, −1.41%, −1.71% and −0.11%**.
///
/// **Sixteen of eighteen measurements are wins with no band crossing, one is
/// a loss and one crosses**, and both are the two names this is worth least
/// on: `malloc-4-kib-zeroed-1000-x` reads −0.21%, −0.31% and **+0.27%**, and
/// `malloc-8-zeroed-1000-x`'s third round is `[114.41 115.43 118.05]` against
/// `[116.82 116.86 116.94]`. That name spends its time in the fill and not in
/// the allocator, which is the same reading its 1.24 standing against
/// wasmtime already gives.
///
/// The control is what keeps the rest honest. `noop` crosses in two rounds of
/// three and in the other is 2.1% *against* the widened arm, so a band under
/// two per cent is not a band this claims. One name stands clear of that by
/// itself: `malloc-4-kib-uninit-1000-x` reads −4.13%, −4.05% and −4.02% with
/// `[96.921 97.028 97.246]` never reaching `[101.04 101.12 101.24]`.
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
/// answer almost nothing the row count did not already answer.
///
/// # Why it is its own handle
///
/// It is the half of the widened rule that changes what the *allocator* does,
/// where the rest only changes what a reading is allowed to answer. Two
/// handles make that a question a bake can settle: with this off, the widened
/// rule still asks every question it asks and forwards only where the file
/// has kept the register free of its own accord, so an arm that faults with
/// this off is an arm whose invalidation is wrong, and an arm that faults
/// only with it on is an arm whose holding is.
///
/// It costs a register for as long as a reading stands, which is until the
/// next store or the next label. Measured over
/// `wasm-direct-example-polyasm-bench-guest` that showed as a shared object
/// 163,840 bytes larger, and as two more steps over the fixture set.
///
/// # What the two handles answered
///
/// Neither arm faults. With this off the image goes 1,320,386 steps to
/// 1,319,710 and the `8dlmalloc` bodies 7,189 to 7,188 — the widened rule
/// asking every question and forwarding almost nothing, which is what the
/// first section says it would do. With it on they go to 1,313,475 and 7,134.
/// So the reading is what makes the answer sound and this is what makes it
/// worth anything, and both stand on.
pub(crate) const RESIDENT_HOLD: bool = true;

/// Whether a counter's step is folded into the branch that reads it.
///
/// The fused row steps a register in place and branches on what it wrote,
/// which is one step where an addition, a comparison and a branch were three.
/// A body whose step is folded holds no register for the sum until the branch
/// runs, so this is also the one door through which a reading of that sum can
/// be answered by the wrong number, and turning it off is how a lowering is
/// asked whether the fold is what moved an answer.
pub(crate) const FUSE_COUNTED_BRANCHES: bool = true;

/// Byte alignment every frame slot is rounded up to.
///
/// Sixteen is the widest alignment any PolyASM scalar asks for, so a slot at
/// this alignment holds anything without the layout having to ask what.
pub(crate) const FRAME_ALIGNMENT: u32 = 16;

/// Boundary used for read-only objects at least one such page in size.
///
/// Large immutable arrays are common copy sources. Keeping their first byte
/// at a page boundary avoids a partial leading page on every traversal.
pub(crate) const READONLY_PAGE_ALIGNMENT: u32 = 4096;

/// The symbol prefix an embedder puts its generated lifecycle records under.
///
/// Which prefix that is belongs to the embedder, not to the bytecode format,
/// so a different harness is a flag, with no fork behind it.
pub(crate) const GUEST_PREFIX: &str = "wasm-direct::guest::";

/// The suffix a work's declared manifest bytes are named under.
///
/// A work's five lifecycle roles are records and this is a data object, so
/// the two are spelled apart: a role is entered to run the work, and these
/// bytes are read to describe it. The suffix follows the work's own label, so
/// the object a work declares is `wasm-direct::guest::rpc::http::manifest`
/// for the work `rpc::http`, and one image may carry one declaration per
/// work.
pub(crate) const MANIFEST_KIND: &str = "::manifest";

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
/// The selection below is scalar, so a vectorized loop is one it must stop.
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

/// Plans one body can be selected under before it is stopped.
///
/// The plan decides what lives in a register before an instruction is
/// emitted, so it cannot see how many working registers one selection will
/// need at once. When it promises too many, the file runs out somewhere no
/// eviction can help, and the answer is a narrower plan, with no
/// stop. Six attempts, each withholding one more scratch file's worth,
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
/// widening the spelling cannot reach is stopped where a name is checked.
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

/// Whether a narrowed attempt gives the frame what a register cannot give
/// back.
///
/// On, because the values a turn of a loop carries through and the parameters
/// a file cannot hold above its window are the two things no rung of the
/// narrowing ladder ever reaches otherwise, and a body stopped for them is
/// answered by a trapping stub. It is named so the two arms can be measured
/// against each other on one build, which is how a stop that moves is told
/// apart from an answer that moves.
pub(crate) const NARROWED_FRAMES: bool = true;

/// Whether the plan may seat a value below the bank where no call reaches it.
///
/// A body that calls anything has its plan capped at the fifteen registers a
/// callee gives back, because a seat is held from entry to exit. What the cap
/// leaves unused is the volatile half of the file, and a value no call reaches
/// needs nothing the bank has: seating it there costs the body a promise it
/// makes for nothing and leaves the value it took the seat from in the frame.
///
/// It is named so the two arms can be baked from one emitter on one host,
/// which is the only way the frame traffic it takes back can be told from the
/// noise a second build carries.
pub(crate) const SPARED_SEATS: bool = true;

/// Whether straight-line code can be vectorized.
///
/// Off for the same reason as [`LOOP_VECTORIZATION`].
pub(crate) const SLP_VECTORIZATION: bool = false;

/// Most frame slots one body may keep for values evicted while it is selected.
///
/// A body reserves one slot per field it defines, which is the most it can
/// ever evict; this is only the ceiling, so a pathological body is stopped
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
/// in a stop, which is what a trapping body is: it stops rather than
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

/// The body an emitted image is entered through when nothing names one.
///
/// Empty, because a library of records is entered through none of them and
/// that is the ordinary case for a module this frontend is handed. It is
/// declared here rather than borrowed from another flag's default: the entry
/// flag read [`TARGET_FEATURES`], which is empty for a reason of its own and
/// would have carried a feature string into the entry name the day anybody
/// gave the target one.
pub(crate) const TARGET_ENTRY: &str = "";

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

/// Halves one broad integer is carried in.
///
/// A broad integer is a pair of pairs, so it is counted as one: nothing here
/// writes four down, and a spread width this frontend does not carry is one
/// no arithmetic below reaches for.
///
/// Broad and never quad: every `QUAD_` name in this file is the hundred and
/// twenty-eight bit *float*, which is a pair, and a word that named both
/// would make a census of one read as a census of the other.
///
/// The second spread width and the last. Where it comes from is not a guest
/// that wrote it — LLVM's own expansion of a pair divided by a constant into
/// a multiplication by that constant's reciprocal names this width and
/// nothing else in `core` does. So the shapes it has to answer are the four
/// that expansion writes and not every operation an integer has.
pub(crate) const BROAD_HALVES: u32 = WIDE_HALVES + WIDE_HALVES;

/// The base LLVM states a constant's digits in.
///
/// Ten, and written once. A reading that undoes a printing has to agree with
/// it about the base, and two places naming it are two places that can come
/// to disagree.
pub(crate) const PRINTED_BASE: u8 = 10;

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
