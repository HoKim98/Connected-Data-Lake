//! What this frontend lowers, judged by LLVM's own evaluator.
//!
//! `tests/running.rs` beside this one steps the lowered PolyASM and holds the
//! answer against a number worked out in Rust from what the fixture means.
//! That is a real claim and it has one gap: the number and the lowering are
//! both read off the same reading of the `.ll`. A fixture whose IR says
//! something other than what its author believed leaves a Rust expression
//! agreeing with a lowering that agrees with the same misreading.
//!
//! `lli` closes it. The fixture module is handed to LLVM's own interpreter
//! with a driver that calls the function and prints what comes back, so what
//! the IR means is settled by the project that defines the IR, and this tree
//! gets no say in it. The number counted here is how many arguments the two
//! evaluators answer alike on.
//!
//! # Why a driver rather than the module alone
//!
//! `lli` enters a module at `main`, and these fixtures declare no `main`
//! because a frontend fixture is a body and not a program. So one is written
//! here, appended to the fixture text, and it does nothing but call the named
//! function and print the answer. The fixture text is never altered, which is
//! what keeps the two evaluators reading the same module.

#![feature(const_trait_impl)]

use ::core::num::NonZeroUsize;
use ::std::process::Command;

use ::polyasm_format::{
    decode_container, decode_sections, ir::Program, plugin::Role,
};
use ::polytime_backend_interpret::{
    Environment, InterpretBackend, Reach, Result, Vectors,
};
use ::polytime_core::{
    capability::{Capabilities, Windows},
    environment::{Calling, VectorFile},
    plugin::Guard,
    portable::{
        abi::REGISTER_SET_WIDTH,
        link::{Linkable, link},
    },
};
use ::polytime_frontend_llvm::{
    Frontend, LlvmFrontend, options::LlvmFrontendOptions,
};
use ::wasm_direct_core::primitive::Primitive as _;

/// The evaluator that answers what a module means.
///
/// LLVM's own, so a disagreement is between this frontend and the project
/// that defines the language, and never between two readings this tree made.
const EVALUATOR: &str = "lli";

/// A narrow unsigned multiplication and the overflow flag beside it.
const NARROW_UNSIGNED_MULTIPLY: &str =
    include_str!("fixtures/narrow-unsigned-multiply.ll");

/// Every conversion between a half and an integer, both ways, both signs.
///
/// This image carries no record between those two, so each of the eight is a
/// step and a record: the integer widens into a double by a row and the
/// double narrows to the half by `__truncdfhf2`, or the half widens by
/// `__extendhfdf2` and a row reads that. What the fixture judges is therefore
/// the composition and never the conversion.
const HALF_AND_INTEGER: &str = include_str!("fixtures/half-and-integer.ll");

/// A half divided by a half, which no record of this image answers.
///
/// The one lowering here that stands two values of its own where a callee
/// runs, so what it judges is the seating: the second operand has to survive
/// the first widening and the first widened double has to survive the second.
const HALF_QUOTIENT: &str = include_str!("fixtures/half-quotient.ll");

/// A pair's product and the flag beside it, at both signednesses.
///
/// The flag reads the half of the product the value throws away, so it is the
/// one part of this step no other fixture reaches: `pair-bitwise.ll` judges a
/// pair's low product and says nothing about what stood above it.
const PAIR_PRODUCT_OVERFLOW: &str =
    include_str!("fixtures/pair-product-overflow.ll");

/// Every ordering of two halves, answered a bit at a time.
///
/// A half occupies no PolyASM register, so this frontend carries one in the
/// integer file as the sixteen bits it is. That makes an ordering comparison
/// over halves the one floating operation whose operands are not in the
/// floating file, and a lowering that reached for the floating comparison
/// anyway would name integer register numbers in the other file entirely.
const HALF_ORDERING: &str = include_str!("fixtures/half-ordering.ll");

/// Each of the ten classes a half can be in, asked one at a time.
///
/// Every bound a classification reads is a place in the format, and a half
/// puts those places somewhere a single or a double does not. Asking the ten
/// separately is what tells a bound that moved from a bound that vanished:
/// one wrong boundary shows as one wrong bit and never as a wrong answer
/// somewhere else.
const HALF_CLASS: &str = include_str!("fixtures/half-class.ll");

/// The body `fmaximumf16` is, with the halves carried as their bits.
///
/// The shape that stood behind two of this image's stubs: an unordered
/// comparison, an ordered one, a class test for a negative zero, a sign read
/// off the bits, and a join over four arms. It is one fixture because the
/// five only answer together, and a lowering that got any of them wrong
/// answers the other operand at one of the arguments below.
const HALF_MAXIMUM: &str = include_str!("fixtures/half-maximum.ll");

/// A join over two arms that computed in the floating file.
///
/// A phi seated in a register is written by the edges entering its block, and
/// what an edge writes is a move. PolyASM addresses its register files with
/// the same field and the opcode says which one is meant, so a move spelled
/// for the integer file over a value living in the floating one copies the
/// integer register carrying the same number. Both arms here compute
/// something the other cannot have left behind, so an edge that moved in the
/// wrong file answers whatever the integer register held.
const FLOAT_PHI_EDGE: &str = include_str!("fixtures/float-phi-edge.ll");

/// A double built out of an integer's bits, added, and taken apart again.
///
/// The shape `f64::from_bits` and `f64::to_bits` are, and the one place a
/// value crosses between the two register files without a conversion. Both
/// ends are integers, so the two evaluators are compared on bits and not on
/// two roundings.
const FLOAT_THROUGH_BITS: &str = include_str!("fixtures/float-through-bits.ll");

/// Four folded constants, one per arithmetic spelling that carries one.
const IMMEDIATES: &str = include_str!("fixtures/immediates.ll");

/// A byte search's two halves, asked of a register built out of one word.
///
/// The shape a packed string search is written as: eight bytes laid into the
/// low lanes of a sixteen-lane register, compared against a zeroed one, and
/// the answer gathered a bit per lane. `lanes_that_agree` asks the equality
/// and `lanes_that_differ` asks its negation, which PolyASM has no row for
/// and this frontend spells as the equality's gather with every lane flipped.
/// Both are asked because the flip is only right if it leaves the eight lanes
/// nothing was laid into agreeing with zero, and a mask alone cannot tell a
/// flip that reached too far from one that reached far enough.
///
/// `lowest_lane_that_differs` reads the gather as a place, which is what a
/// search answers, and it is the record that sees a bit above the sixteen
/// lanes at all: a word with no byte in it leaves the gather empty and the
/// place at the register's own width, while one spurious high bit answers a
/// place inside a register where nothing differs.
const LANE_GATHER: &str = include_str!("fixtures/lane-gather.ll");

/// Every word the lane fixtures are asked at.
///
/// A word with no byte in it at all, one whose only byte is the lowest, one
/// whose only byte is the highest that reaches a lane, one byte in the middle
/// alone, a word where every lane carries one, and two patterns whose set
/// lanes are neither a prefix nor a suffix. A gather that numbered the lanes
/// the other way round, that flipped the wrong count of them, or that missed
/// the lanes no byte was laid into answers differently at one of these.
const LANE_PATTERNS: &[&[u64]] = &[
    &[0x0000_0000_0000_0000],
    &[0x0000_0000_0000_0001],
    &[0xff00_0000_0000_0000],
    &[0x0000_0000_ff00_0000],
    &[0xffff_ffff_ffff_ffff],
    &[0x00ff_00ff_00ff_00ff],
    &[0x0102_0000_0304_0000],
];

/// One lane read out of a register, and the byte written into one.
const LANE_SCALAR: &str = include_str!("fixtures/lane-scalar.ll");

/// The two words sixteen lanes are built out of.
///
/// Every byte distinct in the first pair, so a lane answered from one place
/// over is a different number rather than the same one; then a word of one
/// repeated byte beside a word of another, which separates the two halves the
/// register was built from; then a pair whose only set bits stand at the two
/// ends, which is what a lowering reading the whole register instead of one
/// lane answers.
const LANE_WORDS: &[&[u64]] = &[
    &[0x0807_0605_0403_0201, 0x100f_0e0d_0c0b_0a09],
    &[0xaaaa_aaaa_aaaa_aaaa, 0x5555_5555_5555_5555],
    &[0x0000_0000_0000_00ff, 0xff00_0000_0000_0000],
    &[0x0000_0000_0000_0000, 0x0000_0000_0000_0000],
];

/// Every lane a register may name, and two past the end that are cut down.
///
/// All sixteen, because a lane placed one over agrees at fifteen of them and
/// a lane read from the wrong end agrees at the middle one. The two past the
/// end are the fixture's own masking rather than a poisoned read: they say
/// that a lane index a register carries reaches the lane the mask names and
/// not whichever byte of somebody else's frame sits that far along.
const LANE_PLACES: &[&[u64]] = &[
    &[0x0807_0605_0403_0201, 0x100f_0e0d_0c0b_0a09, 0],
    &[0x0807_0605_0403_0201, 0x100f_0e0d_0c0b_0a09, 1],
    &[0x0807_0605_0403_0201, 0x100f_0e0d_0c0b_0a09, 2],
    &[0x0807_0605_0403_0201, 0x100f_0e0d_0c0b_0a09, 3],
    &[0x0807_0605_0403_0201, 0x100f_0e0d_0c0b_0a09, 4],
    &[0x0807_0605_0403_0201, 0x100f_0e0d_0c0b_0a09, 5],
    &[0x0807_0605_0403_0201, 0x100f_0e0d_0c0b_0a09, 6],
    &[0x0807_0605_0403_0201, 0x100f_0e0d_0c0b_0a09, 7],
    &[0x0807_0605_0403_0201, 0x100f_0e0d_0c0b_0a09, 8],
    &[0x0807_0605_0403_0201, 0x100f_0e0d_0c0b_0a09, 9],
    &[0x0807_0605_0403_0201, 0x100f_0e0d_0c0b_0a09, 10],
    &[0x0807_0605_0403_0201, 0x100f_0e0d_0c0b_0a09, 11],
    &[0x0807_0605_0403_0201, 0x100f_0e0d_0c0b_0a09, 12],
    &[0x0807_0605_0403_0201, 0x100f_0e0d_0c0b_0a09, 13],
    &[0x0807_0605_0403_0201, 0x100f_0e0d_0c0b_0a09, 14],
    &[0x0807_0605_0403_0201, 0x100f_0e0d_0c0b_0a09, 15],
    &[0x0807_0605_0403_0201, 0x100f_0e0d_0c0b_0a09, 16],
    &[
        0xaaaa_aaaa_aaaa_aaaa,
        0x5555_5555_5555_5555,
        0xffff_ffff_ffff_ffff,
    ],
];

/// The four divisions of a pair, and the four records they are answered by.
///
/// PolyASM's divide names one register on each side, so a division of two
/// halves is a record this frontend enters rather than a step it spells. The
/// sysroot carries those records for a guest; a fixture carries no sysroot,
/// so the module writes the four itself under the names the convention gives
/// them, and both evaluators read the same four bodies. What the pair is
/// asked about is therefore the entering: whether the four halves reach the
/// record in the order the convention names, whether the answer's halves come
/// back out of the places the record left them, and whether the four
/// operators reach four different records rather than one.
const DIVIDE_PAIR: &str = include_str!("fixtures/divide-pair.ll");

/// Every pair the divisions are asked at.
///
/// The four are the dividend's two halves and the divisor's two, in that
/// order, so a lowering that swapped the two pairs or placed either pair's
/// halves the other way round answers differently here.
///
/// A pair whose halves are both small, one whose dividend lives entirely in
/// the high half, the widest pair over a power of two above the low half, the
/// most negative pair over minus one, a pair divided by nothing at all, and a
/// wide dividend over a narrow divisor.
///
/// All four arrangements of the two signs are asked, and they are what tells
/// the two signed operators apart from each other: a quotient takes the sign
/// both operands agree on and a remainder takes the dividend's, so seven over
/// minus three and minus seven over three answer quotients of the same sign
/// and remainders of opposite ones. An operator sent to the other's record,
/// or a sign put back on by the wrong rule, answers alike at one of those two
/// and differently at the other.
const DIVIDE_PAIR_CASES: &[&[u64]] = &[
    &[0, 0, 1, 0],
    &[7, 0, 3, 0],
    &[7, 0, 0xffff_ffff_ffff_fffd, 0xffff_ffff_ffff_ffff],
    &[0xffff_ffff_ffff_fff9, 0xffff_ffff_ffff_ffff, 3, 0],
    &[
        0xffff_ffff_ffff_fff9,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_fffd,
        0xffff_ffff_ffff_ffff,
    ],
    &[0, 1, 3, 0],
    &[0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff, 0, 1],
    &[
        0,
        0x8000_0000_0000_0000,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
    ],
    &[0, 0, 0, 0],
    &[0xdead_beef_cafe_babe, 0x0123_4567_89ab_cdef, 0xfeed_face, 0],
];

/// The same pairs with the half of the answer to read named beside them.
///
/// The fifth number is read after the division and therefore holds a register
/// while the division's own record runs, which is the only way a caller finds
/// out what its callee did to the saved bank. Both halves are named at every
/// pair, because a bank register lost to the callee reads as whatever the
/// callee left there and one half in two agrees with that by accident.
const DIVIDE_PAIR_ENTERED_CASES: &[&[u64]] = &[
    &[0, 0, 1, 0, 0],
    &[0, 0, 1, 0, 1],
    &[7, 0, 3, 0, 0],
    &[7, 0, 3, 0, 1],
    &[7, 0, 0xffff_ffff_ffff_fffd, 0xffff_ffff_ffff_ffff, 0],
    &[7, 0, 0xffff_ffff_ffff_fffd, 0xffff_ffff_ffff_ffff, 1],
    &[0xffff_ffff_ffff_fff9, 0xffff_ffff_ffff_ffff, 3, 0, 0],
    &[0xffff_ffff_ffff_fff9, 0xffff_ffff_ffff_ffff, 3, 0, 1],
    &[0, 1, 3, 0, 0],
    &[0, 1, 3, 0, 1],
    &[0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff, 0, 1, 0],
    &[0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff, 0, 1, 1],
    &[0, 0, 0, 0, 0],
    &[0, 0, 0, 0, 1],
    &[
        0xdead_beef_cafe_babe,
        0x0123_4567_89ab_cdef,
        0xfeed_face,
        0,
        0,
    ],
    &[
        0xdead_beef_cafe_babe,
        0x0123_4567_89ab_cdef,
        0xfeed_face,
        0,
        1,
    ],
];

/// The same pairs handed to records that differ only in how much they need.
///
/// `DIVIDE_PAIR` asks two questions in one breath: whether four halves reach
/// a record where the convention names them and come back out of the places
/// it left them, and whether a body carrying a hundred and twenty-eight
/// turns over three pairs survives being selected. When it answers otherwise
/// it says nothing about which of the two moved.
///
/// This module asks them apart. Four records take the same two pairs, and
/// every entry calls its record by name rather than reaching it through an
/// operator, so both evaluators enter the same body instead of one of them
/// performing a step natively. The bodies are a hand-back, the other
/// hand-back, an addition, and the long division. Agreement that stops at
/// one rung of that ladder names what ran out.
const PAIR_THROUGH_A_RECORD: &str =
    include_str!("fixtures/pair-through-a-record.ll");

/// Each of the ten classes a quadruple can be in, asked one at a time.
///
/// The width that occupies no floating register at all: a quadruple lies in
/// the integer bank as two halves, so every bound a classification reads is a
/// comparison of two registers and not one instruction, and the sign, the
/// smallest normal, infinity and the quiet bit all stand in the high half.
const QUAD_CLASS: &str = include_str!("fixtures/quad-class.ll");

/// Every quadruple the classification is asked at.
///
/// One value in each of the ten classes and both bounds that separate them.
/// The two halves are the value's own low and high registers, in that order,
/// so a lowering that read the sign or an exponent out of the wrong half
/// answers a different word at one of these rather than at all of them.
const QUAD_CLASSED: &[&[u64]] = &[
    &[0, 0],
    &[0, 0x8000_0000_0000_0000],
    &[1, 0],
    &[1, 0x8000_0000_0000_0000],
    &[0xffff_ffff_ffff_ffff, 0x0000_ffff_ffff_ffff],
    &[0, 0x0001_0000_0000_0000],
    &[0, 0x8001_0000_0000_0000],
    &[0, 0x3fff_0000_0000_0000],
    &[0, 0xbfff_0000_0000_0000],
    &[0xffff_ffff_ffff_ffff, 0x7ffe_ffff_ffff_ffff],
    &[0, 0x7fff_0000_0000_0000],
    &[0, 0xffff_0000_0000_0000],
    &[1, 0x7fff_0000_0000_0000],
    &[0, 0x7fff_8000_0000_0000],
    &[0, 0xffff_8000_0000_0000],
    &[0xffff_ffff_ffff_ffff, 0x7fff_ffff_ffff_ffff],
];

/// Each bitwise step over a pair, asked alone and outside a loop.
///
/// The rung below `PAIR_THROUGH_A_RECORD`'s narrowest red one. That fixture
/// says the wrong answer needs a shift by a computed amount; it does not say
/// whether the shift itself is wrong or whether it is right about the value
/// and wrong about what it left standing. These bodies have one block each.
const PAIR_BITWISE: &str = include_str!("fixtures/pair-bitwise.ll");

/// Every value and shift amount the bitwise pair steps are asked at.
///
/// The third number is a shift amount and every one of them stands below the
/// pair's own width, because LLVM leaves a wider shift poisoned. Nothing,
/// one, the last place inside the low half, the width of a half exactly, one
/// past it, and the highest place there is: a lowering that shifted by the
/// amount less the half's width, that took the boundary the other way round,
/// or that lost the bits crossing between the halves answers differently at
/// one of the six.
const PAIR_BITWISE_CASES: &[&[u64]] = &[
    &[0xdead_beef_cafe_babe, 0x0123_4567_89ab_cdef, 0, 0xfeed_face],
    &[0xdead_beef_cafe_babe, 0x0123_4567_89ab_cdef, 1, 0xfeed_face],
    &[
        0xdead_beef_cafe_babe,
        0x0123_4567_89ab_cdef,
        63,
        0xfeed_face,
    ],
    &[
        0xdead_beef_cafe_babe,
        0x0123_4567_89ab_cdef,
        64,
        0xfeed_face,
    ],
    &[
        0xdead_beef_cafe_babe,
        0x0123_4567_89ab_cdef,
        65,
        0xfeed_face,
    ],
    &[
        0xdead_beef_cafe_babe,
        0x0123_4567_89ab_cdef,
        127,
        0xfeed_face,
    ],
    &[0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff, 0, 0],
    &[0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff, 1, 0],
    &[0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff, 64, 0],
    &[0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff, 127, 0],
    &[0, 0x8000_0000_0000_0000, 1, 0xffff_ffff_ffff_ffff],
    &[0, 0x8000_0000_0000_0000, 64, 0xffff_ffff_ffff_ffff],
    &[1, 0, 0, 1],
    &[1, 0, 63, 1],
    &[1, 0, 64, 1],
];

/// A comparison made before a loop and read after it.
const COMPARISON_PAST_A_LOOP: &str =
    include_str!("fixtures/comparison-past-a-loop.ll");

/// Two numbers and how many turns the loop between the readings takes.
///
/// The signs are asked in all four arrangements, because a bit that did not
/// survive the loop reads as whatever took its register and one arrangement
/// in four agrees with that by accident. One turn and several are both asked:
/// a value a single turn leaves standing is one several turns may not.
const COMPARISON_CASES: &[&[u64]] = &[
    &[3, 5, 1],
    &[3, 5, 4],
    &[0xffff_ffff_ffff_fffd, 5, 4],
    &[3, 0xffff_ffff_ffff_fffb, 4],
    &[0xffff_ffff_ffff_fffd, 0xffff_ffff_ffff_fffb, 4],
];

/// Every ordering two pairs of halves can be asked, and both equalities.
///
/// The seven predicates this tree never spelled at this width, and the three
/// it spelled only where one leg of the ring they share was unreachable. The
/// fixture's own comment says which was which and why each argument below is
/// asked.
const WIDE_COMPARISON: &str = include_str!("fixtures/wide-comparison.ll");

/// Two pairs of halves, arranged so no leg of a wide comparison is dead.
///
/// The four numbers are the left pair's low half, its high half, and the
/// right pair's two in the same order, so a lowering that read a pair's
/// halves the other way round, or that took the right pair for the left one,
/// answers differently here.
///
/// Equal pairs come first, because they are the argument at which an ordering
/// and its negation must be told apart by the flip alone. Then pairs whose
/// high halves agree and whose low halves do not, which is the only place the
/// low leg decides anything: one of them puts the two low halves either side
/// of a word's own sign bit, and it is the single argument in this table that
/// tells a low half compared as an unsigned word from one compared as a
/// signed one. Then pairs whose high halves differ, at high halves whose top
/// bits agree and at high halves whose top bits do not, which is what tells
/// the signed ring from the unsigned one. The pair either side of the low
/// half's whole range is asked both ways round, because a lowering that
/// answered out of the low halves alone agrees with one of the two.
const WIDE_COMPARISON_CASES: &[&[u64]] = &[
    &[0, 0, 0, 0],
    &[7, 3, 7, 3],
    &[
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
    ],
    &[7, 3, 9, 3],
    &[9, 3, 7, 3],
    &[0x8000_0000_0000_0000, 3, 1, 3],
    &[1, 3, 0x8000_0000_0000_0000, 3],
    &[
        0x8000_0000_0000_0000,
        0xffff_ffff_ffff_ffff,
        1,
        0xffff_ffff_ffff_ffff,
    ],
    &[0, 5, 0, 3],
    &[0, 3, 0, 5],
    &[0, 0x8000_0000_0000_0000, 0, 0],
    &[0, 0, 0, 0x8000_0000_0000_0000],
    &[0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff, 0, 0],
    &[0xffff_ffff_ffff_ffff, 0, 0, 1],
    &[0, 1, 0xffff_ffff_ffff_ffff, 0],
];

/// The four bit-counting intrinsics, at a narrow width, a word and a pair.
///
/// Eleven of the twelve were never spelled in any fixture. The twelfth,
/// `cttz` at a word, stands in two lane gathers where its argument is always
/// a mask of sixteen bits in a word's low half, so even that one is judged
/// over a sixteenth of the range it is written for.
const COUNTED_BITS: &str = include_str!("fixtures/counted-bits.ll");

/// One narrow value, at every place a bit-counting loop can stop.
///
/// Zero, because the flag beside each count says zero is not poison and a
/// loop with no test for an empty operand has to answer the width there. One
/// and the top bit alone, which are the two ends the two directions start
/// from. Every bit set, where both directions answer zero and a population
/// answers the width. Then values whose set bits stand away from both ends,
/// which is where a loop that stopped one turn early or late shows.
const COUNTED_NARROW_WORDS: &[&[u64]] = &[
    &[0],
    &[1],
    &[0x8000_0000],
    &[0xffff_ffff],
    &[0x0f0f_0f0f],
    &[0x0000_ff00],
    &[0x8000_0001],
    &[0x0001_0000],
];

/// The same places at the width of a whole register.
///
/// Asked apart from the narrow ones because a loop written for a word and
/// entered at a narrow width answers thirty-two too many, and one written for
/// a narrow width and entered at a word's stops halfway; the two faults are
/// invisible to each other and each shows only at its own width.
const COUNTED_WORDS: &[&[u64]] = &[
    &[0],
    &[1],
    &[0x8000_0000_0000_0000],
    &[0xffff_ffff_ffff_ffff],
    &[0x0f0f_0f0f_0f0f_0f0f],
    &[0x0000_0000_ffff_0000],
    &[0xdead_beef_cafe_babe],
    &[0x0000_0000_0000_0100],
];

/// A pair's two halves, arranged so the join between them decides.
///
/// The low half alone, the high half alone, and both, because a count over a
/// pair enters its second half only when the first is empty and a body that
/// got that backwards answers the other half's count. Each half is asked at
/// its own top bit and at its own lowest, which are the two places a leading
/// count and a trailing one disagree about which half they are in.
const COUNTED_PAIRS: &[&[u64]] = &[
    &[0, 0],
    &[1, 0],
    &[0, 1],
    &[0x8000_0000_0000_0000, 0],
    &[0, 0x8000_0000_0000_0000],
    &[0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff],
    &[0xdead_beef_cafe_babe, 0x0123_4567_89ab_cdef],
    &[0, 0x0f0f_0f0f_0f0f_0f0f],
    &[0x0f0f_0f0f_0f0f_0f0f, 0],
];

/// Choosing between two values and funnelling across two, at two widths.
///
/// Neither family was ever spelled at a pair. `smin` and `smax` were never
/// spelled at a word either, and `fshl` and `fshr` stood nowhere at all.
const WIDE_CHOICES: &str = include_str!("fixtures/wide-choices.ll");

/// Two words, arranged so a signed choice and an unsigned one differ.
///
/// The pairs where one value has its top bit set and the other does not are
/// the only place the two signednesses answer differently, and both orders of
/// each are asked because a choice that always answered its first operand
/// agrees with one of the two.
const WORD_CHOICES: &[&[u64]] = &[
    &[0, 0],
    &[1, 2],
    &[2, 1],
    &[0xffff_ffff_ffff_ffff, 1],
    &[1, 0xffff_ffff_ffff_ffff],
    &[0x8000_0000_0000_0000, 1],
    &[1, 0x8000_0000_0000_0000],
    &[0x8000_0000_0000_0000, 0x7fff_ffff_ffff_ffff],
    &[0xffff_ffff_ffff_ffff, 0x8000_0000_0000_0000],
];

/// Two words to funnel across and how far.
///
/// The two values are named high first, which is the order the intrinsic
/// names them in, so a body that took them the other way round answers the
/// two halves swapped. The amounts are nothing, one, a half of the width,
/// one short of the width, the width itself and past it: the intrinsic reads
/// its amount modulo the width, so the last two answer what the first two do
/// and a body that shifted by the amount as given answers zero there instead.
const WORD_FUNNELS: &[&[u64]] = &[
    &[0xdead_beef_cafe_babe, 0x0123_4567_89ab_cdef, 0],
    &[0xdead_beef_cafe_babe, 0x0123_4567_89ab_cdef, 1],
    &[0xdead_beef_cafe_babe, 0x0123_4567_89ab_cdef, 31],
    &[0xdead_beef_cafe_babe, 0x0123_4567_89ab_cdef, 32],
    &[0xdead_beef_cafe_babe, 0x0123_4567_89ab_cdef, 63],
    &[0xdead_beef_cafe_babe, 0x0123_4567_89ab_cdef, 64],
    &[0xdead_beef_cafe_babe, 0x0123_4567_89ab_cdef, 65],
    &[0xdead_beef_cafe_babe, 0x0123_4567_89ab_cdef, 127],
    &[0xffff_ffff_ffff_ffff, 0, 8],
    &[0, 0xffff_ffff_ffff_ffff, 8],
];

/// Two pairs to funnel across and how far.
///
/// The same amounts as at a word and the two the width of a pair adds: a
/// half's width, where the answer's every half is built out of a different
/// operand half, and the whole pair's width, where the amount folds back to
/// nothing. Every argument is asked at both halves of the answer, because a
/// funnel that reached one half from the right place and the other from the
/// wrong one is right in exactly one of the two entries.
const PAIR_FUNNELS: &[&[u64]] = &[
    &[
        0xdead_beef_cafe_babe,
        0x0123_4567_89ab_cdef,
        0xfeed_face_0bad_f00d,
        0x5555_5555_aaaa_aaaa,
        0,
    ],
    &[
        0xdead_beef_cafe_babe,
        0x0123_4567_89ab_cdef,
        0xfeed_face_0bad_f00d,
        0x5555_5555_aaaa_aaaa,
        1,
    ],
    &[
        0xdead_beef_cafe_babe,
        0x0123_4567_89ab_cdef,
        0xfeed_face_0bad_f00d,
        0x5555_5555_aaaa_aaaa,
        63,
    ],
    &[
        0xdead_beef_cafe_babe,
        0x0123_4567_89ab_cdef,
        0xfeed_face_0bad_f00d,
        0x5555_5555_aaaa_aaaa,
        64,
    ],
    &[
        0xdead_beef_cafe_babe,
        0x0123_4567_89ab_cdef,
        0xfeed_face_0bad_f00d,
        0x5555_5555_aaaa_aaaa,
        65,
    ],
    &[
        0xdead_beef_cafe_babe,
        0x0123_4567_89ab_cdef,
        0xfeed_face_0bad_f00d,
        0x5555_5555_aaaa_aaaa,
        127,
    ],
    &[
        0xdead_beef_cafe_babe,
        0x0123_4567_89ab_cdef,
        0xfeed_face_0bad_f00d,
        0x5555_5555_aaaa_aaaa,
        128,
    ],
    &[
        0xdead_beef_cafe_babe,
        0x0123_4567_89ab_cdef,
        0xfeed_face_0bad_f00d,
        0x5555_5555_aaaa_aaaa,
        129,
    ],
    &[0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff, 0, 0, 8],
    &[0, 0, 0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff, 8],
];

/// Division, the signed shift, the narrow exclusive disjunction and `freeze`.
///
/// Every one of them is a row this frontend emits directly, and the census
/// finds none of them in any fixture at the width the row is for: division
/// stands only at a pair, where a record answers it; the signed shift stands
/// only at a pair, where two halves answer it; the exclusive disjunction
/// stands at every width but a narrow one; and `freeze` stands nowhere.
const PLAIN_ARITHMETIC: &str = include_str!("fixtures/plain-arithmetic.ll");

/// A dividend and a divisor, narrow, at all four arrangements of the signs.
///
/// No divisor is zero and the most negative value is never divided by minus
/// one, because LLVM leaves both undefined and a fixture that asked one would
/// be comparing two evaluators' guesses. The most negative value is divided
/// by three, which is the argument at which a signed row reached for by an
/// unsigned spelling answers something enormous.
const DIVIDED_NARROW: &[&[u64]] = &[
    &[0, 1],
    &[7, 3],
    &[7, 0xffff_fffd],
    &[0xffff_fff9, 3],
    &[0xffff_fff9, 0xffff_fffd],
    &[0x8000_0000, 3],
    &[0x7fff_ffff, 2],
    &[0xffff_ffff, 2],
    &[1000, 7],
    &[6, 6],
];

/// The same arrangements at the width of a whole register.
const DIVIDED_WORDS: &[&[u64]] = &[
    &[0, 1],
    &[7, 3],
    &[7, 0xffff_ffff_ffff_fffd],
    &[0xffff_ffff_ffff_fff9, 3],
    &[0xffff_ffff_ffff_fff9, 0xffff_ffff_ffff_fffd],
    &[0x8000_0000_0000_0000, 3],
    &[0x7fff_ffff_ffff_ffff, 2],
    &[0xffff_ffff_ffff_ffff, 2],
    &[1000, 7],
    &[0xdead_beef_cafe_babe, 0xfeed_face],
];

/// A narrow value and how far to shift it down with its sign.
///
/// The amounts stop one short of the width, because a shift by the width or
/// more is poison and neither evaluator owes an answer there. Values with the
/// top bit set are what tell a fill from the sign from a fill from nothing:
/// where the top bit is clear the two spellings answer alike.
const SIGNED_SHIFTS_NARROW: &[&[u64]] = &[
    &[0x8000_0000, 0],
    &[0x8000_0000, 1],
    &[0x8000_0000, 31],
    &[0x7fff_ffff, 1],
    &[0xffff_ffff, 31],
    &[0x0f0f_0f0f, 4],
    &[0xf0f0_f0f0, 4],
    &[1, 0],
];

/// The same amounts at the width of a whole register.
const SIGNED_SHIFTS_WORDS: &[&[u64]] = &[
    &[0x8000_0000_0000_0000, 0],
    &[0x8000_0000_0000_0000, 1],
    &[0x8000_0000_0000_0000, 63],
    &[0x7fff_ffff_ffff_ffff, 1],
    &[0xffff_ffff_ffff_ffff, 63],
    &[0x0f0f_0f0f_0f0f_0f0f, 4],
    &[0xf0f0_f0f0_f0f0_f0f0, 4],
    &[1, 0],
];

/// Two narrow values whose disagreeing bits are the answer.
const EXCLUSIVE_NARROW: &[&[u64]] = &[
    &[0, 0],
    &[0xffff_ffff, 0],
    &[0xffff_ffff, 0xffff_ffff],
    &[0x0f0f_0f0f, 0xf0f0_f0f0],
    &[0xdead_beef, 0xcafe_babe],
    &[1, 0x8000_0000],
];

/// One value, which `freeze` has to hand back unchanged.
const FROZEN_WORDS: &[&[u64]] = &[
    &[0],
    &[1],
    &[0xffff_ffff_ffff_ffff],
    &[0x8000_0000_0000_0000],
    &[0xdead_beef_cafe_babe],
];

/// The same at a narrow width.
const FROZEN_NARROW: &[&[u64]] =
    &[&[0], &[1], &[0xffff_ffff], &[0x8000_0000], &[0xdead_beef]];

/// The two guarded arms, entered with the register file already full.
///
/// The byte reversal of a pair and the conversion between a pair and a pair
/// each carry a guard against an eviction, and neither guard moved the count
/// when it went in. The fixtures that reach those two arms build one pair out
/// of two arguments, so nothing was ever evicted there and the guard had
/// nothing to guard against. These build five overlapping pairs, read all of
/// them after the arm has run, and enter it with more halves live than the
/// file holds.
const CROWDED_PAIRS: &str = include_str!("fixtures/crowded-pairs.ll");

/// Five words that make five overlapping pairs.
///
/// Each argument stands in two pairs, so a half read out of the wrong pair
/// answers a neighbour's value and never a value nothing carried. The values
/// are chosen to have no bits in common with each other, because a sum of
/// five pairs whose halves overlap is where a lost half hides best: the last
/// argument is the one where every pair is either every bit or nothing, which
/// is the only place a carry between the halves crosses at all.
const CROWDED_WORDS: &[&[u64]] = &[
    &[1, 2, 4, 8, 16],
    &[
        0xdead_beef_cafe_babe,
        0x0123_4567_89ab_cdef,
        0xfeed_face_0bad_f00d,
        0x5555_5555_aaaa_aaaa,
        0x0f0f_0f0f_f0f0_f0f0,
    ],
    &[0, 0, 0, 0, 1],
    &[
        0xffff_ffff_ffff_ffff,
        0,
        0xffff_ffff_ffff_ffff,
        0,
        0xffff_ffff_ffff_ffff,
    ],
    &[
        0x8000_0000_0000_0000,
        0x8000_0000_0000_0000,
        0x8000_0000_0000_0000,
        0x8000_0000_0000_0000,
        0x8000_0000_0000_0000,
    ],
    &[
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
    ],
];

/// A struct holding a struct, built and taken apart a field at a time.
const NESTED_AGGREGATE: &str = include_str!("fixtures/nested-aggregate.ll");

/// A pair with one field in each register file, built, called for and read.
///
/// Every aggregate this tree had judged carried integers only, so each field
/// was copied with the integer file's move and the copy was right by
/// accident. A pair whose first field is a double is the shape that tells
/// the two apart: a move spelled for the integer file over a value living in
/// the floating one copies the integer register carrying the same number,
/// which answers whatever whole number sat beside the double.
///
/// The call bodies ask the same question at the boundary. A call's arguments
/// were placed in the file each one lives in and its *answer* was taken out
/// of the integer file whatever it was, so a body reading back a `double` a
/// record answered read the integer register numbered zero. Both fixtures
/// answer the double as its bits, so the two evaluators are compared on a
/// pattern and never on two roundings.
const CROSSING_AGGREGATE: &str = include_str!("fixtures/crossing-aggregate.ll");

/// Every pair of a double's bits and a whole number the crossing is asked at.
///
/// A zero, a one, both signs of an ordinary value, an infinity and a NaN, and
/// a second number that is never the first, so a field read out of the
/// neighbouring register answers differently at every one of them.
const CROSSING_CASES: &[&[u64]] = &[
    &[0x0000_0000_0000_0000, 0x0123_4567_89ab_cdef],
    &[0x3ff0_0000_0000_0000, 0x0000_0000_0000_0001],
    &[0xbff0_0000_0000_0000, 0xffff_ffff_ffff_ffff],
    &[0x4009_21fb_5444_2d18, 0x7fff_ffff_ffff_ffff],
    &[0x7ff0_0000_0000_0000, 0x8000_0000_0000_0000],
    &[0x7ff8_0000_0000_0000, 0x0000_0000_dead_beef],
];

/// A join whose other arm carries poison.
const POISON_PHI: &str = include_str!("fixtures/poison-phi.ll");

/// Every body whose answer is one of two values a condition picks between.
///
/// A `select`, the four minimum and maximum intrinsics, a magnitude, and the
/// four saturating additions and subtractions. They are one fixture because
/// they lower to one instruction between them: PolyASM spells the choice as
/// `XSelect`, and a lowering that put the two arms in the other order, or
/// that read the condition as the value, answers the other arm at every
/// argument where the two differ. The arguments below are chosen so that they
/// always differ.
const CHOSEN_AND_SATURATED: &str =
    include_str!("fixtures/chosen-and-saturated.ll");

/// A sixty-four bit multiplication and the overflow flag beside it.
///
/// The narrow fixture above widens its operands and multiplies them in one
/// register, which a sixty-four bit multiplication has no room for: its
/// product is a hundred and twenty-eight bits and the flag is whether the
/// high half says anything. So this is the one that reaches PolyASM's
/// full-width multiplication, and the arguments are chosen so that a lowering
/// which kept only the low half, or which read the high half unsigned where
/// the operation is signed, answers a flag of zero where LLVM answers one.
const WIDE_MULTIPLY_OVERFLOW: &str =
    include_str!("fixtures/wide-multiply-overflow.ll");

/// Arithmetic and ordered comparison in the other register file.
///
/// Every body here reads its operands from the floating file and four of them
/// answer into the integer one, which is the pairing `FSelect32`'s registry
/// row is named after. Nothing in this fixture is judged at all unless the
/// environment carries a floating file: a step naming a floating slot is
/// refused, the refusal reaches no answer, and a wrong lowering of `fadd` is
/// as green as a right one.
///
/// The cases carry the bits and not the numbers. Zero, one, a negative, a
/// value that is not a whole number, both infinities and a NaN, so that a
/// comparison folded the wrong way round, a sign taken from the wrong
/// operand, or an unordered pair answered as ordered shows at one of them.
const FLOATING: &str = include_str!("fixtures/floating.ll");

/// Arithmetic on a value two registers wide.
///
/// The three steps PolyASM spells for it, reached the way a guest reaches
/// them: `Xadd128` and `Xsub128` take two halves in each hand and answer two,
/// and `XMulHi64U` keeps the half of a product that a single register has no
/// room for. The lane emits all three for every `i128` a guest adds,
/// subtracts or multiplies, and nothing walks any of them, which leaves every
/// one of those green for want of anything that runs it.
///
/// Each body takes its operands a register wide and widens them, so the cases
/// remain the arguments this harness passes while the arithmetic underneath is
/// twice that. Both halves of each answer are asked for, because
/// a lowering that dropped the carry answers the low half correctly and the
/// high half as zero.
const WIDE_SCALAR: &str = include_str!("fixtures/wide-scalar.ll");

/// Every pair a call answering two registers is asked at.
///
/// A record returning a pair places both halves, and a caller that read only
/// the first went on to look for the value as a constant it could fold. So
/// every case here is one whose high half says something: a product of two
/// signed values wide enough to fill it, both signs, and the two arguments
/// whose product is exactly a power of two so that a half read from the
/// wrong register answers zero where the other answers one.
const WIDE_ANSWERS: &[&[u64]] = &[
    &[0, 0],
    &[3, 7],
    &[0xffff_ffff, 0xffff_ffff],
    &[0x1_0000_0000, 0x1_0000_0000],
    &[0xffff_ffff_ffff_ffff, 2],
    &[0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff],
    &[0x8000_0000_0000_0000, 2],
    &[0x7fff_ffff_ffff_ffff, 0x7fff_ffff_ffff_ffff],
];

/// Every pair the magnitude of a wide difference is asked at.
///
/// A pair's sign is its high half's alone, so the two arguments that matter
/// most are the ones where the halves disagree: a difference of two to the
/// sixty-third is positive with the low half's top bit set, and its negation
/// is negative with the same low half. A lowering that read the low half's
/// sign negates the first and answers the second unchanged, and both are
/// wrong by exactly the sign.
///
/// The rest walk the borrow. A negation of a pair whose low half is not zero
/// borrows out of the high half and one whose low half is zero does not, so a
/// negation done a half at a time without the borrow answers the low half
/// correctly at every one of them and the high half correctly at none.
const WIDE_MAGNITUDES: &[&[u64]] = &[
    &[0, 0],
    &[3, 7],
    &[7, 3],
    &[0xffff_ffff_ffff_ffff, 1],
    &[1, 0xffff_ffff_ffff_ffff],
    &[0x8000_0000_0000_0000, 0x7fff_ffff_ffff_ffff],
    &[0x7fff_ffff_ffff_ffff, 0x8000_0000_0000_0000],
    &[0, 0x8000_0000_0000_0000],
    &[0x8000_0000_0000_0000, 0],
    &[0x8000_0000_0000_0000, 0x8000_0000_0000_0000],
];

/// Bit-level operations on a value two registers wide.
///
/// Every body builds its pair out of the two arguments, the first standing as
/// the low half and the second as the high one, so a lowering that mistook
/// one half for the other is visible in the answer and not only in the
/// arithmetic underneath.
const WIDE_BITS: &str = include_str!("fixtures/wide-bits.ll");

/// Every pair the byte reversals are asked at.
///
/// Reversing a pair exchanges its halves as well as reversing each, so a
/// lowering that reversed each half where it stood answers correctly at a
/// pair whose halves are equal and wrongly at every other. The pairs are
/// therefore all unequal, and the two that carry a half of nothing at all
/// separate an exchange that did not happen from one that happened twice: a
/// reversal that stayed put answers all ones where the exchange answers
/// nothing.
///
/// One pair holds a single bit in its lowest byte, which reversal carries to
/// the highest byte of the other half, so a lowering that reversed the halves
/// but not the bytes within them answers zero in the half the bit ends in.
const WIDE_BIT_PAIRS: &[&[u64]] = &[
    &[0, 0],
    &[0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210],
    &[0xffff_ffff_ffff_ffff, 0],
    &[0, 0xffff_ffff_ffff_ffff],
    &[1, 0],
    &[0, 1],
    &[0xdead_beef_cafe_babe, 0x0011_2233_4455_6677],
];

/// The six arithmetic intrinsics that carry a flag out of a wide operation.
///
/// Each body builds two pairs out of its four arguments and asks one
/// intrinsic. The four `with.overflow` bodies come in twos, one reading the
/// flag and one reading a half of the value, because those two answers leave
/// the selection as three registers under one name and a lowering that
/// published them in another order answers the flag where the value stands.
/// The two saturating bodies read both halves, because saturation replaces
/// the whole pair and a lowering that clamped one half answers the other
/// correctly at every argument.
const WIDE_OVERFLOW: &str = include_str!("fixtures/wide-overflow.ll");

/// Every pair of pairs the six are asked at.
///
/// The four numbers are the first pair's two halves and the second pair's, in
/// that order. A sum that carries between the halves but not out of the pair
/// separates a flag read from the low half's carry from one read of the whole;
/// the widest pair and one more, and the most negative pair less one, are the
/// two ends each reading of overflow has to find; and a pair whose high halves
/// are equal is where a wide comparison that stopped at the high half answers
/// wrongly.
///
/// All four sign arrangements are asked, because a signed overflow is decided
/// by three sign bits and a conjunction taken of the wrong two agrees with the
/// right one at some of the four.
const WIDE_OVERFLOW_PAIRS: &[&[u64]] = &[
    &[0, 0, 0, 0],
    &[7, 0, 3, 0],
    &[3, 0, 7, 0],
    &[0xffff_ffff_ffff_ffff, 0, 1, 0],
    &[0, 1, 1, 0],
    &[0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff, 1, 0],
    &[0xffff_ffff_ffff_ffff, 0x7fff_ffff_ffff_ffff, 1, 0],
    &[0, 0x8000_0000_0000_0000, 1, 0],
    &[0, 0x8000_0000_0000_0000, 0, 0x8000_0000_0000_0000],
    &[0xffff_ffff_ffff_fffd, 0xffff_ffff_ffff_ffff, 3, 0],
    &[7, 0x0123_4567_89ab_cdef, 3, 0x0123_4567_89ab_cdef],
    &[
        0xdead_beef_cafe_babe,
        0x0123_4567_89ab_cdef,
        0xfeed_face_dead_beef,
        0x89ab_cdef_0123_4567,
    ],
];

/// Every operator on a quadruple float, and the records one is answered by.
///
/// A quadruple has no PolyASM register, so its arithmetic and its conversions
/// are records this frontend enters rather than steps it spells. The sysroot
/// carries those records for a guest; a fixture carries no sysroot, so the
/// module writes them itself under the names the convention gives them, and
/// each is written as an exact function of the operands' bits so that both
/// evaluators compute the same number without either of them rounding.
///
/// So what is asked here is the placement, and between the bodies it is asked
/// at every arrangement the convention names: two halves in each hand, a
/// floating argument answered as two integer halves, two integer halves
/// answered in the floating file, and one register each way. The last two are
/// the ones a census cannot see at all: a record whose argument or whose
/// answer is in the other file lowers, links and runs whichever file it is
/// read from, and answers whatever the register carrying the same number
/// happened to hold.
///
/// The negation is the one body whose answer is its real one. Turning a sign
/// over reads no other bit and rounds nothing, so this lane spells it and
/// both evaluators are held to the format itself.
const QUAD_RECORDS: &str = include_str!("fixtures/quad-records.ll");

/// The fourteen records the selection spells that nothing had ever entered.
///
/// `QUAD_RECORDS` above walks a quadruple's arithmetic, its orderings and its
/// conversions against a word or a double. Every other crossing the selection
/// names — a half or a single on the quadruple's other side, a pair read
/// without its sign, a pair against single precision — is a record no fixture
/// in this tree carried, so fourteen names were spelled by the lowering and
/// never lowered, never linked, never stepped and never held against the
/// evaluator. A family whose every body is unwritten has not been judged
/// leniently; it has not been judged.
///
/// The host backend enters each of the fourteen by the name this frontend
/// enters it by, which is the whole reason a fixture can judge them
/// (`benchmarks/progressing/agent-llvm-unentered-records.sh`). The one name
/// that stays outside is `__divhf3`: the backend widens a half's quotient to
/// single precision and narrows it back rather than entering a record, so the
/// two evaluators would not walk the same body and the disagreement would be
/// about the backend's route rather than about this lowering.
const QUAD_CROSSINGS: &str = include_str!("fixtures/quad-crossings.ll");

/// Every pair of quadruples the four arithmetic operators are asked at.
///
/// The four numbers are the first quadruple's two halves and the second's, in
/// that order, so a lowering that swapped the two values or either value's
/// halves answers differently at every case but the first.
///
/// The four bodies the module writes are addition, subtraction, exclusive or
/// and disjunction of the operands' bits, which is what makes an operator sent
/// to another's record visible: the cases are chosen so that no two of the
/// four agree. One case carries out of the low half, which separates a pair
/// entered as two halves from one entered as a half and whatever stood beside
/// it, and one has both signs set.
const QUAD_PAIRS: &[&[u64]] = &[
    &[0, 0, 0, 0],
    &[3, 0, 5, 0],
    &[1, 0, 0, 1],
    &[0xffff_ffff_ffff_ffff, 0, 1, 0],
    &[0, 0x8000_0000_0000_0000, 0, 0x8000_0000_0000_0000],
    &[
        0x0123_4567_89ab_cdef,
        0x1122_3344_5566_7788,
        0xfedc_ba98_7654_3210,
        0x99aa_bbcc_ddee_ff00,
    ],
];

/// Every pair of quadruples the twelve orderings are asked at.
///
/// The records this module writes rank a quadruple by its low half read as a
/// whole number, and call a pair unordered when either high half carries its
/// lowest bit. Neither is what the format says and neither has to be: what a
/// comparison of quadruples reaches is a record, both evaluators reach the
/// same one, and what is judged is which record each predicate reaches and
/// which way the number it answers is then read.
///
/// So the cases walk all four arrangements the convention distinguishes:
/// below, above, equal, and unordered. Unordered is asked three times, once
/// for each operand alone and once for both, because a lowering that read the
/// unordered answer off the wrong operand agrees wherever both are alike.
/// Both signs of the ranking are asked, because a signed reading of the
/// record's answer and an unsigned one agree at every pair of positives.
const QUAD_ORDERINGS: &[&[u64]] = &[
    &[0, 0, 0, 0],
    &[3, 0, 5, 0],
    &[5, 0, 3, 0],
    &[5, 0, 5, 0],
    &[3, 1, 5, 0],
    &[3, 0, 5, 1],
    &[3, 1, 5, 1],
    &[5, 1, 5, 1],
    &[0xffff_ffff_ffff_fffb, 0, 3, 0],
    &[3, 0, 0xffff_ffff_ffff_fffb, 0],
    &[0xffff_ffff_ffff_fffb, 0, 0xffff_ffff_ffff_fffb, 0],
];

/// Every quadruple the one-operand bodies are asked at.
///
/// The two numbers are the low half and the high one. A negation turns over
/// one bit of the high half and nothing else, so a zero and a negative zero
/// are the pair that separates a negation that reached the low half, and a
/// value whose every bit below the sign is set is the one that separates a
/// mask complemented from the magnitude from one that cleared the sign.
const QUAD_VALUES: &[&[u64]] = &[
    &[0, 0],
    &[0, 0x8000_0000_0000_0000],
    &[1, 0],
    &[0x0123_4567_89ab_cdef, 0x3fff_0000_0000_0000],
    &[0xffff_ffff_ffff_ffff, 0x7fff_ffff_ffff_ffff],
    &[0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff],
];

/// Every register the bodies taking one are asked at.
///
/// Read as a double's bits by the widening bodies and as a whole number by
/// the reading ones, so the patterns are the ones both readings say something
/// about: nothing, a small number, both signs, and the three doubles no
/// integer holds.
const QUAD_WORDS: &[&[u64]] = &[
    &[0],
    &[7],
    &[ONE],
    &[MINUS_THREE],
    &[INFINITE],
    &[NOT_A_NUMBER],
    &[MINUS_ZERO],
    &[0xffff_ffff_ffff_ffff],
];

/// Every single the crossing records are asked at, as its bits.
///
/// What a crossing record answers here is an exact function of its argument's
/// bits, so these are not chosen for what they round to. They are chosen for
/// where their bits stand: each pattern fills a different quarter of the
/// word, so a record handed the register beside the one the caller meant, or
/// one that answered a pair's low half and left its high half standing,
/// answers a number no other case holds. The two zeroes stay because a body
/// whose answer is its argument moved is the one body every misplacement
/// agrees about at zero, and a judgement that asked only there would call
/// them all right.
const CROSSED_SINGLES: &[&[u64]] = &[
    &[0x0000_0000],
    &[0x8000_0000],
    &[0x3f80_0000],
    &[0xbf80_0000],
    &[0x4048_0000],
    &[0x7f80_0000],
    &[0x7fc0_0000],
    &[0x0123_4567],
    &[0xffff_ffff],
];

/// Every half the crossing records are asked at, as its bits in a word.
///
/// A half occupies no register of its own, so it reaches the widening record
/// as the sixteen bits it is, carried in the integer file. These separate the
/// three ways that carrying goes wrong: a pattern whose high byte is zero
/// against one whose low byte is, so a lowering that cut the half at the
/// wrong end answers the other; the two zeroes, which every misplacement
/// agrees at; and a pattern filling both bytes, which is the one a lowering
/// that sign-extended where it should have widened without a sign differs at.
const CROSSED_HALVES: &[&[u64]] = &[
    &[0x0000],
    &[0x8000],
    &[0x3c00],
    &[0xbc00],
    &[0x00ff],
    &[0xff00],
    &[0x7bff],
    &[0xffff],
];

/// Which of the ten classes `llvm.is.fpclass` names a float is in.
///
/// Two bodies ask about every class one at a time and pack the ten answers
/// into one word, so a lowering that put a class at another's place answers a
/// different word at whichever value stands in either. Three more ask the way
/// a guest asks: a whole class mask at once, which is what Rust's own
/// `is_nan`, `is_finite` and `is_normal` compile to.
const FLOATING_CLASS: &str = include_str!("fixtures/floating-class.ll");

/// Every double-precision bit pattern the classes are asked at.
///
/// One of each class and both signs, and the three magnitudes where two
/// classes meet: the largest subnormal, the smallest normal and the largest
/// finite value. A classification that read its bounds one place out answers
/// the neighbouring class at one of those three and nowhere else.
const CLASSED_DOUBLES: &[&[u64]] = &[
    &[0x0000_0000_0000_0000],
    &[0x8000_0000_0000_0000],
    &[0x3ff0_0000_0000_0000],
    &[0xbff0_0000_0000_0000],
    &[0x0000_0000_0000_0001],
    &[0x8000_0000_0000_0001],
    &[0x000f_ffff_ffff_ffff],
    &[0x0010_0000_0000_0000],
    &[0x7fef_ffff_ffff_ffff],
    &[0xffef_ffff_ffff_ffff],
    &[0x7ff0_0000_0000_0000],
    &[0xfff0_0000_0000_0000],
    &[0x7ff8_0000_0000_0000],
    &[0xfff8_0000_0000_0000],
    &[0x7ff0_0000_0000_0001],
];

/// The same patterns at single precision.
const CLASSED_SINGLES: &[&[u64]] = &[
    &[0x0000_0000],
    &[0x8000_0000],
    &[0x3f80_0000],
    &[0xbf80_0000],
    &[0x0000_0001],
    &[0x8000_0001],
    &[0x007f_ffff],
    &[0x0080_0000],
    &[0x7f7f_ffff],
    &[0xff7f_ffff],
    &[0x7f80_0000],
    &[0xff80_0000],
    &[0x7fc0_0000],
    &[0xffc0_0000],
    &[0x7f80_0001],
];

/// One half-precision bit pattern from each class, and both ends of each.
///
/// The same walk [`CLASSED_SINGLES`] makes at the width above: the two
/// zeroes, the two ones, the smallest and largest subnormal, the smallest and
/// largest normal, both infinities, both quiet NaNs and a signalling one.
const CLASSED_HALVES: &[&[u64]] = &[
    &[0x0000],
    &[0x8000],
    &[0x3c00],
    &[0xbc00],
    &[0x0001],
    &[0x8001],
    &[0x03ff],
    &[0x83ff],
    &[0x0400],
    &[0x8400],
    &[0x7bff],
    &[0xfbff],
    &[0x7c00],
    &[0xfc00],
    &[0x7e00],
    &[0xfe00],
    &[0x7c01],
];

/// Pairs of half-precision bit patterns, one class against another.
///
/// A half has no register of its own, so its bits are carried through the
/// integer file and the fixture makes the float back out of them. The pairs
/// walk every ordering a comparison can answer and every one it cannot: two
/// equal values, a greater and a lesser at each sign, the two zeroes against
/// each other, and a quiet and a signalling NaN against a number. A lowering
/// that read the bits as an integer answers the ordering correctly for two
/// positive values and backwards for two negative ones, which is why both
/// signs stand here.
const PAIRED_HALVES: &[&[u64]] = &[
    &[0x0000, 0x0000],
    &[0x0000, 0x8000],
    &[0x8000, 0x0000],
    &[0x3c00, 0x3c00],
    &[0x3c00, 0x4000],
    &[0x4000, 0x3c00],
    &[0xbc00, 0xc000],
    &[0xc000, 0xbc00],
    &[0xbc00, 0x3c00],
    &[0x3c00, 0xbc00],
    &[0x0001, 0x0000],
    &[0x8001, 0x0000],
    &[0x03ff, 0x0400],
    &[0x7bff, 0x7c00],
    &[0xfbff, 0xfc00],
    &[0x7c00, 0xfc00],
    &[0x7e00, 0x3c00],
    &[0x3c00, 0x7e00],
    &[0x7c01, 0x3c00],
    &[0x7e00, 0x7e00],
];

/// Arithmetic on a half, and the two conversions that reach one.
///
/// None of it is a step. A half has no PolyASM register, so each of these is
/// a soft-float record entered the way a call is entered, and the fixture
/// writes those records itself because a fixture carries no sysroot. What
/// this settles is therefore the entering and not the rounding: whether each
/// argument reaches the record in the place the convention names and in the
/// file its own type names, whether the answer is read back out of the place
/// and the file the record left it in, and whether six operators reach six
/// records rather than one.
///
/// One body enters three records in a row, so a record that did not leave the
/// caller's file as it found it shows in the second answer and not the first.
/// One reads an argument again after a record has run, which is the only way
/// a caller finds out what the callee did to a register it was still holding.
/// Two widen a half and narrow it straight back, and those are the two that
/// cross files: the widening records answer into the floating file and the
/// narrowing ones take their argument from it.
const HALF_ARITHMETIC: &str = include_str!("fixtures/half-arithmetic.ll");

/// Every pair of halves the three arithmetic records are asked at.
///
/// The pairs are whole numbers and halves of them, so every sum, difference
/// and product they make is a half exactly and no rounding stands between the
/// two evaluators. What is being asked is the placement, so almost every pair
/// holds two different values and both orderings of one pair stand here: an
/// argument put where the other belongs answers a different number at each.
///
/// Both zeroes are here twice over, because a sum of two zeroes keeps a sign
/// and a difference of two equal numbers loses one, and both signs of a whole
/// number are here for the same reason.
const PLACED_HALVES: &[&[u64]] = &[
    &[0x0000, 0x0000],
    &[0x0000, 0x8000],
    &[0x8000, 0x0000],
    &[0x8000, 0x8000],
    &[0x3c00, 0x4000],
    &[0x4000, 0x3c00],
    &[0x4200, 0x4400],
    &[0xbc00, 0x4000],
    &[0x4000, 0xbc00],
    &[0xc200, 0xc400],
    &[0x3800, 0x3400],
    &[0x4900, 0x5640],
    &[0x5640, 0x4900],
    &[0x4c00, 0x3800],
];

/// Halves the two widening records are asked at.
///
/// Zero at either sign and normal halves at either sign, which is the range
/// the fixture's own conversions are written for. What is asked of them is
/// where the answer came back from: a widening answers into the floating file
/// and a lowering that read the integer register of the same number answers
/// whatever last stood there.
const WIDENED_HALVES: &[&[u64]] = &[
    &[0x0000],
    &[0x8000],
    &[0x3c00],
    &[0xbc00],
    &[0x4000],
    &[0x3800],
    &[0x0400],
    &[0x8400],
    &[0x7bff],
    &[0xfbff],
    &[0x5640],
    &[0x4c00],
];

/// Single-precision bit patterns the narrowing record is asked at.
///
/// A single lives in the floating file and a half does not, so this is the
/// argument that crosses files on the way in, and a lowering handing the
/// record the integer register of the same number is found out wherever what
/// sat there differs.
///
/// Every pattern is a half exactly: the two zeroes, one and its negative,
/// three whole numbers, two fractions, the smallest normal half and the
/// largest finite one. A single that fell between two halves would be a
/// rounding, and rounding is what this fixture's conversions do not write.
const NARROWED_SINGLES: &[&[u64]] = &[
    &[0x0000_0000],
    &[0x8000_0000],
    &[0x3f80_0000],
    &[0xbf80_0000],
    &[0x4000_0000],
    &[0x4048_0000],
    &[0xc080_0000],
    &[0x3f00_0000],
    &[0x3e80_0000],
    &[0x3880_0000],
    &[0x477f_e000],
    &[0x42c8_0000],
];

/// The bits of `1.0`.
const ONE: u64 = 0x3ff0_0000_0000_0000;

/// The bits of `2.5`.
const TWO_AND_A_HALF: u64 = 0x4004_0000_0000_0000;

/// The bits of `-3.0`.
const MINUS_THREE: u64 = 0xc008_0000_0000_0000;

/// The bits of positive infinity.
const INFINITE: u64 = 0x7ff0_0000_0000_0000;

/// The bits of a quiet NaN, which no ordered comparison answers true for.
const NOT_A_NUMBER: u64 = 0x7ff8_0000_0000_0000;

/// The bits of negative zero, which equals zero and does not share its sign.
const MINUS_ZERO: u64 = 0x8000_0000_0000_0000;

/// The bits of a value past everything any integer destination holds.
///
/// Two to the eightieth, which is finite and above both a `u64` and an `i64`,
/// so a saturating conversion answers the top of whatever it is asked for and
/// a lowering that let the significand wrap answers something else.
const HUGE: u64 = 0x44f0_0000_0000_0000;

/// The same magnitude below zero.
const MINUS_HUGE: u64 = 0xc4f0_0000_0000_0000;

/// A call whose arguments arrive in the slots the call itself writes.
const CALL_ARGUMENT_ORDER: &str =
    include_str!("fixtures/call-argument-order.ll");

/// The shape a guest's allocation shim is called in.
///
/// Taken from what `polyasm-bench-guest` compiles to: two `i32` arguments, the
/// second carrying `allocalign`, reached by a `tail call` and often standing
/// behind a void call. The arguments are constants at most call sites, which
/// is what separates this from every aggregate the fixtures beside it pass.
const ALLOC_SHIM: &str = include_str!("fixtures/alloc-shim.ll");

/// How wide one value an evaluator passes or answers is.
///
/// The spelling reaches the driver, because LLVM writes the type beside every
/// argument and every return. The mask reaches the comparison, because a
/// PolyASM register is sixty-four bits wide and holds a narrower answer with
/// whatever the lowering left above it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Width {
    /// One bit, which LLVM spells `i1`.
    One,
    /// Thirty-two bits.
    Narrow,
    /// Sixty-four bits, the whole of a register.
    Wide,
    /// A sixty-four bit float, which lives in the other register file.
    ///
    /// Carried as bits at both ends: the case is written into the module as a
    /// hexadecimal bit pattern and the answer is bitcast back to an integer
    /// before it is printed. A float printed as text and read back compares
    /// two roundings and never two answers, and what this fixture settles is
    /// whether the two evaluators reach the same bits.
    Double,
    /// A thirty-two bit float, in the same file.
    ///
    /// Carried as bits too, and by a different spelling. LLVM writes a
    /// single-precision hexadecimal literal as the double the value widens to,
    /// and widening quiets a signalling NaN, so a pattern spelled that way
    /// reaches the parser in one class and leaves it in another. A constant
    /// bitcast of the integer carries the pattern itself, which is what a
    /// classification reads.
    Single,
}

impl Width {
    /// Answers how LLVM spells this width in a call and a return.
    const fn spelling(self) -> &'static str {
        match self {
            Self::One => "i1",
            Self::Narrow => "i32",
            Self::Wide => "i64",
            Self::Double => "double",
            Self::Single => "float",
        }
    }

    /// Answers every bit a value of this width occupies in a register.
    const fn mask(self) -> u64 {
        match self {
            Self::One => 1,
            Self::Narrow | Self::Single => 0xffff_ffff,
            Self::Wide | Self::Double => u64::MAX,
        }
    }

    /// Whether a value of this width lives in the floating file.
    const fn is_float(self) -> bool {
        matches!(self, Self::Double | Self::Single)
    }
}

/// One body both evaluators are asked about, and where they are asked.
struct Subject {
    /// The module text, which neither evaluator alters.
    source: &'static str,
    /// The function inside it both are entered at.
    entry: &'static str,
    /// How wide each argument is, in the order the signature names them.
    widths: &'static [Width],
    /// How wide the answer is.
    answer: Width,
    /// Every argument list the pair is asked at.
    cases: &'static [&'static [u64]],
}

/// Bytes of linear memory a run is lent.
const LINEAR_WIDTH: u64 = 4096;

/// The same count, as the length of the array that holds it.
const LINEAR: usize = match LINEAR_WIDTH.try_to_usize() {
    Some(bytes) => bytes,
    None => 0,
};

/// Where the guest stack sits inside that memory.
const STACK_BASE: u64 = 2048;

/// Bytes of stack above that base.
const STACK_BYTES: u64 = 1024;

/// The widest access a run is allowed to make.
///
/// A whole vector register, because the third file's own load and store move
/// one in a single access and an environment declaring less would refuse a
/// lane fixture rather than judge it.
const WIDEST_ACCESS: u32 = VECTOR_BYTES;

/// How many bytes one register of the third file carries here.
///
/// The narrowest width the vector registry settles, which is the one every
/// byte search LLVM writes reaches for. A file lent at that width judges the
/// lane fixtures below and refuses a wider register by name, which is a
/// refusal and never a wrong answer.
const VECTOR_BYTES: u32 = 16;

/// The same count, as the length the lent file is built at.
const VECTOR_WIDTH: usize = match VECTOR_BYTES.try_to_usize() {
    Some(bytes) => bytes,
    None => 0,
};

/// Read-only bytes a run is lent, which is none.
const READ_ONLY_BYTES: u64 = 0;

/// What entering a record answers when nothing had to be done to enter it.
const ENTERED_UNCHANGED: u32 = 0;

/// How many values a host call leaves behind, which is none.
const NO_ANSWERS: usize = 0;

/// Every bit a thirty-two-bit answer occupies in the register holding it.
const NARROW_MASK: u64 = 0xffff_ffff;

/// The state one run is handed, and the whole of what it is handed.
#[derive(Clone, Debug)]
struct Lent {
    /// The floating file, which PolyASM names beside the integer one.
    floats: [u64; REGISTER_SET_WIDTH],
    linear: [u8; LINEAR],
    registers: [u64; REGISTER_SET_WIDTH],
    /// The third file, which the lane fixtures are judged through.
    ///
    /// An environment answering nothing here refuses every step naming a
    /// vector slot, and a refusal reaches no answer at all, which would leave
    /// a byte search agreeing with `lli` on nothing while looking judged.
    vectors: ::std::vec::Vec<u8>,
}

impl Default for Lent {
    fn default() -> Self {
        Self {
            floats: [0; REGISTER_SET_WIDTH],
            linear: [0; LINEAR],
            registers: [0; REGISTER_SET_WIDTH],
            vectors: ::std::vec![0; REGISTER_SET_WIDTH * VECTOR_WIDTH],
        }
    }
}

impl Environment for Lent {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            windows: Windows {
                linear_bytes: LINEAR_WIDTH,
                stack_base: STACK_BASE,
                stack_bytes: STACK_BYTES,
                read_only_bytes: READ_ONLY_BYTES,
                max_access_bytes: WIDEST_ACCESS,
            },
            ..Capabilities::default()
        }
    }

    fn linear(&mut self) -> &mut [u8] {
        &mut self.linear
    }

    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    /// The floating file this run lends.
    ///
    /// Present, and that is what lets a floating fixture be judged at all: an
    /// environment answering nothing here refuses every step naming a
    /// floating slot, which leaves a lowering of `fadd` green for want of
    /// anything that runs it.
    fn floats(&mut self) -> Option<&mut [u64]> {
        Some(&mut self.floats)
    }

    /// The third file this run lends, at the narrowest settled width.
    ///
    /// Present for the same reason the floating one is: a lane fixture whose
    /// steps are all refused answers nothing, and nothing compared against
    /// `lli` is not a disagreement, it is a judgement that never happened.
    fn vectors(&mut self) -> Option<Vectors<'_>> {
        Vectors::try_whole_registers(VectorFile {
            file: &mut self.vectors,
            width: NonZeroUsize::new(VECTOR_WIDTH)?,
        })
    }

    fn enter(&mut self, _record: u32) -> Result<u32> {
        Ok(ENTERED_UNCHANGED)
    }

    fn call(&mut self, _calling: Calling<'_>) -> Result<usize> {
        Ok(NO_ANSWERS)
    }
}

/// Answers the bytes a loader places in guest memory before a run.
///
/// A body reading a constant reads it out of guest memory, and the memory a
/// run is lent begins blank, so a fixture naming a constant answers zero
/// wherever the loader would have put its bytes. That is a property of this
/// harness and never of the lowering, and it hid the whole class of bodies
/// that read one. The loader's own path answers what belongs there: the
/// container is decoded, linked, and the linked image's data is what a
/// `.poly` places at address zero upward.
///
/// No heap end is named, and the absence is the honest answer: this harness
/// lends a fixed buffer and no heap at all, so a fixture that reached for a
/// boundary would be reaching for something nothing here placed.
fn linked_data<P: Program>(program: &P) -> Vec<u8> {
    let bytes = Program::encoded(program)
        .expect("the program carries its own encoding")
        .to_vec();
    let view = decode_container(&bytes).expect("the container decodes");
    let sections =
        decode_sections(view.payload()).expect("the section table decodes");
    link(Linkable {
        sections: &sections,
        header: view.header(),
        heap_end: None,
    })
    .expect("the image links")
    .data
}

/// Lowers one module, enters the named function, and answers register zero.
///
/// Which file each argument is placed in, and which one the answer is read
/// out of, follows the widths the subject declares: PolyASM names two
/// register files and the portable ABI numbers one argument list across both,
/// so the third argument sits at index two whichever file it belongs to.
///
/// A body that will not lower or will not run is answered as the refusal it
/// is rather than by ending the run. One body of one fixture that reaches a
/// refusal is one thing this frontend cannot yet do; ending the whole
/// judgement there leaves every body after it unasked, which reads as a green
/// count that was never taken. So the refusal is carried back and counted
/// beside the disagreements, and the tally says how many of the arguments
/// were actually judged.
fn polytime_answer(
    subject: &Subject,
    case: &[u64],
) -> ::core::result::Result<u64, String> {
    let (source, entry, arguments) = (subject.source, subject.entry, case);
    let mut options = LlvmFrontendOptions::default();
    options.entry = entry.into();
    options.opt_level = 0;
    let program = match LlvmFrontend::new(options).translate(source.as_bytes())
    {
        Ok(program) => program,
        Err(error) => return Err(format!("does not lower: {error}")),
    };
    let mut lent = Lent::default();
    let placed = linked_data(&program);
    assert!(
        placed.len() <= STACK_BASE.try_to_usize().unwrap_or(0),
        "a fixture's constants reach the stack this run lends"
    );
    match lent.linear.get_mut(..placed.len()) {
        Some(window) => window.copy_from_slice(&placed),
        None => panic!("a fixture's constants outgrow the lent memory"),
    }
    for (index, held) in arguments.iter().enumerate() {
        let float = subject
            .widths
            .get(index)
            .copied()
            .is_some_and(Width::is_float);
        let file = if float {
            &mut lent.floats
        } else {
            &mut lent.registers
        };
        match file.get_mut(index) {
            Some(register) => *register = *held,
            None => {
                panic!("a fixture passes more arguments than the file holds")
            }
        }
    }
    if let Err(error) = InterpretBackend::default().perform_under::<Lent, _>(
        &program,
        Reach::Loaded,
        &mut lent,
        &Bounded,
    ) {
        return Err(format!("does not run: {error}{}", stubbing(subject)));
    }
    let answered = if subject.answer.is_float() {
        lent.floats.first()
    } else {
        lent.registers.first()
    };
    match answered {
        Some(answer) => Ok(*answer),
        None => Err(String::from("the lent file holds no register to answer")),
    }
}

/// How many steps one judged argument may take before it is refused.
///
/// Every fixture here is either a straight body or a walk over the places a
/// pair has, so the longest honest run is those places times the steps one
/// place needs. Neither number is exact, so the ceiling is the places cubed:
/// orders above anything written here and still a ceiling.
///
/// Without one, a lowering that emits a loop nothing leaves does not answer
/// wrongly and does not refuse. It holds the whole judgement open, and a
/// judgement that never finishes reports no count at all, which is worse than
/// either colour: the arguments after it are not merely unasked, they are
/// unaskable. A body that runs past this is named in the refusals like any
/// other body this frontend could not answer for.
const STEP_CEILING: u32 = {
    let places = u128::BITS;
    places * places * places
};

/// The ceiling, as the interpreter asks about it.
///
/// A guard and not an option, because how long a run may be is a policy about
/// that run and the backend states none of its own. It answers the fuel role,
/// which is the one this question belongs to.
struct Bounded;

impl Guard for Bounded {
    #[inline]
    fn name(&self) -> Role {
        Role::Fuel
    }

    #[inline]
    fn admits_steps(&self, taken: u64) -> bool {
        taken < u64::from(STEP_CEILING)
    }
}

/// Answers why a module's records were stubbed, where any of them were.
///
/// A body this frontend cannot spell is answered with a trap rather than by
/// refusing the whole image, and a run that reaches one says only that it hit
/// a refusal the guest placed. Which body, and what about it could not be
/// spelled, is said through `tracing` and this judgement does not carry that
/// feature; without it a stub reads as an address and nothing more, which
/// makes forty refused arguments look like one fault when they may be six.
///
/// So the same module is lowered a second time with stubbing withheld, and
/// what refuses then is the reason the first lowering swallowed. It is
/// lowered again rather than remembered, because a stub is a fault this
/// judgement is reporting and never one it is timing, and the second lowering
/// is only ever reached by an argument that already failed.
///
/// Nothing is said where the second lowering succeeds: a trap reached in a
/// module with no stub in it is a refusal the fixture itself wrote, and
/// naming a stub there would name one that is not present.
fn stubbing(subject: &Subject) -> String {
    let mut options = LlvmFrontendOptions::default();
    options.entry = subject.entry.into();
    options.opt_level = 0;
    options.stub_unlowerable = false;
    match LlvmFrontend::new(options).translate(subject.source.as_bytes()) {
        Ok(_) => String::new(),
        Err(error) => {
            format!(", and a record of this module is stubbed: {error}")
        }
    }
}

/// Answers what LLVM's own evaluator says the same module means.
///
/// The driver is appended rather than woven in, so the fixture text `lli`
/// reads is the fixture text this frontend reads, byte for byte, with a
/// `main` after it.
fn lli_answer(subject: &Subject, case: &[u64]) -> u64 {
    let entry = subject.entry;
    let answer = subject.answer.spelling();
    let mut driver = String::from(subject.source);
    driver.push_str(
        "\n@polytime_format = private unnamed_addr constant [6 x i8] \
         c\"%llu\\0A\\00\"\ndeclare i32 @printf(ptr, ...)\ndefine i32 \
         @main() {\nentry:\n",
    );
    let spelled: Vec<String> = subject
        .widths
        .iter()
        .zip(case)
        .map(|(width, held)| match width {
            Width::Double => format!("double 0x{held:016X}"),
            Width::Single => {
                let narrowed = u32::try_from(held & NARROW_MASK)
                    .expect("a single-precision case is thirty-two bits")
                    .cast_signed();
                format!("float bitcast (i32 {narrowed} to float)")
            }
            _ => format!("{} {held}", width.spelling()),
        })
        .collect();
    driver.push_str(&format!(
        "  %answered = call {answer} @{entry}({})\n",
        spelled.join(", ")
    ));
    match subject.answer {
        Width::Wide => {
            driver.push_str("  %widened = add i64 %answered, 0\n");
        }
        Width::Double => {
            driver.push_str("  %widened = bitcast double %answered to i64\n");
        }
        _ => driver.push_str(&format!(
            "  %widened = zext {answer} %answered to i64\n"
        )),
    }
    driver.push_str(
        "  call i32 (ptr, ...) @printf(ptr @polytime_format, i64 \
         %widened)\n  ret i32 0\n}\n",
    );

    let at = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("polytime-lli-{entry}-{}.ll", case.len()));
    std::fs::write(&at, driver).expect("the driven module reaches a file");
    let read =
        Command::new(EVALUATOR)
            .arg(&at)
            .output()
            .unwrap_or_else(|error| {
                panic!(
                    "this assertion needs {EVALUATOR} and it is not on this \
                 machine ({error}); what a module means cannot be settled \
                 without it"
                )
            });
    assert!(
        read.status.success(),
        "{EVALUATOR} would not run the fixture: {}",
        String::from_utf8_lossy(&read.stderr)
    );
    let printed = String::from_utf8_lossy(&read.stdout);
    printed
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("{EVALUATOR} printed {printed:?}"))
}

/// Every body both evaluators are asked about, and the arguments they are
/// asked at.
///
/// The arguments are chosen so that a lowering which took a neighbouring
/// field, folded a constant of the wrong sign, or widened at the wrong step
/// answers differently at one of them: zero and one for the ordinary case, a
/// bit pattern that fills all thirty-two bits, and, where a body takes two
/// numbers of the same width, two that are never equal to each other.
///
/// `through_memory` is the one floating body here that reaches memory. Every
/// other keeps its value in the floating file from entry to return, which
/// left the walk that moves a float between that file and linear memory
/// judged by nothing: it read and wrote the *integer* register numbered the
/// same as the floating one the guest named, so a stored double came back as
/// whatever whole number sat beside it. Its accesses are volatile so the
/// mid-end leaves both of them standing to be performed.
/// Every pair of halves the quotient bodies are asked at, as their bits.
///
/// No pair names one half twice, because a quotient of two equal halves is
/// one however the two were confused and a fixture whose whole subject is
/// which of two values stood where cannot afford such a case. One over three
/// is the pair whose quotient no half holds exactly, and nothing over one and
/// one over nothing are the zero and the infinity.
///
/// Every quotient here is a zero, a normal half or an infinity, and it is one
/// of those with the pair taken either way round, because one of the bodies
/// divides the other way. That is what rules out a pair whose quotient leaves
/// the format from above: dividing a large half by a small one overflows one
/// way and reaches the subnormals the other, and the records written beside
/// these answer neither end. The largest half is still asked, over a half
/// large enough that both quotients stay normal.
const HALVES_DIVIDED: &[&[u64]] = &[
    &[0x3c00, 0x4000],
    &[0x4200, 0x4000],
    &[0x3c00, 0x4200],
    &[0x4900, 0x4200],
    &[0x0000, 0x3c00],
    &[0x3c00, 0x0000],
    &[0xbc00, 0x4000],
    &[0xc100, 0x4200],
    &[0x3800, 0x4900],
    &[0x7bff, 0x6800],
    &[0x6800, 0x3555],
];

/// Every half the half-into-integer bodies are asked at, as its bits.
///
/// All of them are numbers a word and a narrow integer both hold, because
/// LLVM leaves a conversion of anything else poisoned and a value it declines
/// to fix is one no two evaluators owe each other an agreement about. The
/// negative ones are asked of the signed bodies alone for the same reason.
const HALVES_HELD: &[&[u64]] = &[
    &[0x0000],
    &[0x3800],
    &[0x3c00],
    &[0x4100],
    &[0x4900],
    &[0x7bff],
    &[0x3555],
];

/// The same halves and the negatives beside them.
const HALVES_SIGNED: &[&[u64]] = &[
    &[0x0000],
    &[0x3800],
    &[0x3c00],
    &[0x4100],
    &[0x4900],
    &[0x7bff],
    &[0x3555],
    &[0x8000],
    &[0xb800],
    &[0xbc00],
    &[0xc100],
    &[0xfbff],
];

/// Every pair of pairs the product fixture is asked at.
///
/// One list for all six of its bodies, because a product and its flag are two
/// readings of one step and an argument that tells them apart has to reach
/// both. Each case names one thing: the two ordinary numbers, a low half
/// against a low half whose product fills the pair exactly, a high half
/// against a high one which is the pairing that only ever sets the flag, an
/// operand of every bit set which is minus one read the other way, the
/// smallest signed pair against minus one which is the one signed product that
/// overflows into its own value, the largest signed pair doubled, a pair
/// whose product carries out of the middle word, and minus one against a
/// small positive, which applies one signed correction and not the other.
const PAIR_PRODUCTS: &[&[u64]] = &[
    &[0, 0, 0, 0],
    &[1, 0, 1, 0],
    &[3, 0, 7, 0],
    &[u64::MAX, 0, u64::MAX, 0],
    &[0, 1, 0, 1],
    &[u64::MAX, u64::MAX, 2, 0],
    &[0, 0x8000_0000_0000_0000, u64::MAX, u64::MAX],
    &[u64::MAX, 0x7fff_ffff_ffff_ffff, 2, 0],
    &[u64::MAX, 0, 0, 2],
    &[u64::MAX, u64::MAX, u64::MAX, u64::MAX],
    &[u64::MAX, u64::MAX, 3, 0],
    &[0, 0x8000_0000_0000_0000, 1, 0],
    &[u64::MAX, 1, u64::MAX, 1],
];

/// Every shape this frontend spells over a value of four sixty-four bit
/// halves.
///
/// Broad and never quad: `QUAD_RECORDS` beside this is the hundred and
/// twenty-eight bit float, which is a pair. The width here is twice that and
/// it is answered by steps rather than by records.
///
/// Where it comes from is LLVM and not a guest: the mid-end expands a pair
/// divided by a constant into a multiplication by that constant's reciprocal,
/// and `core`'s whole use of four halves is the nine instructions that
/// expansion writes inside `<u128 as Display>::__fmt_inner`. `reciprocal_low`
/// and `reciprocal_high` are that expansion written out, and every other body
/// in the file is one part of it asked on its own.
const BROAD_HALVES: &str = include_str!("fixtures/broad-halves.ll");

/// Every four words the broad bodies are built out of.
///
/// A broad value here is built from the four and the second operand is the
/// same four in the opposite order, so a case says two values at once and a
/// case naming one word twice says less than it looks like it does.
///
/// Each names one thing: nothing at all; a one in the lowest half and a one in
/// the highest, which tell a half that moved from a half that vanished; every
/// bit set, which is minus one read the other way and is the argument an
/// arithmetic shift and a logical one answer differently at; the smallest
/// signed value, whose top bit is the only bit an arithmetic shift reads; two
/// halves full against two empty, which carries a sum out of the middle of the
/// value rather than out of a half; and two ordinary numbers whose product
/// fills every one of the four halves.
const BROAD_WORDS: &[&[u64]] = &[
    &[0, 0, 0, 0],
    &[1, 0, 0, 0],
    &[0, 0, 0, 1],
    &[u64::MAX, u64::MAX, u64::MAX, u64::MAX],
    &[0, 0, 0, 0x8000_0000_0000_0000],
    &[u64::MAX, u64::MAX, 0, 0],
    &[0, u64::MAX, 0, 0x7fff_ffff_ffff_ffff],
    &[
        0x0123_4567_89ab_cdef,
        0xfedc_ba98_7654_3210,
        0x00ff_00ff_00ff_00ff,
        0x8000_0000_0000_0000,
    ],
    &[
        0xdead_beef_cafe_babe,
        0x1234_5678_90ab_cdef,
        0xaaaa_aaaa_aaaa_aaaa,
        0x5555_5555_5555_5555,
    ],
];

/// Every pair the reciprocal bodies are asked at, as the halves of one value.
///
/// The numbers a division by ten to the sixteenth is asked about where its
/// answer changes: nothing, one below the divisor, the divisor itself, a
/// value whose quotient fills more than a word, and the largest pair, whose
/// quotient is the largest the expansion ever answers. The two widening
/// bodies beside them are asked at the same pairs, because what a widening
/// fills is decided by the top bit of the pair and these name it both ways.
const BROAD_PAIRS: &[&[u64]] = &[
    &[0, 0],
    &[9_999_999_999_999_999, 0],
    &[10_000_000_000_000_000, 0],
    &[1, 0],
    &[u64::MAX, 0],
    &[0, 1],
    &[u64::MAX, u64::MAX],
    &[0, 0x8000_0000_0000_0000],
    &[0xdead_beef_cafe_babe, 0x0123_4567_89ab_cdef],
];

/// Seven families this frontend spells and no fixture had ever named.
///
/// The saturating signed pair, the sign and the magnitude of a single and of
/// a quadruple, a trap in a block the argument does not enter, and the five
/// saturating conversions out of a single or into a word unsigned. The
/// fixture's own comment says which arm each belongs to and why the width it
/// is asked at is a different body from the width some other fixture reached.
///
/// `llvm.ucmp` and `llvm.scmp` are spelled by this frontend and are not here.
/// They entered LLVM at 19 and the evaluator on this machine is 18.1.3, which
/// reads them as undefined symbols and refuses the module whole, so a subject
/// naming either would report no count at all rather than one more red place.
/// `benchmarks/progressing/agent-llvm-census-gaps.sh` holds that refusal by
/// name.
const SIGNS_AND_LIMITS: &str = include_str!("fixtures/signs-and-limits.ll");

/// Two pairs of halves a signed saturation is asked over.
///
/// Nothing at all, and two small numbers whose sum crosses neither end.
/// Then the two saturations themselves: the largest signed pair plus one,
/// which has to answer the largest signed pair and not the smallest, and the
/// smallest signed pair minus one, which has to answer the smallest. Then a
/// sum whose carry crosses the seam between the halves, which is the one
/// place a saturation assembled out of two half-width steps can lose a bit
/// without either end being reached. The last names four halves that are all
/// different, so a body that read a pair's halves the other way round, or
/// took the right pair for the left one, answers differently there.
const SATURATED_PAIRS: &[&[u64]] = &[
    &[0, 0, 0, 0],
    &[1, 0, 1, 0],
    &[u64::MAX, 0x7fff_ffff_ffff_ffff, 1, 0],
    &[0, 0x8000_0000_0000_0000, u64::MAX, u64::MAX],
    &[u64::MAX, 0, 1, 0],
    &[7, 3, 9, 5],
];

/// A single's bits and a second single's bits, as the sign to carry over.
///
/// Both signs of an ordinary value against both signs of another, because a
/// sign carried is right at half of those by doing nothing at all. Then a
/// zero, whose sign is the only thing it carries and is the one value where a
/// magnitude mask that reached one bit too far cannot be told from one that
/// reached far enough by the magnitude; an infinity, whose exponent fills
/// every bit the magnitude mask leaves; and a NaN, whose payload stands
/// where a mask spelled at the wrong width would cut.
const SIGNED_SINGLES: &[&[u64]] = &[
    &[0x3fc0_0000, 0x3f80_0000],
    &[0x3fc0_0000, 0xbf80_0000],
    &[0xbfc0_0000, 0x3f80_0000],
    &[0xbfc0_0000, 0xbf80_0000],
    &[0x0000_0000, 0xbf80_0000],
    &[0x8000_0000, 0x3f80_0000],
    &[0x7f80_0000, 0xbf80_0000],
    &[0xff80_0000, 0x3f80_0000],
    &[0x7fc0_0000, 0xbf80_0000],
];

/// One single's bits, at every place a magnitude reads.
const MAGNITUDE_SINGLES: &[&[u64]] = &[
    &[0x3fc0_0000],
    &[0xbfc0_0000],
    &[0x0000_0000],
    &[0x8000_0000],
    &[0x7f80_0000],
    &[0xff80_0000],
    &[0x7fc0_0000],
    &[0xffff_ffff],
];

/// Two quadruples, as the halves of their bits, low half of each first.
///
/// A quadruple keeps its sign in the high half alone, so the low half is
/// carried whole and every case names a low half that is not the other's:
/// a body that took the sign operand's low half, or that wrote the magnitude
/// operand's high half into the answer's low one, answers a number no case
/// here holds. The values are one, minus one, a zero of each sign, an
/// infinity and a NaN, which put the exponent, the quiet bit and the sign at
/// every place the two masks divide the high half at.
const SIGNED_QUADS: &[&[u64]] = &[
    &[0, 0x3fff_0000_0000_0000, 0, 0x3fff_0000_0000_0000],
    &[0, 0x3fff_0000_0000_0000, 0, 0xbfff_0000_0000_0000],
    &[7, 0xbfff_0000_0000_0000, 3, 0x3fff_0000_0000_0000],
    &[0, 0, 1, 0x8000_0000_0000_0000],
    &[0, 0x8000_0000_0000_0000, 5, 0],
    &[0, 0x7fff_0000_0000_0000, 9, 0x8000_0000_0000_0000],
    &[1, 0x7fff_8000_0000_0000, 2, 0x3fff_0000_0000_0000],
    &[u64::MAX, u64::MAX, 0, 0],
];

/// One quadruple, as the halves of its bits, at every place a magnitude reads.
const MAGNITUDE_QUADS: &[&[u64]] = &[
    &[0, 0x3fff_0000_0000_0000],
    &[7, 0xbfff_0000_0000_0000],
    &[0, 0],
    &[0, 0x8000_0000_0000_0000],
    &[0, 0x7fff_0000_0000_0000],
    &[0, 0xffff_0000_0000_0000],
    &[3, 0x7fff_8000_0000_0000],
    &[u64::MAX, u64::MAX],
];

/// One value, none of which enters the block the trap stands in.
///
/// The guard is a comparison against a million and every value here is under
/// it, because a trap that is reached ends the run: `lli` aborts there and
/// this judgement asserts that the evaluator ran, so the argument that
/// reached one would take the whole count down rather than adding to it.
/// What is judged is the block that is not entered and the arithmetic in the
/// block that is.
const UNREACHED_TRAPS: &[&[u64]] =
    &[&[0], &[1], &[2], &[1000], &[999_999], &[1_000_000]];

/// One double, at every place a saturating conversion to a word changes.
///
/// Nothing, an ordinary value with a fraction to drop, and a negative one,
/// which an unsigned saturation answers as nothing and a wrapping conversion
/// answers as something enormous. Then either side of the largest word, which
/// is where the saturation is the whole answer, and a NaN, which every
/// saturating conversion answers as nothing whatever its sign.
const CLAMPED_DOUBLES: &[&[u64]] = &[
    &[0],
    &[0x40fe_2400_0000_0000],
    &[0xc0fe_2400_0000_0000],
    &[0x43f0_0000_0000_0000],
    &[0x43e0_0000_0000_0000],
    &[0x7ff0_0000_0000_0000],
    &[0xfff0_0000_0000_0000],
    &[0x7ff8_0000_0000_0000],
    &[0x3ff0_0000_0000_0000],
];

/// One single's bits, at every place a saturating conversion changes.
///
/// The same places as at a double, at a single's own bounds: either side of
/// the largest narrow word, either side of the largest word, both infinities
/// and a NaN. A conversion whose two booleans were read the wrong way round
/// answers the right number wherever the two ranges agree, so every case here
/// stands where they do not.
const CLAMPED_SINGLES: &[&[u64]] = &[
    &[0x0000_0000],
    &[0x4780_0000],
    &[0xc780_0000],
    &[0x4f00_0000],
    &[0x5f00_0000],
    &[0xdf00_0000],
    &[0x7f80_0000],
    &[0xff80_0000],
    &[0x7fc0_0000],
    &[0x3f80_0000],
];

/// The same comparisons `wide-comparison.ll` asks, with nothing retiring.
///
/// `Lowering::define` retires an instruction's operands before the
/// instruction's own steps are written, so an operand whose last reading is
/// the step under construction is back in the free list while the step that
/// reads it does not exist yet. `Lowering::wide_compare` writes its answer
/// with the first of five steps and reads the halves in the four after it,
/// which is the one shape in this whole file that does that, and
/// `wide-comparison.ll` stands red over thirty of its arguments.
///
/// What that fixture cannot say is why. A wrong reading of two pairs and a
/// right reading whose operand was destroyed answer the same wrong number.
/// Every body here asks the same comparison over the same two pairs with one
/// difference: a second comparison or a sum stands after it and names the
/// pairs again, so nothing retires where the answer's register is taken. If
/// these agree where those disagree, the thirty are the retiring.
const OPERANDS_THAT_DIE: &str = include_str!("fixtures/operands-that-die.ll");

/// One value, at every place a four-word array holds.
///
/// The base is read by the address and never again, which is the one
/// arrangement `Lowering::element_pointer`'s guard is for and the one no
/// other fixture writes: every GEP elsewhere has a base that outlives it.
/// Each place holds a different number, so an address that lost its base
/// answers a neighbour's and never a value nothing wrote.
const PLACES_IN_A_ROW: &[&[u64]] = &[&[0], &[1], &[2], &[3]];

/// One word an integer-to-half conversion is asked at, both signednesses.
///
/// A half carries eleven bits of significand, so every whole number up to
/// two thousand and forty-eight is exact and the first odd one above it is
/// not: those two are where a conversion that rounded the wrong way is told
/// from one that rounded at all. Either side of the largest half is where a
/// conversion that saturated is told from one that answered an infinity.
/// Minus one and the smallest signed word are the two arguments the signed
/// and the unsigned readings answer differently at, and they are the whole
/// reason both bodies are asked over one table.
const INTEGERS_TO_HALVES_WORDS: &[&[u64]] = &[
    &[0],
    &[1],
    &[u64::MAX],
    &[2048],
    &[2049],
    &[65504],
    &[65505],
    &[100_000],
    &[0xffff_ffff_fffe_7960],
    &[0x7fff_ffff_ffff_ffff],
    &[0x8000_0000_0000_0000],
];

/// The same places at the width of a narrow integer.
const INTEGERS_TO_HALVES_NARROW: &[&[u64]] = &[
    &[0],
    &[1],
    &[0xffff_ffff],
    &[2048],
    &[2049],
    &[65504],
    &[65505],
    &[100_000],
    &[0xfffe_7960],
    &[0x7fff_ffff],
    &[0x8000_0000],
];

/// Double-precision bit patterns the narrowing to a half is asked at.
///
/// `NARROWED_SINGLES` beside this asks the same question of the other source
/// width, and the two are different records. Every place is one a half's own
/// format names and a double's does not: either side of the largest half,
/// which is where the answer becomes an infinity; the smallest normal half
/// and the smallest subnormal one, which are where it becomes a subnormal and
/// where it becomes nothing; and both zeroes, an infinity and a NaN, which a
/// narrowing carries rather than computes.
const NARROWED_DOUBLES: &[&[u64]] = &[
    &[0x0000_0000_0000_0000],
    &[0x8000_0000_0000_0000],
    &[0x3ff0_0000_0000_0000],
    &[0xbff0_0000_0000_0000],
    &[0x4000_0000_0000_0000],
    &[0x400c_0000_0000_0000],
    &[0xc010_0000_0000_0000],
    &[0x3fe0_0000_0000_0000],
    &[0x40ef_fc00_0000_0000],
    &[0x40f0_0000_0000_0000],
    &[0x3f10_0000_0000_0000],
    &[0x3e70_0000_0000_0000],
    &[0x7ff0_0000_0000_0000],
    &[0x7ff8_0000_0000_0000],
];

/// Two words a record is entered with, and read back from.
///
/// The two are never equal, because a placement that wrote one slot over the
/// other's source answers the same number twice and that is the fault these
/// are here for.
const ENTERED_WORDS: &[&[u64]] = &[
    &[0, 1],
    &[1, 0],
    &[0x11, 0x22],
    &[0xff, 0],
    &[0, 0xff],
    &[0xdead_beef_cafe_babe, 0x0123_4567_89ab_cdef],
];

const SUBJECTS: &[Subject] = &[
    Subject {
        source: NARROW_UNSIGNED_MULTIPLY,
        entry: "product",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: &[
            &[0, 0],
            &[1, 1],
            &[3, 7],
            &[0xffff, 0xffff],
            &[0xffff_ffff, 2],
            &[0x8000_0000, 3],
        ],
    },
    Subject {
        source: NARROW_UNSIGNED_MULTIPLY,
        entry: "overflowed",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: &[
            &[0, 0],
            &[1, 1],
            &[3, 7],
            &[0xffff, 0xffff],
            &[0xffff_ffff, 2],
            &[0x8000_0000, 3],
        ],
    },
    Subject {
        source: HALF_QUOTIENT,
        entry: "half_quotient",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: HALVES_DIVIDED,
    },
    Subject {
        source: HALF_QUOTIENT,
        entry: "half_quotient_reversed",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: HALVES_DIVIDED,
    },
    Subject {
        source: HALF_QUOTIENT,
        entry: "half_quotient_kept",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: HALVES_DIVIDED,
    },
    Subject {
        source: HALF_AND_INTEGER,
        entry: "signed_word_from_half",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: HALVES_SIGNED,
    },
    Subject {
        source: HALF_AND_INTEGER,
        entry: "unsigned_word_from_half",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: HALVES_HELD,
    },
    Subject {
        source: HALF_AND_INTEGER,
        entry: "signed_narrow_from_half",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: HALVES_SIGNED,
    },
    Subject {
        source: HALF_AND_INTEGER,
        entry: "unsigned_narrow_from_half",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: HALVES_HELD,
    },
    Subject {
        source: PAIR_PRODUCT_OVERFLOW,
        entry: "unsigned_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: PAIR_PRODUCTS,
    },
    Subject {
        source: PAIR_PRODUCT_OVERFLOW,
        entry: "unsigned_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: PAIR_PRODUCTS,
    },
    Subject {
        source: PAIR_PRODUCT_OVERFLOW,
        entry: "unsigned_overflowed",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: PAIR_PRODUCTS,
    },
    Subject {
        source: PAIR_PRODUCT_OVERFLOW,
        entry: "signed_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: PAIR_PRODUCTS,
    },
    Subject {
        source: PAIR_PRODUCT_OVERFLOW,
        entry: "signed_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: PAIR_PRODUCTS,
    },
    Subject {
        source: PAIR_PRODUCT_OVERFLOW,
        entry: "signed_overflowed",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: PAIR_PRODUCTS,
    },
    Subject {
        source: IMMEDIATES,
        entry: "plus",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: &[&[0], &[1], &[37], &[0xffff_ffff], &[0x7fff_ffff]],
    },
    Subject {
        source: IMMEDIATES,
        entry: "minus",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: &[&[0], &[1], &[37], &[0xffff_ffff], &[0x8000_0000]],
    },
    Subject {
        source: IMMEDIATES,
        entry: "masked",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: &[&[0], &[255], &[256], &[0xffff], &[0xffff_ffff_ffff_ffff]],
    },
    Subject {
        source: IMMEDIATES,
        entry: "shifted",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: &[&[0], &[1], &[7], &[0x2000_0000], &[0xffff_ffff]],
    },
    Subject {
        source: NESTED_AGGREGATE,
        entry: "tail",
        widths: &[Width::Narrow, Width::Narrow, Width::Wide],
        answer: Width::Wide,
        cases: &[&[0, 0, 0], &[3, 7, 11], &[0xffff_ffff, 1, 0xdead_beef]],
    },
    Subject {
        source: NESTED_AGGREGATE,
        entry: "deep",
        widths: &[Width::Narrow, Width::Narrow, Width::Wide],
        answer: Width::Narrow,
        cases: &[&[0, 0, 0], &[3, 7, 11], &[0xffff_ffff, 1, 0xdead_beef]],
    },
    Subject {
        source: NESTED_AGGREGATE,
        entry: "replaced",
        widths: &[Width::Narrow, Width::Narrow, Width::Wide],
        answer: Width::Narrow,
        cases: &[&[0, 0, 0], &[3, 7, 11], &[0xffff_ffff, 1, 0xdead_beef]],
    },
    Subject {
        source: NESTED_AGGREGATE,
        entry: "whole",
        widths: &[Width::Narrow, Width::Narrow, Width::Wide],
        answer: Width::Narrow,
        cases: &[&[0, 0, 0], &[3, 7, 11], &[0xffff_ffff, 1, 0xdead_beef]],
    },
    Subject {
        source: CALL_ARGUMENT_ORDER,
        entry: "swapped",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[&[0, 0], &[7, 3], &[3, 7], &[0xdead_beef, 1]],
    },
    Subject {
        source: CALL_ARGUMENT_ORDER,
        entry: "rotated",
        widths: &[Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[&[0, 0, 0], &[1, 2, 3], &[3, 2, 1], &[15, 1, 2]],
    },
    Subject {
        source: CALL_ARGUMENT_ORDER,
        entry: "by_value",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[&[0, 0], &[16, 1], &[0xdead_beef, 3], &[8, 0xfeed]],
    },
    Subject {
        source: CALL_ARGUMENT_ORDER,
        entry: "with_address",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: &[&[0], &[1], &[0xdead_beef], &[0xffff_ffff_ffff_ffff]],
    },
    Subject {
        source: CALL_ARGUMENT_ORDER,
        entry: "address_and_number",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: &[&[0], &[1], &[3], &[0xff]],
    },
    Subject {
        source: CALL_ARGUMENT_ORDER,
        entry: "from_constant",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: &[&[0], &[1], &[7], &[0xff]],
    },
    Subject {
        source: CALL_ARGUMENT_ORDER,
        entry: "through_pointer",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: &[&[0], &[1], &[7], &[0xff]],
    },
    Subject {
        source: CALL_ARGUMENT_ORDER,
        entry: "three_from_constant",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: &[&[0], &[1], &[7], &[0xf]],
    },
    Subject {
        source: ALLOC_SHIM,
        entry: "two_constants",
        widths: &[],
        answer: Width::Narrow,
        cases: &[&[]],
    },
    Subject {
        source: ALLOC_SHIM,
        entry: "constant_align",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: &[&[0], &[1], &[56], &[0x00ff_ffff]],
    },
    Subject {
        source: ALLOC_SHIM,
        entry: "constant_size",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: &[&[0], &[1], &[8], &[0xff]],
    },
    Subject {
        source: ALLOC_SHIM,
        entry: "after_void_call",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: &[&[0], &[1], &[56], &[0x00ff_ffff]],
    },
    Subject {
        source: ALLOC_SHIM,
        entry: "both_from_value",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: &[&[0], &[1], &[56], &[0x00ff_ffff]],
    },
    Subject {
        source: POISON_PHI,
        entry: "choose",
        widths: &[Width::One, Width::Narrow],
        answer: Width::Narrow,
        cases: &[&[1, 0], &[1, 42], &[1, 0xffff_ffff]],
    },
    Subject {
        source: CHOSEN_AND_SATURATED,
        entry: "chosen",
        widths: &[Width::One, Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: &[
            &[1, 7, 3],
            &[0, 7, 3],
            &[1, 0, 0xffff_ffff],
            &[0, 0, 0xffff_ffff],
        ],
    },
    Subject {
        source: CHOSEN_AND_SATURATED,
        entry: "chosen_wide",
        widths: &[Width::One, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[
            &[1, 7, 3],
            &[0, 7, 3],
            &[1, 0xdead_beef_0000_0001, 2],
            &[0, 0xdead_beef_0000_0001, 2],
        ],
    },
    Subject {
        source: CHOSEN_AND_SATURATED,
        entry: "chosen_by_compare",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: &[
            &[3, 7],
            &[7, 3],
            &[0xffff_ffff, 1],
            &[1, 0xffff_ffff],
            &[0x8000_0000, 1],
        ],
    },
    Subject {
        source: CHOSEN_AND_SATURATED,
        entry: "smaller_unsigned",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: &[
            &[0, 0],
            &[3, 7],
            &[7, 3],
            &[0xffff_ffff, 1],
            &[0x8000_0000, 0x7fff_ffff],
        ],
    },
    Subject {
        source: CHOSEN_AND_SATURATED,
        entry: "larger_unsigned",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: &[
            &[0, 0],
            &[3, 7],
            &[7, 3],
            &[0xffff_ffff, 1],
            &[0x8000_0000, 0x7fff_ffff],
        ],
    },
    Subject {
        source: CHOSEN_AND_SATURATED,
        entry: "smaller_signed",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: &[
            &[0, 0],
            &[3, 7],
            &[7, 3],
            &[0xffff_ffff, 1],
            &[0x8000_0000, 0x7fff_ffff],
        ],
    },
    Subject {
        source: CHOSEN_AND_SATURATED,
        entry: "larger_signed",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: &[
            &[0, 0],
            &[3, 7],
            &[7, 3],
            &[0xffff_ffff, 1],
            &[0x8000_0000, 0x7fff_ffff],
        ],
    },
    Subject {
        source: CHOSEN_AND_SATURATED,
        entry: "smaller_unsigned_wide",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[
            &[0, 0],
            &[3, 7],
            &[7, 3],
            &[0xffff_ffff_ffff_ffff, 1],
            &[0x8000_0000_0000_0000, 0x7fff_ffff_ffff_ffff],
        ],
    },
    Subject {
        source: CHOSEN_AND_SATURATED,
        entry: "magnitude",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: &[&[0], &[1], &[0xffff_ffff], &[0x8000_0000], &[0x7fff_ffff]],
    },
    Subject {
        source: CHOSEN_AND_SATURATED,
        entry: "added_unsigned_saturating",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: &[
            &[0, 0],
            &[1, 2],
            &[0xffff_ffff, 1],
            &[0xffff_ffff, 0xffff_ffff],
            &[0x8000_0000, 0x8000_0000],
        ],
    },
    Subject {
        source: CHOSEN_AND_SATURATED,
        entry: "taken_unsigned_saturating",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: &[
            &[0, 1],
            &[5, 3],
            &[3, 5],
            &[0xffff_ffff, 1],
            &[0x8000_0000, 0x8000_0001],
        ],
    },
    Subject {
        source: CHOSEN_AND_SATURATED,
        entry: "added_signed_saturating",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: &[
            &[0, 0],
            &[1, 2],
            &[0x7fff_ffff, 1],
            &[0x8000_0000, 0xffff_ffff],
            &[0xffff_ffff, 0xffff_ffff],
            &[0x7fff_ffff, 0x8000_0000],
        ],
    },
    Subject {
        source: CHOSEN_AND_SATURATED,
        entry: "taken_signed_saturating",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: &[
            &[0, 0],
            &[3, 5],
            &[0x8000_0000, 1],
            &[0x7fff_ffff, 0xffff_ffff],
            &[0xffff_ffff, 0x7fff_ffff],
        ],
    },
    Subject {
        source: CHOSEN_AND_SATURATED,
        entry: "added_signed_saturating_wide",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[
            &[0, 0],
            &[1, 2],
            &[0x7fff_ffff_ffff_ffff, 1],
            &[0x8000_0000_0000_0000, 0xffff_ffff_ffff_ffff],
            &[0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff],
        ],
    },
    Subject {
        source: CHOSEN_AND_SATURATED,
        entry: "taken_signed_saturating_wide",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[
            &[0, 0],
            &[3, 5],
            &[0x8000_0000_0000_0000, 1],
            &[0x7fff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff],
        ],
    },
    Subject {
        source: WIDE_MULTIPLY_OVERFLOW,
        entry: "wide_product",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[
            &[0, 0],
            &[3, 7],
            &[0xffff_ffff, 0xffff_ffff],
            &[0x1_0000_0000, 0x1_0000_0000],
            &[0xffff_ffff_ffff_ffff, 2],
            &[0x8000_0000_0000_0000, 3],
        ],
    },
    Subject {
        source: WIDE_MULTIPLY_OVERFLOW,
        entry: "wide_overflowed",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[
            &[0, 0],
            &[3, 7],
            &[0xffff_ffff, 0xffff_ffff],
            &[0x1_0000_0000, 0x1_0000_0000],
            &[0xffff_ffff_ffff_ffff, 2],
            &[0x8000_0000_0000_0000, 3],
        ],
    },
    Subject {
        source: WIDE_MULTIPLY_OVERFLOW,
        entry: "wide_signed_product",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[
            &[0, 0],
            &[3, 7],
            &[0xffff_ffff_ffff_ffff, 7],
            &[0xffff_ffff, 0xffff_ffff],
            &[0x8000_0000_0000_0000, 2],
            &[0x7fff_ffff_ffff_ffff, 2],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "through_memory",
        widths: &[Width::Double],
        answer: Width::Double,
        cases: &[
            &[0],
            &[ONE],
            &[TWO_AND_A_HALF],
            &[MINUS_THREE],
            &[MINUS_ZERO],
            &[INFINITE],
            &[NOT_A_NUMBER],
            &[HUGE],
            &[MINUS_HUGE],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "sum",
        widths: &[Width::Double, Width::Double],
        answer: Width::Double,
        cases: &[
            &[0, 0],
            &[ONE, TWO_AND_A_HALF],
            &[MINUS_THREE, TWO_AND_A_HALF],
            &[INFINITE, ONE],
            &[NOT_A_NUMBER, ONE],
            &[MINUS_ZERO, 0],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "difference",
        widths: &[Width::Double, Width::Double],
        answer: Width::Double,
        cases: &[
            &[0, 0],
            &[ONE, TWO_AND_A_HALF],
            &[TWO_AND_A_HALF, ONE],
            &[MINUS_THREE, TWO_AND_A_HALF],
            &[INFINITE, INFINITE],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "product",
        widths: &[Width::Double, Width::Double],
        answer: Width::Double,
        cases: &[
            &[ONE, TWO_AND_A_HALF],
            &[MINUS_THREE, TWO_AND_A_HALF],
            &[MINUS_THREE, MINUS_THREE],
            &[INFINITE, 0],
            &[MINUS_ZERO, ONE],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "quotient",
        widths: &[Width::Double, Width::Double],
        answer: Width::Double,
        cases: &[
            &[TWO_AND_A_HALF, ONE],
            &[ONE, TWO_AND_A_HALF],
            &[MINUS_THREE, TWO_AND_A_HALF],
            &[ONE, 0],
            &[0, 0],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "negated",
        widths: &[Width::Double],
        answer: Width::Double,
        cases: &[
            &[0],
            &[MINUS_ZERO],
            &[ONE],
            &[MINUS_THREE],
            &[INFINITE],
            &[NOT_A_NUMBER],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "ordered_below",
        widths: &[Width::Double, Width::Double],
        answer: Width::Wide,
        cases: &[
            &[ONE, TWO_AND_A_HALF],
            &[TWO_AND_A_HALF, ONE],
            &[ONE, ONE],
            &[MINUS_THREE, ONE],
            &[NOT_A_NUMBER, ONE],
            &[ONE, NOT_A_NUMBER],
            &[MINUS_ZERO, 0],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "ordered_at_or_below",
        widths: &[Width::Double, Width::Double],
        answer: Width::Wide,
        cases: &[
            &[ONE, TWO_AND_A_HALF],
            &[TWO_AND_A_HALF, ONE],
            &[ONE, ONE],
            &[NOT_A_NUMBER, ONE],
            &[MINUS_ZERO, 0],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "ordered_equal",
        widths: &[Width::Double, Width::Double],
        answer: Width::Wide,
        cases: &[
            &[ONE, ONE],
            &[ONE, TWO_AND_A_HALF],
            &[NOT_A_NUMBER, NOT_A_NUMBER],
            &[MINUS_ZERO, 0],
            &[INFINITE, INFINITE],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "ordered_above",
        widths: &[Width::Double, Width::Double],
        answer: Width::Wide,
        cases: &[
            &[TWO_AND_A_HALF, ONE],
            &[ONE, TWO_AND_A_HALF],
            &[ONE, ONE],
            &[NOT_A_NUMBER, ONE],
            &[INFINITE, TWO_AND_A_HALF],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "unordered",
        widths: &[Width::Double, Width::Double],
        answer: Width::Wide,
        cases: &[
            &[ONE, TWO_AND_A_HALF],
            &[NOT_A_NUMBER, ONE],
            &[ONE, NOT_A_NUMBER],
            &[NOT_A_NUMBER, NOT_A_NUMBER],
            &[INFINITE, INFINITE],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "both_numbers",
        widths: &[Width::Double, Width::Double],
        answer: Width::Wide,
        cases: &[
            &[ONE, TWO_AND_A_HALF],
            &[NOT_A_NUMBER, ONE],
            &[ONE, NOT_A_NUMBER],
            &[NOT_A_NUMBER, NOT_A_NUMBER],
            &[INFINITE, MINUS_ZERO],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "unordered_or_equal",
        widths: &[Width::Double, Width::Double],
        answer: Width::Wide,
        cases: &[
            &[ONE, ONE],
            &[ONE, TWO_AND_A_HALF],
            &[NOT_A_NUMBER, ONE],
            &[NOT_A_NUMBER, NOT_A_NUMBER],
            &[MINUS_ZERO, 0],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "unordered_or_above",
        widths: &[Width::Double, Width::Double],
        answer: Width::Wide,
        cases: &[
            &[TWO_AND_A_HALF, ONE],
            &[ONE, TWO_AND_A_HALF],
            &[ONE, ONE],
            &[NOT_A_NUMBER, ONE],
            &[ONE, NOT_A_NUMBER],
            &[MINUS_THREE, ONE],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "unordered_or_below",
        widths: &[Width::Double, Width::Double],
        answer: Width::Wide,
        cases: &[
            &[ONE, TWO_AND_A_HALF],
            &[TWO_AND_A_HALF, ONE],
            &[ONE, ONE],
            &[NOT_A_NUMBER, ONE],
            &[ONE, NOT_A_NUMBER],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "unordered_or_at_or_above",
        widths: &[Width::Double, Width::Double],
        answer: Width::Wide,
        cases: &[
            &[TWO_AND_A_HALF, ONE],
            &[ONE, TWO_AND_A_HALF],
            &[ONE, ONE],
            &[NOT_A_NUMBER, ONE],
            &[MINUS_ZERO, 0],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "ordered_unequal",
        widths: &[Width::Double, Width::Double],
        answer: Width::Wide,
        cases: &[
            &[ONE, TWO_AND_A_HALF],
            &[ONE, ONE],
            &[NOT_A_NUMBER, ONE],
            &[NOT_A_NUMBER, NOT_A_NUMBER],
            &[MINUS_ZERO, 0],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "unordered_unequal",
        widths: &[Width::Double, Width::Double],
        answer: Width::Wide,
        cases: &[
            &[ONE, TWO_AND_A_HALF],
            &[ONE, ONE],
            &[NOT_A_NUMBER, ONE],
            &[NOT_A_NUMBER, NOT_A_NUMBER],
            &[MINUS_ZERO, 0],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "sign_carried",
        widths: &[Width::Double, Width::Double],
        answer: Width::Double,
        cases: &[
            &[ONE, ONE],
            &[ONE, MINUS_THREE],
            &[MINUS_THREE, ONE],
            &[MINUS_THREE, MINUS_THREE],
            &[ONE, MINUS_ZERO],
            &[MINUS_ZERO, ONE],
            &[NOT_A_NUMBER, MINUS_THREE],
            &[INFINITE, MINUS_THREE],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "magnitude_only",
        widths: &[Width::Double],
        answer: Width::Double,
        cases: &[&[0], &[MINUS_ZERO], &[ONE], &[MINUS_THREE], &[INFINITE]],
    },
    Subject {
        source: FLOATING,
        entry: "narrowed_signed",
        widths: &[Width::Double],
        answer: Width::Wide,
        cases: &[
            &[0],
            &[ONE],
            &[MINUS_THREE],
            &[TWO_AND_A_HALF],
            &[MINUS_ZERO],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "narrowed_unsigned",
        widths: &[Width::Double],
        answer: Width::Wide,
        cases: &[&[0], &[ONE], &[TWO_AND_A_HALF], &[MINUS_ZERO]],
    },
    Subject {
        source: FLOATING,
        entry: "widened_signed",
        widths: &[Width::Double],
        answer: Width::Wide,
        cases: &[
            &[0],
            &[ONE],
            &[MINUS_THREE],
            &[TWO_AND_A_HALF],
            &[MINUS_ZERO],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "clamped_signed",
        widths: &[Width::Double],
        answer: Width::Wide,
        cases: &[
            &[0],
            &[ONE],
            &[MINUS_THREE],
            &[TWO_AND_A_HALF],
            &[INFINITE],
            &[NOT_A_NUMBER],
            &[HUGE],
            &[MINUS_HUGE],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "clamped_unsigned",
        widths: &[Width::Double],
        answer: Width::Wide,
        cases: &[
            &[0],
            &[ONE],
            &[MINUS_THREE],
            &[TWO_AND_A_HALF],
            &[INFINITE],
            &[NOT_A_NUMBER],
            &[HUGE],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "clamped_wide",
        widths: &[Width::Double],
        answer: Width::Wide,
        cases: &[
            &[0],
            &[ONE],
            &[MINUS_THREE],
            &[INFINITE],
            &[NOT_A_NUMBER],
            &[HUGE],
            &[MINUS_HUGE],
        ],
    },
    Subject {
        source: WIDE_SCALAR,
        entry: "wide_sum_low",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[
            &[0, 0],
            &[3, 7],
            &[0xffff_ffff_ffff_ffff, 1],
            &[0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff],
            &[0x8000_0000_0000_0000, 0x8000_0000_0000_0000],
        ],
    },
    Subject {
        source: WIDE_SCALAR,
        entry: "wide_sum_high",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[
            &[0, 0],
            &[3, 7],
            &[0xffff_ffff_ffff_ffff, 1],
            &[0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff],
            &[0x8000_0000_0000_0000, 0x8000_0000_0000_0000],
        ],
    },
    Subject {
        source: WIDE_SCALAR,
        entry: "wide_difference_low",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[
            &[0, 0],
            &[7, 3],
            &[3, 7],
            &[0, 1],
            &[0x8000_0000_0000_0000, 0xffff_ffff_ffff_ffff],
        ],
    },
    Subject {
        source: WIDE_SCALAR,
        entry: "wide_difference_high",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[
            &[0, 0],
            &[7, 3],
            &[3, 7],
            &[0, 1],
            &[0x8000_0000_0000_0000, 0xffff_ffff_ffff_ffff],
        ],
    },
    Subject {
        source: WIDE_SCALAR,
        entry: "wide_signed_sum_high",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[
            &[0, 0],
            &[3, 7],
            &[0xffff_ffff_ffff_ffff, 1],
            &[0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff],
            &[0x8000_0000_0000_0000, 1],
        ],
    },
    Subject {
        source: WIDE_SCALAR,
        entry: "wide_call_answer_low",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_ANSWERS,
    },
    Subject {
        source: WIDE_SCALAR,
        entry: "wide_call_answer_high",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_ANSWERS,
    },
    Subject {
        source: WIDE_SCALAR,
        entry: "wide_magnitude_low",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_MAGNITUDES,
    },
    Subject {
        source: WIDE_SCALAR,
        entry: "wide_magnitude_high",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_MAGNITUDES,
    },
    Subject {
        source: WIDE_SCALAR,
        entry: "wide_product_low",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[
            &[0, 0],
            &[3, 7],
            &[0xffff_ffff, 0xffff_ffff],
            &[0x1_0000_0000, 0x1_0000_0000],
            &[0xffff_ffff_ffff_ffff, 2],
        ],
    },
    Subject {
        source: WIDE_SCALAR,
        entry: "wide_product_high",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[
            &[0, 0],
            &[3, 7],
            &[0xffff_ffff, 0xffff_ffff],
            &[0x1_0000_0000, 0x1_0000_0000],
            &[0xffff_ffff_ffff_ffff, 2],
            &[0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff],
        ],
    },
    Subject {
        source: WIDE_BITS,
        entry: "wide_reversed_low",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_BIT_PAIRS,
    },
    Subject {
        source: WIDE_BITS,
        entry: "wide_reversed_high",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_BIT_PAIRS,
    },
    Subject {
        source: WIDE_BITS,
        entry: "wide_reversed_twice_low",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_BIT_PAIRS,
    },
    Subject {
        source: WIDE_BITS,
        entry: "wide_reversed_in_place_high",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_BIT_PAIRS,
    },
    Subject {
        source: HALF_ARITHMETIC,
        entry: "half_sum",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: PLACED_HALVES,
    },
    Subject {
        source: HALF_ARITHMETIC,
        entry: "half_difference",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: PLACED_HALVES,
    },
    Subject {
        source: HALF_ARITHMETIC,
        entry: "half_product",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: PLACED_HALVES,
    },
    Subject {
        source: HALF_ARITHMETIC,
        entry: "half_three_records",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: PLACED_HALVES,
    },
    Subject {
        source: HALF_ARITHMETIC,
        entry: "half_sum_kept",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: PLACED_HALVES,
    },
    Subject {
        source: HALF_ARITHMETIC,
        entry: "half_widened_single",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: WIDENED_HALVES,
    },
    Subject {
        source: HALF_ARITHMETIC,
        entry: "half_round_trip_single",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: WIDENED_HALVES,
    },
    Subject {
        source: HALF_ARITHMETIC,
        entry: "single_narrowed_half",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: NARROWED_SINGLES,
    },
    Subject {
        source: WIDE_OVERFLOW,
        entry: "wide_unsigned_sum_flag",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_OVERFLOW_PAIRS,
    },
    Subject {
        source: WIDE_OVERFLOW,
        entry: "wide_unsigned_sum_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_OVERFLOW_PAIRS,
    },
    Subject {
        source: WIDE_OVERFLOW,
        entry: "wide_unsigned_difference_flag",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_OVERFLOW_PAIRS,
    },
    Subject {
        source: WIDE_OVERFLOW,
        entry: "wide_unsigned_difference_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_OVERFLOW_PAIRS,
    },
    Subject {
        source: WIDE_OVERFLOW,
        entry: "wide_signed_sum_flag",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_OVERFLOW_PAIRS,
    },
    Subject {
        source: WIDE_OVERFLOW,
        entry: "wide_signed_sum_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_OVERFLOW_PAIRS,
    },
    Subject {
        source: WIDE_OVERFLOW,
        entry: "wide_signed_difference_flag",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_OVERFLOW_PAIRS,
    },
    Subject {
        source: WIDE_OVERFLOW,
        entry: "wide_signed_difference_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_OVERFLOW_PAIRS,
    },
    Subject {
        source: WIDE_OVERFLOW,
        entry: "wide_saturating_sum_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_OVERFLOW_PAIRS,
    },
    Subject {
        source: WIDE_OVERFLOW,
        entry: "wide_saturating_sum_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_OVERFLOW_PAIRS,
    },
    Subject {
        source: WIDE_OVERFLOW,
        entry: "wide_saturating_difference_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_OVERFLOW_PAIRS,
    },
    Subject {
        source: WIDE_OVERFLOW,
        entry: "wide_saturating_difference_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_OVERFLOW_PAIRS,
    },
    Subject {
        source: FLOATING_CLASS,
        entry: "classed_double",
        widths: &[Width::Double],
        answer: Width::Wide,
        cases: CLASSED_DOUBLES,
    },
    Subject {
        source: FLOATING_CLASS,
        entry: "classed_single",
        widths: &[Width::Single],
        answer: Width::Wide,
        cases: CLASSED_SINGLES,
    },
    Subject {
        source: FLOATING_CLASS,
        entry: "a_double_that_is_not_a_number",
        widths: &[Width::Double],
        answer: Width::Wide,
        cases: CLASSED_DOUBLES,
    },
    Subject {
        source: FLOATING_CLASS,
        entry: "a_double_that_is_finite",
        widths: &[Width::Double],
        answer: Width::Wide,
        cases: CLASSED_DOUBLES,
    },
    Subject {
        source: FLOATING_CLASS,
        entry: "a_single_that_is_normal",
        widths: &[Width::Single],
        answer: Width::Wide,
        cases: CLASSED_SINGLES,
    },
    Subject {
        source: HALF_ORDERING,
        entry: "half_ordering",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: PAIRED_HALVES,
    },
    Subject {
        source: HALF_CLASS,
        entry: "half_class",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: CLASSED_HALVES,
    },
    Subject {
        source: HALF_MAXIMUM,
        entry: "half_maximum",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: PAIRED_HALVES,
    },
    Subject {
        source: FLOAT_THROUGH_BITS,
        entry: "float_through_bits",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[
            &[ONE, TWO_AND_A_HALF],
            &[MINUS_THREE, TWO_AND_A_HALF],
            &[0, 0],
            &[ONE, ONE],
        ],
    },
    Subject {
        source: FLOAT_PHI_EDGE,
        entry: "float_phi_edge",
        widths: &[Width::Double, Width::Double, Width::Wide],
        answer: Width::Double,
        cases: &[
            &[ONE, TWO_AND_A_HALF, 0],
            &[ONE, TWO_AND_A_HALF, 1],
            &[MINUS_THREE, TWO_AND_A_HALF, 0],
            &[MINUS_THREE, TWO_AND_A_HALF, 1],
        ],
    },
    Subject {
        source: WIDE_MULTIPLY_OVERFLOW,
        entry: "wide_signed_overflowed",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[
            &[0, 0],
            &[3, 7],
            &[0xffff_ffff_ffff_ffff, 7],
            &[0xffff_ffff, 0xffff_ffff],
            &[0x8000_0000_0000_0000, 2],
            &[0x7fff_ffff_ffff_ffff, 2],
            &[0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff],
        ],
    },
    Subject {
        source: CROSSING_AGGREGATE,
        entry: "field_double",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: CROSSING_CASES,
    },
    Subject {
        source: CROSSING_AGGREGATE,
        entry: "field_integer",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: CROSSING_CASES,
    },
    Subject {
        source: CROSSING_AGGREGATE,
        entry: "answered_double",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: CROSSING_CASES,
    },
    Subject {
        source: CROSSING_AGGREGATE,
        entry: "answered_pair_double",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: CROSSING_CASES,
    },
    Subject {
        source: CROSSING_AGGREGATE,
        entry: "answered_pair_integer",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: CROSSING_CASES,
    },
    Subject {
        source: LANE_GATHER,
        entry: "lanes_that_differ",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: LANE_PATTERNS,
    },
    Subject {
        source: LANE_GATHER,
        entry: "lanes_that_agree",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: LANE_PATTERNS,
    },
    Subject {
        source: LANE_GATHER,
        entry: "lowest_lane_that_differs",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: LANE_PATTERNS,
    },
    Subject {
        source: LANE_SCALAR,
        entry: "bytes_at_both_ends",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: LANE_WORDS,
    },
    Subject {
        source: LANE_SCALAR,
        entry: "two_scattered_lanes",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: LANE_WORDS,
    },
    Subject {
        source: LANE_SCALAR,
        entry: "byte_of_a_loaded_register",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: LANE_PATTERNS,
    },
    Subject {
        source: LANE_SCALAR,
        entry: "bytes_of_a_loaded_register",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: LANE_PATTERNS,
    },
    Subject {
        source: LANE_SCALAR,
        entry: "byte_at_a_named_lane",
        widths: &[Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: LANE_PLACES,
    },
    Subject {
        source: LANE_SCALAR,
        entry: "byte_written_at_a_named_lane",
        widths: &[Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: LANE_PLACES,
    },
    Subject {
        source: COMPARISON_PAST_A_LOOP,
        entry: "sign_before_a_loop",
        widths: &[Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: COMPARISON_CASES,
    },
    Subject {
        source: COMPARISON_PAST_A_LOOP,
        entry: "sign_of_a_product",
        widths: &[Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: COMPARISON_CASES,
    },
    Subject {
        source: COMPARISON_PAST_A_LOOP,
        entry: "sign_of_a_wide_product",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: DIVIDE_PAIR_CASES,
    },
    Subject {
        source: CROWDED_PAIRS,
        entry: "reversed_crowded_low",
        widths: &[
            Width::Wide,
            Width::Wide,
            Width::Wide,
            Width::Wide,
            Width::Wide,
        ],
        answer: Width::Wide,
        cases: CROWDED_WORDS,
    },
    Subject {
        source: CROWDED_PAIRS,
        entry: "reversed_crowded_high",
        widths: &[
            Width::Wide,
            Width::Wide,
            Width::Wide,
            Width::Wide,
            Width::Wide,
        ],
        answer: Width::Wide,
        cases: CROWDED_WORDS,
    },
    Subject {
        source: CROWDED_PAIRS,
        entry: "recast_crowded_low",
        widths: &[
            Width::Wide,
            Width::Wide,
            Width::Wide,
            Width::Wide,
            Width::Wide,
        ],
        answer: Width::Wide,
        cases: CROWDED_WORDS,
    },
    Subject {
        source: CROWDED_PAIRS,
        entry: "recast_crowded_high",
        widths: &[
            Width::Wide,
            Width::Wide,
            Width::Wide,
            Width::Wide,
            Width::Wide,
        ],
        answer: Width::Wide,
        cases: CROWDED_WORDS,
    },
    Subject {
        source: PLAIN_ARITHMETIC,
        entry: "quotient_narrow",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: DIVIDED_NARROW,
    },
    Subject {
        source: PLAIN_ARITHMETIC,
        entry: "signed_quotient_narrow",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: DIVIDED_NARROW,
    },
    Subject {
        source: PLAIN_ARITHMETIC,
        entry: "remainder_narrow",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: DIVIDED_NARROW,
    },
    Subject {
        source: PLAIN_ARITHMETIC,
        entry: "signed_remainder_narrow",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: DIVIDED_NARROW,
    },
    Subject {
        source: PLAIN_ARITHMETIC,
        entry: "quotient_word",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: DIVIDED_WORDS,
    },
    Subject {
        source: PLAIN_ARITHMETIC,
        entry: "signed_quotient_word",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: DIVIDED_WORDS,
    },
    Subject {
        source: PLAIN_ARITHMETIC,
        entry: "remainder_word",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: DIVIDED_WORDS,
    },
    Subject {
        source: PLAIN_ARITHMETIC,
        entry: "signed_remainder_word",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: DIVIDED_WORDS,
    },
    Subject {
        source: PLAIN_ARITHMETIC,
        entry: "signed_shift_narrow",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: SIGNED_SHIFTS_NARROW,
    },
    Subject {
        source: PLAIN_ARITHMETIC,
        entry: "signed_shift_word",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: SIGNED_SHIFTS_WORDS,
    },
    Subject {
        source: PLAIN_ARITHMETIC,
        entry: "exclusive_narrow",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: EXCLUSIVE_NARROW,
    },
    Subject {
        source: PLAIN_ARITHMETIC,
        entry: "frozen_word",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: FROZEN_WORDS,
    },
    Subject {
        source: PLAIN_ARITHMETIC,
        entry: "frozen_narrow",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: FROZEN_NARROW,
    },
    Subject {
        source: PLAIN_ARITHMETIC,
        entry: "frozen_past_a_step",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WORD_CHOICES,
    },
    Subject {
        source: WIDE_CHOICES,
        entry: "smaller_word",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WORD_CHOICES,
    },
    Subject {
        source: WIDE_CHOICES,
        entry: "larger_word",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WORD_CHOICES,
    },
    Subject {
        source: WIDE_CHOICES,
        entry: "signed_smaller_word",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WORD_CHOICES,
    },
    Subject {
        source: WIDE_CHOICES,
        entry: "signed_larger_word",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WORD_CHOICES,
    },
    Subject {
        source: WIDE_CHOICES,
        entry: "smaller_pair_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_COMPARISON_CASES,
    },
    Subject {
        source: WIDE_CHOICES,
        entry: "smaller_pair_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_COMPARISON_CASES,
    },
    Subject {
        source: WIDE_CHOICES,
        entry: "larger_pair_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_COMPARISON_CASES,
    },
    Subject {
        source: WIDE_CHOICES,
        entry: "signed_smaller_pair_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_COMPARISON_CASES,
    },
    Subject {
        source: WIDE_CHOICES,
        entry: "signed_smaller_pair_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_COMPARISON_CASES,
    },
    Subject {
        source: WIDE_CHOICES,
        entry: "signed_larger_pair_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_COMPARISON_CASES,
    },
    Subject {
        source: WIDE_CHOICES,
        entry: "funnelled_left_word",
        widths: &[Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WORD_FUNNELS,
    },
    Subject {
        source: WIDE_CHOICES,
        entry: "funnelled_right_word",
        widths: &[Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WORD_FUNNELS,
    },
    Subject {
        source: WIDE_CHOICES,
        entry: "funnelled_left_pair_low",
        widths: &[
            Width::Wide,
            Width::Wide,
            Width::Wide,
            Width::Wide,
            Width::Wide,
        ],
        answer: Width::Wide,
        cases: PAIR_FUNNELS,
    },
    Subject {
        source: WIDE_CHOICES,
        entry: "funnelled_left_pair_high",
        widths: &[
            Width::Wide,
            Width::Wide,
            Width::Wide,
            Width::Wide,
            Width::Wide,
        ],
        answer: Width::Wide,
        cases: PAIR_FUNNELS,
    },
    Subject {
        source: WIDE_CHOICES,
        entry: "funnelled_right_pair_low",
        widths: &[
            Width::Wide,
            Width::Wide,
            Width::Wide,
            Width::Wide,
            Width::Wide,
        ],
        answer: Width::Wide,
        cases: PAIR_FUNNELS,
    },
    Subject {
        source: WIDE_CHOICES,
        entry: "funnelled_right_pair_high",
        widths: &[
            Width::Wide,
            Width::Wide,
            Width::Wide,
            Width::Wide,
            Width::Wide,
        ],
        answer: Width::Wide,
        cases: PAIR_FUNNELS,
    },
    Subject {
        source: COUNTED_BITS,
        entry: "leading_zeros_narrow",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: COUNTED_NARROW_WORDS,
    },
    Subject {
        source: COUNTED_BITS,
        entry: "leading_zeros_word",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: COUNTED_WORDS,
    },
    Subject {
        source: COUNTED_BITS,
        entry: "leading_zeros_pair",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: COUNTED_PAIRS,
    },
    Subject {
        source: COUNTED_BITS,
        entry: "trailing_zeros_narrow",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: COUNTED_NARROW_WORDS,
    },
    Subject {
        source: COUNTED_BITS,
        entry: "trailing_zeros_word",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: COUNTED_WORDS,
    },
    Subject {
        source: COUNTED_BITS,
        entry: "trailing_zeros_pair",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: COUNTED_PAIRS,
    },
    Subject {
        source: COUNTED_BITS,
        entry: "population_narrow",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: COUNTED_NARROW_WORDS,
    },
    Subject {
        source: COUNTED_BITS,
        entry: "population_word",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: COUNTED_WORDS,
    },
    Subject {
        source: COUNTED_BITS,
        entry: "population_pair",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: COUNTED_PAIRS,
    },
    Subject {
        source: COUNTED_BITS,
        entry: "reversed_narrow",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: COUNTED_NARROW_WORDS,
    },
    Subject {
        source: COUNTED_BITS,
        entry: "reversed_word",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: COUNTED_WORDS,
    },
    Subject {
        source: COUNTED_BITS,
        entry: "reversed_pair_low",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: COUNTED_PAIRS,
    },
    Subject {
        source: COUNTED_BITS,
        entry: "reversed_pair_high",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: COUNTED_PAIRS,
    },
    Subject {
        source: WIDE_COMPARISON,
        entry: "wide_below",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_COMPARISON_CASES,
    },
    Subject {
        source: WIDE_COMPARISON,
        entry: "wide_below_or_equal",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_COMPARISON_CASES,
    },
    Subject {
        source: WIDE_COMPARISON,
        entry: "wide_above",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_COMPARISON_CASES,
    },
    Subject {
        source: WIDE_COMPARISON,
        entry: "wide_above_or_equal",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_COMPARISON_CASES,
    },
    Subject {
        source: WIDE_COMPARISON,
        entry: "wide_signed_below",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_COMPARISON_CASES,
    },
    Subject {
        source: WIDE_COMPARISON,
        entry: "wide_signed_below_or_equal",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_COMPARISON_CASES,
    },
    Subject {
        source: WIDE_COMPARISON,
        entry: "wide_signed_above",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_COMPARISON_CASES,
    },
    Subject {
        source: WIDE_COMPARISON,
        entry: "wide_signed_above_or_equal",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_COMPARISON_CASES,
    },
    Subject {
        source: WIDE_COMPARISON,
        entry: "wide_equal",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_COMPARISON_CASES,
    },
    Subject {
        source: WIDE_COMPARISON,
        entry: "wide_unequal",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_COMPARISON_CASES,
    },
    Subject {
        source: WIDE_COMPARISON,
        entry: "wide_below_chosen",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_COMPARISON_CASES,
    },
    Subject {
        source: WIDE_COMPARISON,
        entry: "wide_signed_below_chosen",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_COMPARISON_CASES,
    },
    Subject {
        source: QUAD_CLASS,
        entry: "quad_class",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_CLASSED,
    },
    Subject {
        source: QUAD_CLASS,
        entry: "quad_is_finite",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_CLASSED,
    },
    Subject {
        source: QUAD_CLASS,
        entry: "quad_is_not_a_number",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_CLASSED,
    },
    Subject {
        source: PAIR_BITWISE,
        entry: "right_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: PAIR_BITWISE_CASES,
    },
    Subject {
        source: PAIR_BITWISE,
        entry: "right_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: PAIR_BITWISE_CASES,
    },
    Subject {
        source: PAIR_BITWISE,
        entry: "signed_right_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: PAIR_BITWISE_CASES,
    },
    Subject {
        source: PAIR_BITWISE,
        entry: "signed_right_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: PAIR_BITWISE_CASES,
    },
    Subject {
        source: PAIR_BITWISE,
        entry: "left_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: PAIR_BITWISE_CASES,
    },
    Subject {
        source: PAIR_BITWISE,
        entry: "left_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: PAIR_BITWISE_CASES,
    },
    Subject {
        source: PAIR_BITWISE,
        entry: "right_then_source_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: PAIR_BITWISE_CASES,
    },
    Subject {
        source: PAIR_BITWISE,
        entry: "right_then_source_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: PAIR_BITWISE_CASES,
    },
    Subject {
        source: PAIR_BITWISE,
        entry: "conjoined_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: PAIR_BITWISE_CASES,
    },
    Subject {
        source: PAIR_BITWISE,
        entry: "conjoined_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: PAIR_BITWISE_CASES,
    },
    Subject {
        source: PAIR_BITWISE,
        entry: "disjoined_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: PAIR_BITWISE_CASES,
    },
    Subject {
        source: PAIR_BITWISE,
        entry: "conjoined_then_both_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: PAIR_BITWISE_CASES,
    },
    Subject {
        source: PAIR_BITWISE,
        entry: "conjoined_then_both_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: PAIR_BITWISE_CASES,
    },
    Subject {
        source: PAIR_BITWISE,
        entry: "conjoined_over_first_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: PAIR_BITWISE_CASES,
    },
    Subject {
        source: PAIR_BITWISE,
        entry: "disjoined_over_second_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: PAIR_BITWISE_CASES,
    },
    Subject {
        source: PAIR_BITWISE,
        entry: "swapped_then_both_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: PAIR_BITWISE_CASES,
    },
    Subject {
        source: PAIR_BITWISE,
        entry: "conjoined_then_both_crossed",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: PAIR_BITWISE_CASES,
    },
    Subject {
        source: PAIR_BITWISE,
        entry: "conjoined_then_apart_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: PAIR_BITWISE_CASES,
    },
    Subject {
        source: PAIR_THROUGH_A_RECORD,
        entry: "kept_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: DIVIDE_PAIR_CASES,
    },
    Subject {
        source: PAIR_THROUGH_A_RECORD,
        entry: "kept_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: DIVIDE_PAIR_CASES,
    },
    Subject {
        source: PAIR_THROUGH_A_RECORD,
        entry: "taken_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: DIVIDE_PAIR_CASES,
    },
    Subject {
        source: PAIR_THROUGH_A_RECORD,
        entry: "taken_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: DIVIDE_PAIR_CASES,
    },
    Subject {
        source: PAIR_THROUGH_A_RECORD,
        entry: "summed_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: DIVIDE_PAIR_CASES,
    },
    Subject {
        source: PAIR_THROUGH_A_RECORD,
        entry: "summed_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: DIVIDE_PAIR_CASES,
    },
    Subject {
        source: PAIR_THROUGH_A_RECORD,
        entry: "stepped_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: DIVIDE_PAIR_CASES,
    },
    Subject {
        source: PAIR_THROUGH_A_RECORD,
        entry: "stepped_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: DIVIDE_PAIR_CASES,
    },
    Subject {
        source: PAIR_THROUGH_A_RECORD,
        entry: "chosen_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: DIVIDE_PAIR_CASES,
    },
    Subject {
        source: PAIR_THROUGH_A_RECORD,
        entry: "chosen_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: DIVIDE_PAIR_CASES,
    },
    Subject {
        source: PAIR_THROUGH_A_RECORD,
        entry: "third_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: DIVIDE_PAIR_CASES,
    },
    Subject {
        source: PAIR_THROUGH_A_RECORD,
        entry: "third_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: DIVIDE_PAIR_CASES,
    },
    Subject {
        source: PAIR_THROUGH_A_RECORD,
        entry: "shifted_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: DIVIDE_PAIR_CASES,
    },
    Subject {
        source: PAIR_THROUGH_A_RECORD,
        entry: "shifted_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: DIVIDE_PAIR_CASES,
    },
    Subject {
        source: PAIR_THROUGH_A_RECORD,
        entry: "placed_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: DIVIDE_PAIR_CASES,
    },
    Subject {
        source: PAIR_THROUGH_A_RECORD,
        entry: "placed_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: DIVIDE_PAIR_CASES,
    },
    Subject {
        source: DIVIDE_PAIR,
        entry: "unsigned_quotient_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: DIVIDE_PAIR_CASES,
    },
    Subject {
        source: DIVIDE_PAIR,
        entry: "unsigned_quotient_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: DIVIDE_PAIR_CASES,
    },
    Subject {
        source: DIVIDE_PAIR,
        entry: "unsigned_remainder_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: DIVIDE_PAIR_CASES,
    },
    Subject {
        source: DIVIDE_PAIR,
        entry: "unsigned_remainder_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: DIVIDE_PAIR_CASES,
    },
    Subject {
        source: DIVIDE_PAIR,
        entry: "signed_quotient_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: DIVIDE_PAIR_CASES,
    },
    Subject {
        source: DIVIDE_PAIR,
        entry: "signed_quotient_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: DIVIDE_PAIR_CASES,
    },
    Subject {
        source: DIVIDE_PAIR,
        entry: "signed_remainder_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: DIVIDE_PAIR_CASES,
    },
    Subject {
        source: DIVIDE_PAIR,
        entry: "signed_remainder_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: DIVIDE_PAIR_CASES,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "quad_sum_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_PAIRS,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "quad_sum_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_PAIRS,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "quad_difference_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_PAIRS,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "quad_product_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_PAIRS,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "quad_quotient_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_PAIRS,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "quad_four_records_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_PAIRS,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "quad_ordering",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_ORDERINGS,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "quad_ordered_below",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_ORDERINGS,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "quad_unordered_at_or_above",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_ORDERINGS,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "quad_ordered_at_or_above",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_ORDERINGS,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "quad_unordered_at_or_below",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_ORDERINGS,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "quad_unordered_above",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_ORDERINGS,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "quad_ordered_at_all",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_ORDERINGS,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "quad_two_orderings",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_ORDERINGS,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "quad_four_orderings",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_ORDERINGS,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "quad_eight_orderings",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_ORDERINGS,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "quad_chosen_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_ORDERINGS,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "quad_chosen_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_ORDERINGS,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "quad_negated_low",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_VALUES,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "quad_negated_high",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_VALUES,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "quad_negated_twice_high",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_VALUES,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "quad_narrowed_double",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_VALUES,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "word_from_quad",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_VALUES,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "quad_from_pair_low",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_VALUES,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "double_from_signed_pair",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_VALUES,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "double_from_unsigned_pair",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_VALUES,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "quad_widened_double_high",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: QUAD_WORDS,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "quad_from_word_low",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: QUAD_WORDS,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "quad_from_unsigned_word_low",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: QUAD_WORDS,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "quad_from_byte_low",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: QUAD_WORDS,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "quad_from_unsigned_byte_low",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: QUAD_WORDS,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "quad_from_halfword_low",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: QUAD_WORDS,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "quad_from_unsigned_halfword_low",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: QUAD_WORDS,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "signed_pair_from_double_high",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: QUAD_WORDS,
    },
    Subject {
        source: QUAD_RECORDS,
        entry: "unsigned_pair_from_double_high",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: QUAD_WORDS,
    },
    Subject {
        source: DIVIDE_PAIR,
        entry: "unsigned_quotient_entered",
        widths: &[
            Width::Wide,
            Width::Wide,
            Width::Wide,
            Width::Wide,
            Width::Wide,
        ],
        answer: Width::Wide,
        cases: DIVIDE_PAIR_ENTERED_CASES,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "placed_0",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_WORDS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "placed_1",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_WORDS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "placed_2",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_WORDS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "placed_3",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_WORDS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "turned_0",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_WORDS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "turned_1",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_WORDS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "turned_2",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_WORDS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "turned_3",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_WORDS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "signed_turned_0",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_WORDS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "signed_turned_1",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_WORDS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "signed_turned_2",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_WORDS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "signed_turned_3",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_WORDS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "raised_0",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_WORDS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "raised_1",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_WORDS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "raised_2",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_WORDS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "raised_3",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_WORDS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "summed_0",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_WORDS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "summed_1",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_WORDS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "summed_2",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_WORDS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "summed_3",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_WORDS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "differenced_0",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_WORDS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "differenced_1",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_WORDS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "differenced_2",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_WORDS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "differenced_3",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_WORDS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "multiplied_0",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_WORDS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "multiplied_1",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_WORDS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "multiplied_2",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_WORDS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "multiplied_3",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_WORDS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "masked",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_WORDS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "joined",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_WORDS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "differed",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_WORDS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "widened_2",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_PAIRS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "widened_3",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_PAIRS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "unwidened_2",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_PAIRS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "reciprocal_low",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_PAIRS,
    },
    Subject {
        source: BROAD_HALVES,
        entry: "reciprocal_high",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: BROAD_PAIRS,
    },
    Subject {
        source: SIGNS_AND_LIMITS,
        entry: "added_signed_saturating_pair_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: SATURATED_PAIRS,
    },
    Subject {
        source: SIGNS_AND_LIMITS,
        entry: "added_signed_saturating_pair_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: SATURATED_PAIRS,
    },
    Subject {
        source: SIGNS_AND_LIMITS,
        entry: "taken_signed_saturating_pair_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: SATURATED_PAIRS,
    },
    Subject {
        source: SIGNS_AND_LIMITS,
        entry: "taken_signed_saturating_pair_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: SATURATED_PAIRS,
    },
    Subject {
        source: SIGNS_AND_LIMITS,
        entry: "single_sign_carried",
        widths: &[Width::Single, Width::Single],
        answer: Width::Wide,
        cases: SIGNED_SINGLES,
    },
    Subject {
        source: SIGNS_AND_LIMITS,
        entry: "single_magnitude",
        widths: &[Width::Single],
        answer: Width::Wide,
        cases: MAGNITUDE_SINGLES,
    },
    Subject {
        source: SIGNS_AND_LIMITS,
        entry: "quad_sign_carried_low",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: SIGNED_QUADS,
    },
    Subject {
        source: SIGNS_AND_LIMITS,
        entry: "quad_sign_carried_high",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: SIGNED_QUADS,
    },
    Subject {
        source: SIGNS_AND_LIMITS,
        entry: "quad_magnitude_low",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: MAGNITUDE_QUADS,
    },
    Subject {
        source: SIGNS_AND_LIMITS,
        entry: "quad_magnitude_high",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: MAGNITUDE_QUADS,
    },
    Subject {
        source: SIGNS_AND_LIMITS,
        entry: "guarded_trap",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: UNREACHED_TRAPS,
    },
    Subject {
        source: SIGNS_AND_LIMITS,
        entry: "clamped_unsigned_wide",
        widths: &[Width::Double],
        answer: Width::Wide,
        cases: CLAMPED_DOUBLES,
    },
    Subject {
        source: SIGNS_AND_LIMITS,
        entry: "clamped_single_narrow_unsigned",
        widths: &[Width::Single],
        answer: Width::Wide,
        cases: CLAMPED_SINGLES,
    },
    Subject {
        source: SIGNS_AND_LIMITS,
        entry: "clamped_single_narrow_signed",
        widths: &[Width::Single],
        answer: Width::Wide,
        cases: CLAMPED_SINGLES,
    },
    Subject {
        source: SIGNS_AND_LIMITS,
        entry: "clamped_single_wide_unsigned",
        widths: &[Width::Single],
        answer: Width::Wide,
        cases: CLAMPED_SINGLES,
    },
    Subject {
        source: SIGNS_AND_LIMITS,
        entry: "clamped_single_wide_signed",
        widths: &[Width::Single],
        answer: Width::Wide,
        cases: CLAMPED_SINGLES,
    },
    Subject {
        source: OPERANDS_THAT_DIE,
        entry: "wide_below_then_equal",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_COMPARISON_CASES,
    },
    Subject {
        source: OPERANDS_THAT_DIE,
        entry: "wide_equal_then_below",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_COMPARISON_CASES,
    },
    Subject {
        source: OPERANDS_THAT_DIE,
        entry: "wide_signed_below_then_above",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_COMPARISON_CASES,
    },
    Subject {
        source: OPERANDS_THAT_DIE,
        entry: "wide_below_with_pairs_kept",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_COMPARISON_CASES,
    },
    Subject {
        source: OPERANDS_THAT_DIE,
        entry: "wide_equal_with_pairs_kept",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: WIDE_COMPARISON_CASES,
    },
    Subject {
        source: OPERANDS_THAT_DIE,
        entry: "loaded_through_dying_base",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: PLACES_IN_A_ROW,
    },
    Subject {
        source: OPERANDS_THAT_DIE,
        entry: "entered_swapped",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: ENTERED_WORDS,
    },
    Subject {
        source: OPERANDS_THAT_DIE,
        entry: "entered_for_a_pair_high",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: ENTERED_WORDS,
    },
    Subject {
        source: OPERANDS_THAT_DIE,
        entry: "entered_for_a_pair_low",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: ENTERED_WORDS,
    },
    Subject {
        source: HALF_AND_INTEGER,
        entry: "half_from_signed_word",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: INTEGERS_TO_HALVES_WORDS,
    },
    Subject {
        source: HALF_AND_INTEGER,
        entry: "half_from_unsigned_word",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: INTEGERS_TO_HALVES_WORDS,
    },
    Subject {
        source: HALF_AND_INTEGER,
        entry: "half_from_signed_narrow",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: INTEGERS_TO_HALVES_NARROW,
    },
    Subject {
        source: HALF_AND_INTEGER,
        entry: "half_from_unsigned_narrow",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: INTEGERS_TO_HALVES_NARROW,
    },
    Subject {
        source: HALF_ARITHMETIC,
        entry: "half_widened_double",
        widths: &[Width::Narrow],
        answer: Width::Wide,
        cases: WIDENED_HALVES,
    },
    Subject {
        source: HALF_ARITHMETIC,
        entry: "half_round_trip_double",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: WIDENED_HALVES,
    },
    Subject {
        source: HALF_ARITHMETIC,
        entry: "double_narrowed_half",
        widths: &[Width::Wide],
        answer: Width::Narrow,
        cases: NARROWED_DOUBLES,
    },
    Subject {
        source: QUAD_CROSSINGS,
        entry: "quad_from_half_low",
        widths: &[Width::Narrow],
        answer: Width::Wide,
        cases: CROSSED_HALVES,
    },
    Subject {
        source: QUAD_CROSSINGS,
        entry: "quad_from_half_high",
        widths: &[Width::Narrow],
        answer: Width::Wide,
        cases: CROSSED_HALVES,
    },
    Subject {
        source: QUAD_CROSSINGS,
        entry: "half_from_quad",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Narrow,
        cases: QUAD_VALUES,
    },
    Subject {
        source: QUAD_CROSSINGS,
        entry: "quad_from_single_low",
        widths: &[Width::Single],
        answer: Width::Wide,
        cases: CROSSED_SINGLES,
    },
    Subject {
        source: QUAD_CROSSINGS,
        entry: "quad_from_single_high",
        widths: &[Width::Single],
        answer: Width::Wide,
        cases: CROSSED_SINGLES,
    },
    Subject {
        source: QUAD_CROSSINGS,
        entry: "single_from_quad",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Narrow,
        cases: QUAD_VALUES,
    },
    Subject {
        source: QUAD_CROSSINGS,
        entry: "quad_from_unsigned_pair_low",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_VALUES,
    },
    Subject {
        source: QUAD_CROSSINGS,
        entry: "quad_from_unsigned_pair_high",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_VALUES,
    },
    Subject {
        source: QUAD_CROSSINGS,
        entry: "narrow_from_quad",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Narrow,
        cases: QUAD_VALUES,
    },
    Subject {
        source: QUAD_CROSSINGS,
        entry: "narrow_unsigned_from_quad",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Narrow,
        cases: QUAD_VALUES,
    },
    Subject {
        source: QUAD_CROSSINGS,
        entry: "word_unsigned_from_quad",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_VALUES,
    },
    Subject {
        source: QUAD_CROSSINGS,
        entry: "pair_from_quad_low",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_VALUES,
    },
    Subject {
        source: QUAD_CROSSINGS,
        entry: "pair_from_quad_high",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_VALUES,
    },
    Subject {
        source: QUAD_CROSSINGS,
        entry: "unsigned_pair_from_quad_low",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_VALUES,
    },
    Subject {
        source: QUAD_CROSSINGS,
        entry: "unsigned_pair_from_quad_high",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_VALUES,
    },
    Subject {
        source: QUAD_CROSSINGS,
        entry: "single_from_signed_pair",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Narrow,
        cases: QUAD_VALUES,
    },
    Subject {
        source: QUAD_CROSSINGS,
        entry: "single_from_unsigned_pair",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Narrow,
        cases: QUAD_VALUES,
    },
    Subject {
        source: QUAD_CROSSINGS,
        entry: "signed_pair_from_single_low",
        widths: &[Width::Single],
        answer: Width::Wide,
        cases: CROSSED_SINGLES,
    },
    Subject {
        source: QUAD_CROSSINGS,
        entry: "signed_pair_from_single_high",
        widths: &[Width::Single],
        answer: Width::Wide,
        cases: CROSSED_SINGLES,
    },
    Subject {
        source: QUAD_CROSSINGS,
        entry: "unsigned_pair_from_single_low",
        widths: &[Width::Single],
        answer: Width::Wide,
        cases: CROSSED_SINGLES,
    },
    Subject {
        source: QUAD_CROSSINGS,
        entry: "unsigned_pair_from_single_high",
        widths: &[Width::Single],
        answer: Width::Wide,
        cases: CROSSED_SINGLES,
    },
];

/// This frontend answers what LLVM's own evaluator answers.
///
/// The anchor. `lli` decides what each module means, the lowered PolyASM is
/// stepped on the same arguments, and the count is how many of them the two
/// agree on. A lowering that read `umul.with.overflow` as a plain multiply,
/// that took a neighbouring field out of a nested aggregate, that folded a
/// negative constant as a large positive one, or that widened at the wrong
/// step still lowers, still links and still runs; it answers different
/// numbers, and this is where that shows.
///
/// `choose` is asked only where its condition holds. The other arm carries
/// poison, and a value LLVM declines to fix is one no two evaluators owe each
/// other an agreement about.
///
/// An argument that never answered and one that answered wrongly are counted
/// apart. They are two different faults with two different owners: a refusal
/// is a body this frontend declined to spell or a record it stubbed, and a
/// disagreement is a body it spelled and got wrong. Reading them as one list
/// hides which of the two moved, and the per-body tally above the two lists
/// is what says how far a change reached without reading either.
#[test]
fn every_argument_answers_what_llvms_own_evaluator_answers() {
    let mut agreed = 0;
    let mut owed = 0;
    let mut refused = Vec::new();
    let mut otherwise = Vec::new();
    let mut bodies = Vec::new();
    for subject in SUBJECTS {
        let mut short = Vec::new();
        let mut wrong = Vec::new();
        for case in subject.cases {
            owed += 1;
            assert_eq!(
                case.len(),
                subject.widths.len(),
                "{} is asked at an arity its signature does not name",
                subject.entry
            );
            let theirs = lli_answer(subject, case);
            match polytime_answer(subject, case) {
                Err(refusal) => {
                    short.push(format!(
                        "{} at {case:?} {refusal}",
                        subject.entry
                    ));
                }
                Ok(held) => {
                    let ours = held & subject.answer.mask();
                    if ours == theirs {
                        agreed += 1;
                    } else {
                        wrong.push(format!(
                            "{} at {case:?} answers {ours} where {EVALUATOR} \
                             answers {theirs}",
                            subject.entry
                        ));
                    }
                }
            }
        }
        if !short.is_empty() || !wrong.is_empty() {
            bodies.push(format!(
                "{}\trefused {}\totherwise {}\tof {}",
                subject.entry,
                short.len(),
                wrong.len(),
                subject.cases.len()
            ));
        }
        refused.extend(short);
        otherwise.extend(wrong);
    }

    assert!(
        refused.is_empty() && otherwise.is_empty(),
        "{} of {owed} arguments are refused and {} answer otherwise and \
         {agreed} agreed, over {} of {} bodies:\n{}\n\nrefused:\n{}\n\n\
         otherwise:\n{}",
        refused.len(),
        otherwise.len(),
        bodies.len(),
        SUBJECTS.len(),
        bodies.join("\n"),
        refused.join("\n"),
        otherwise.join("\n")
    );
    assert_eq!(
        agreed,
        owed,
        "{agreed} of {owed} arguments agreed over {} bodies, with {} refused \
         and {} otherwise",
        SUBJECTS.len(),
        refused.len(),
        otherwise.len()
    );
    assert!(
        agreed >= SUBJECTS.len(),
        "{agreed} arguments agreed of {owed} owed, fewer than the {} bodies \
         asked, with {} refused and {} otherwise",
        SUBJECTS.len(),
        refused.len(),
        otherwise.len()
    );
}

/// Non-inbounds address arithmetic: negative and wrapping indices remain
/// defined because the computed pointers are never dereferenced.
#[test]
fn gep_scale_matches_llvm_for_negative_narrow_and_wrapping_indices() {
    const CASES: &[u64] = &[
        0,
        1,
        u64::MAX,
        0x8000_0000_0000_0000,
        0x7fff_ffff_ffff_ffff,
        0x1234_5678_89ab_cdef,
    ];
    for stride in [0_u64, 1, 2, 3, 4, 8, 16, 1 << 31, 1 << 62] {
        for width in [8, 16, 32, 64] {
            let index = if width == 64 {
                String::new()
            } else {
                format!("%index = trunc i64 %raw to i{width}\n")
            };
            let name = if width == 64 { "raw" } else { "index" };
            let source = format!(
                "target datalayout = \"e-p:64:64\"\n\
                 define i64 @scaled(i64 %raw) {{\n\
                 {index}\
                 %p = getelementptr [{stride} x i8], ptr null, i{width} %{name}\n\
                 %value = ptrtoint ptr %p to i64\n\
                 ret i64 %value\n}}\n"
            );
            let subject = Subject {
                source: Box::leak(source.into_boxed_str()),
                entry: "scaled",
                widths: &[Width::Wide],
                answer: Width::Wide,
                cases: &[],
            };
            for &raw in CASES {
                let args = [raw];
                let actual = polytime_answer(&subject, &args).unwrap();
                assert_eq!(
                    actual,
                    lli_answer(&subject, &args),
                    "stride={stride} width={width} raw={raw:#x}"
                );
            }
        }
    }
}

#[test]
fn zero_extended_gep_indices_match_llvm_at_signed_boundaries() {
    for (source_bits, index_bits) in
        [(8, 16), (8, 32), (16, 32), (8, 64), (16, 64), (32, 64)]
    {
        for stride in [1_u64, 2, 3, 4, 8, 1 << 31, 1 << 62] {
            let source = format!(
                "target datalayout = \"e-p:64:64\"\n\
                 define i64 @scaled_zero_extended(i64 %raw) {{\n\
                 %narrow = trunc i64 %raw to i{source_bits}\n\
                 %index = zext i{source_bits} %narrow to i{index_bits}\n\
                 %p = getelementptr [{stride} x i8], ptr null, i{index_bits} %index\n\
                 %value = ptrtoint ptr %p to i64\n\
                 ret i64 %value\n}}\n"
            );
            let subject = Subject {
                source: Box::leak(source.into_boxed_str()),
                entry: "scaled_zero_extended",
                widths: &[Width::Wide],
                answer: Width::Wide,
                cases: &[],
            };
            for raw in
                [0, 1, 127, 128, 255, 32768, 65535, 0x8000_0000, u64::MAX]
            {
                let args = [raw];
                assert_eq!(
                    polytime_answer(&subject, &args).unwrap(),
                    lli_answer(&subject, &args),
                    "source={source_bits} index={index_bits} stride={stride} raw={raw:#x}"
                );
            }
        }
    }
}

#[test]
fn narrow_bitwise_inputs_match_llvm_with_full_width_and_shared_values() {
    const CASES: &[[u64; 2]] = &[
        [0, 0],
        [u64::MAX, 0],
        [0, u64::MAX],
        [u64::MAX, u64::MAX],
        [0x80, 0x7f],
        [0x8000, 0x7fff],
        [0x1234_5678_89ab_cdef, 0xfedc_ba98_7654_3210],
        [0xffff_ffff_0000_0100, 0x8000_0000_0001_0000],
    ];
    for bits in [8, 16] {
        for operation in ["and", "or", "xor"] {
            for kind in [
                "sole",
                "shared_truncation",
                "shared_bitwise",
                "control_reader",
            ] {
                let answer = match kind {
                    "shared_truncation" => format!(
                        "%other = zext i{bits} %left to i64\n\
                         %answer = xor i64 %wide, %other\nret i64 %answer"
                    ),
                    "shared_bitwise" => format!(
                        "%other = sext i{bits} %mixed to i64\n\
                         %answer = xor i64 %wide, %other\nret i64 %answer"
                    ),
                    "control_reader" => format!(
                        "%negative = icmp slt i{bits} %mixed, 0\n\
                         br i1 %negative, label %yes, label %no\n\
                         yes:\nret i64 %wide\nno:\nret i64 %noise"
                    ),
                    _ => "%answer = xor i64 %wide, %noise\nret i64 %answer"
                        .to_owned(),
                };
                let source = format!(
                    "define i64 @narrow_bitwise_values(i64 %a, i64 %b) {{\n\
                     %left = trunc i64 %a to i{bits}\n\
                     %right = trunc i64 %b to i{bits}\n\
                     %noise = add i64 %b, 9223372036854775791\n\
                     %mixed = {operation} i{bits} %left, %right\n\
                     %wide = zext i{bits} %mixed to i64\n\
                     {answer}\n}}\n"
                );
                let subject = Subject {
                    source: Box::leak(source.into_boxed_str()),
                    entry: "narrow_bitwise_values",
                    widths: &[Width::Wide, Width::Wide],
                    answer: Width::Wide,
                    cases: &[],
                };
                for args in CASES {
                    assert_eq!(
                        polytime_answer(&subject, args).unwrap(),
                        lli_answer(&subject, args),
                        "bits={bits}, operation={operation}, kind={kind}, args={args:x?}"
                    );
                }
            }
        }
    }
}
