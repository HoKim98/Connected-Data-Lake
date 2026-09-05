//! Bodies whose register comes wholly from memory, judged by LLVM's own
//! evaluator.
//!
//! `against_lli.rs` beside this one settles what a body answers, and it can
//! only ask a body whose arguments are numbers and whose answer is one:
//! its driver spells a call and prints what came back. Every vector body this
//! frontend lowers has the other shape. A byte search takes the address of
//! its haystack and writes its answer through a pointer, so `lli` was never
//! asked one of them, and the whole lane and vector family stood judged by a
//! table a person wrote out by hand in `vector.rs`.
//!
//! # Why a hand-written table is not enough for these
//!
//! A mutation put one byte of skew into both paths of the lane address, and
//! four bodies stayed green: the write and the read ride the same address
//! arithmetic, so a skew that moves where a lane is written moves where it is
//! read by exactly as much and cancels. A table of expected bytes cannot see
//! that, and neither can a run that puts the register together itself.
//!
//! What sees it is a register that arrives whole from memory a *different*
//! machine placed. The bodies here are that shape: the vector is loaded from
//! an address the harness filled, so only the read rides the lowering's
//! arithmetic, and the same mutation turns every one of them red.
//!
//! # What the driver has to do that the other one does not
//!
//! `lli` gets globals to read from, a global to write into, and a `main` that
//! calls the body and prints the bytes that landed. This tree's run gets the
//! same bytes copied into its linear memory at a settled address, the
//! addresses handed over as the arguments, and the same bytes read back out.
//! Neither side is told what the answer should be by anything but the other.
//!
//! # Why four fixtures lost a flag
//!
//! The two sides only hold each other to account while they are reading the
//! same text, so a fixture one of them will not parse is a fixture neither
//! can be asked. The evaluator on this machine is eighteen and
//! `getelementptr inbounds nuw` is spelled from nineteen on, so the four
//! window fixtures stated a flag it stops at. That flag is a promise about
//! an address that cannot wrap, and this frontend reads no such promise: it
//! walks the same bytes with it and without it. So it came off the four
//! fixtures rather than the four bodies being left unjudged, and what is
//! still stated there is `inbounds`, which is the part that says where the
//! address may go.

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
const EVALUATOR: &str = "lli";

/// Every lane shifted by one constant, and by one the caller names.
const VECTOR_SHIFT: &str = include_str!("fixtures/vector-shift.ll");

/// Every lane shifted by a different constant.
const VECTOR_SHIFT_APART: &str = include_str!("fixtures/vector-shift-apart.ll");

/// Two registers compared lane for lane, and the answer kept as lanes.
const VECTOR_COMPARE: &str = include_str!("fixtures/vector-compare.ll");

/// The high bit of every lane gathered into one word.
const VECTOR_BITMASK: &str = include_str!("fixtures/vector-bitmask.ll");

/// One register held against constant lanes.
const VECTOR_CONSTANT_LANES: &str =
    include_str!("fixtures/vector-constant-lanes.ll");

/// Two comparisons over four registers, joined lane for lane.
const VECTOR_LANE_EXCLUSIVE: &str =
    include_str!("fixtures/vector-lane-exclusive.ll");

/// A word copied under a scope the mid-end attaches to the access.
const METADATA_OPERAND: &str = include_str!("fixtures/metadata-operand.ll");

/// An equality gathered a bit per lane.
const VECTOR_BITMASK_EQUAL: &str =
    include_str!("fixtures/vector-bitmask-equal.ll");

/// An ordering gathered a bit per lane.
const VECTOR_BITMASK_ORDERING: &str =
    include_str!("fixtures/vector-bitmask-ordering.ll");

/// A signed pair of gathers over one register.
const VECTOR_BITMASK_SIGNED_PAIR: &str =
    include_str!("fixtures/vector-bitmask-signed-pair.ll");

/// An equality's negation, gathered a bit per lane.
const VECTOR_BITMASK_UNEQUAL: &str =
    include_str!("fixtures/vector-bitmask-unequal.ll");

/// The bitwise rows over whole registers.
const VECTOR_BITWISE: &str = include_str!("fixtures/vector-bitwise.ll");

/// An ordering held lane for lane.
const VECTOR_COMPARE_ORDERING: &str =
    include_str!("fixtures/vector-compare-ordering.ll");

/// A comparison whose answer is widened before it is kept.
const VECTOR_COMPARE_WIDENED: &str =
    include_str!("fixtures/vector-compare-widened.ll");

/// One register held against constant lanes that are not all alike.
const VECTOR_CONSTANT_LANES_DIFFER: &str =
    include_str!("fixtures/vector-constant-lanes-differ.ll");

/// A body that wants more vector registers at once than the file promises.
const VECTOR_CROWDED: &str = include_str!("fixtures/vector-crowded.ll");

/// Lanes twice as wide as a byte.
const VECTOR_HALF_LANES: &str = include_str!("fixtures/vector-half-lanes.ll");

/// Two comparisons over four registers, joined and gathered.
const VECTOR_LANE_CONJUNCTION: &str =
    include_str!("fixtures/vector-lane-conjunction.ll");

/// The same shape with an ordering in place of an equality.
const VECTOR_LANE_CONJUNCTION_ORDERING: &str =
    include_str!("fixtures/vector-lane-conjunction-ordering.ll");

/// The same shape with the joined answer widened rather than gathered.
const VECTOR_LANE_CONJUNCTION_WIDENED: &str =
    include_str!("fixtures/vector-lane-conjunction-widened.ll");

/// A register read as halves of eight bytes.
const VECTOR_LANE_HALVES: &str = include_str!("fixtures/vector-lane-halves.ll");

/// One lane read out of a register the caller names the place of.
const VECTOR_LANE_OUT: &str = include_str!("fixtures/vector-lane-out.ll");

/// One comparison read twice, gathered and joined in both orders.
const VECTOR_LANE_TWICE: &str = include_str!("fixtures/vector-lane-twice.ll");

/// One lane written where the register's own width is named.
const VECTOR_LANE_WRITTEN: &str =
    include_str!("fixtures/vector-lane-written.ll");

/// A vector joined at a block two edges reach.
const VECTOR_PHI_JOIN: &str = include_str!("fixtures/vector-phi-join.ll");

/// Every lane of a register put back the other way round.
const VECTOR_REVERSED: &str = include_str!("fixtures/vector-reversed.ll");

/// Two registers taken apart and put back a lane at a time.
const VECTOR_SHUFFLE: &str = include_str!("fixtures/vector-shuffle.ll");

/// A comparison whose reader stands in a block laid out after it.
const VECTOR_LANE_LATE_BLOCK: &str =
    include_str!("fixtures/vector-lane-late-block.ll");

/// A comparison read in a block other than the one it was made in.
const VECTOR_LANE_ACROSS: &str = include_str!("fixtures/vector-lane-across.ll");

/// A comparison's own side, read after the comparison that consumed it.
const VECTOR_LANE_KEPT: &str = include_str!("fixtures/vector-lane-kept.ll");

/// One byte broadcast over a whole register.
const VECTOR_SPLAT: &str = include_str!("fixtures/vector-splat.ll");

/// A register broadcast from a lane that arrived out of memory.
const VECTOR_LANE_ELSEWHERE: &str =
    include_str!("fixtures/vector-lane-elsewhere.ll");

/// Every lane put where a second register says to put it.
const VECTOR_SWIZZLE: &str = include_str!("fixtures/vector-swizzle.ll");

/// The orders and insertions the seeded bodies make, over a loaded register.
///
/// Four bodies beside this judgement build their register out of one byte the
/// caller hands them: an insertion into the lowest lane and then an order.
/// Every lane of what they answer is that one byte, so an order read the
/// wrong way round answers the same sixteen bytes as one read the right way,
/// and a mutation in the lane arithmetic cancels itself between the write and
/// the read. These are the same four shapes over a register that arrived out
/// of memory with a different byte in every lane, which is where an order
/// says which lane it took and an insertion says which lane it wrote.
const VECTOR_LANES_FROM_A_LOAD: &str =
    include_str!("fixtures/vector-lanes-from-a-load.ll");

/// Lanes twice as wide as a byte, every one of them shifted by a constant.
const VECTOR_HALF_LANE_SHIFT: &str =
    include_str!("fixtures/vector-half-lane-shift.ll");

/// A whole vector carried round a loop as the value an edge writes.
const VECTOR_PHI_CARRIED: &str = include_str!("fixtures/vector-phi-carried.ll");

/// Four windows of one needle, gathered into one word.
const VECTOR_LANE_WINDOW: &str = include_str!("fixtures/vector-lane-window.ll");

/// The same four windows, walked round a loop.
const VECTOR_LANE_LOOP_WINDOW: &str =
    include_str!("fixtures/vector-lane-loop-window.ll");

/// The same four windows, each one told apart from the three beside it.
const VECTOR_LANE_WINDOW_TWICE: &str =
    include_str!("fixtures/vector-lane-window-twice.ll");

/// One register held against constant lanes some of which nothing wrote.
const VECTOR_POISONED_LANES: &str =
    include_str!("fixtures/vector-poisoned-lanes.ll");

/// The same shape where the lanes something did write disagree.
const VECTOR_POISONED_LANES_DIFFER: &str =
    include_str!("fixtures/vector-poisoned-lanes-differ.ll");

/// An order one place of which names no lane at all.
const VECTOR_UNDEFINED_LANE: &str =
    include_str!("fixtures/vector-undefined-lane.ll");

/// An order that reads the lane beside the one an insertion wrote.
const VECTOR_ALMOST_BROADCAST: &str =
    include_str!("fixtures/vector-almost-broadcast.ll");

/// An order that puts a seeded register back the other way round.
const VECTOR_INSERT_THEN_REVERSE: &str =
    include_str!("fixtures/vector-insert-then-reverse.ll");

/// One argument, in the order the signature names it.
///
/// The `out` pointer is never spelled here: it is the last argument of every
/// body this file asks, and the harness places it, so a case that named it
/// would be naming the one address the case does not choose.
enum Handed {
    /// A byte the caller passes in a register.
    ///
    /// Its own variant rather than a narrow number, because a body that takes
    /// a needle takes it as `i8` and a driver that spelled `i32` would be
    /// calling a signature the module does not declare.
    Byte(u8),
    /// A thirty-two-bit number the caller passes in a register.
    ///
    /// Told apart from a whole word because the module says which it is, and
    /// a driver that handed `lli` the wrong one would not be running the same
    /// call this tree runs.
    Narrow(u32),
    /// A number the caller passes in a register.
    Word(u64),
    /// Bytes the caller places in memory, passing the address of them.
    Bytes(&'static [u8]),
}

/// One body that answers through memory, and the arguments it is asked at.
struct Through {
    /// The module text, which neither evaluator alters.
    source: &'static str,
    /// The function inside it both are entered at.
    entry: &'static str,
    /// How many bytes the body writes through its last argument.
    written: usize,
    /// Every argument list the pair is asked at, less the `out` pointer.
    cases: &'static [&'static [Handed]],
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

/// Where the blocks this harness places begin.
///
/// Above the stack rather than below it, because below it is where a
/// fixture's own constants are linked and a block placed there would be
/// overwriting the very data the body reads. Named as the stack's own end and
/// not as a number, so a stack that moves takes the blocks with it.
const BLOCK_BASE: u64 = STACK_BASE + STACK_BYTES;

/// How far apart two placed blocks stand.
///
/// Wider than any block placed here, so a body that wrote past the end of one
/// leaves the next one alone and the overrun shows as bytes nothing read
/// rather than as a neighbouring block's contents.
const BLOCK_STRIDE: u64 = 128;

/// Bytes of one lane register's worth of a block.
const BLOCK_BYTES: usize = 16;

/// Bytes of the widest block this harness places.
///
/// One body reads four registers out of one address, sixteen bytes apart, so
/// the block handed to it is four registers wide. It is named here because
/// the stride above has to stand clear of it: two blocks a stride apart with
/// a wider block between them would have the second one reading the first,
/// and both evaluators would be handed different bytes without either saying
/// so.
const WIDEST_BLOCK: usize = BLOCK_BYTES * 4;

/// How many bytes one register of the third file carries here.
const VECTOR_BYTES: u32 = 16;

/// The same count, as the length the lent file is built at.
const VECTOR_WIDTH: usize = match VECTOR_BYTES.try_to_usize() {
    Some(bytes) => bytes,
    None => 0,
};

/// The widest access a run is allowed to make.
const WIDEST_ACCESS: u32 = VECTOR_BYTES;

/// Read-only bytes a run is lent, which is none.
const READ_ONLY_BYTES: u64 = 0;

/// What entering a record answers when nothing had to be done to enter it.
const ENTERED_UNCHANGED: u32 = 0;

/// How many values a host call leaves behind, which is none.
const NO_ANSWERS: usize = 0;

/// How many bytes one word of an answer occupies.
const WORD_BYTES: usize = ::core::mem::size_of::<u64>();

/// Sixteen lanes, none of them set.
const LANES_ZEROED: &[u8] = &[0; BLOCK_BYTES];

/// Sixteen lanes counting upward, so a lane read at the wrong place answers a
/// number that names the place it was read at.
const LANES_ASCENDING: &[u8] = &[
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
    0x0c, 0x0d, 0x0e, 0x0f,
];

/// Sixteen lanes with the high bit set in half of them, neither a prefix nor
/// a suffix, so a gather that numbered the lanes the other way round answers
/// a different word.
const LANES_SIGNED: &[u8] = &[
    0x80, 0x01, 0xff, 0x03, 0x04, 0x85, 0x06, 0xf7, 0x08, 0x09, 0x8a, 0x0b,
    0x0c, 0x0d, 0x0e, 0xff,
];

/// The byte the constant fixtures hold every lane against.
///
/// Named once so a needle handed to a body and the lanes that body is asked
/// about are the same byte by construction, and not by two places agreeing.
const CONSTANT_LANE: u8 = 36;

/// A lane with every bit of it set, which the signed lanes carry twice.
///
/// A needle looking for it finds the two places and nothing else, so a gather
/// that numbered the lanes the other way round answers a different word.
const SATURATED_LANE: u8 = u8::MAX;

/// A byte no lane of the deepest block carries.
///
/// A needle nothing agrees with is what says a gather answers no bit where
/// no lane agreed, which is the reading a gather that always answers
/// something cannot be told apart from. Held apart from the two needles that
/// are found, so a block edited to carry this byte stops being a needle
/// nothing holds and says so by turning this reading red.
const ABSENT_LANE: u8 = 0x40;

/// The byte only the first of the four windows carries.
///
/// The bodies that tell four windows apart answer which window held the
/// needle, and a needle three of the four hold cannot say whether the first
/// was read first. This one is in the ascending quarter and in no other, so
/// the answer names the first window or it names the wrong one.
const FIRST_WINDOW_LANE: u8 = 0x0f;

/// The bytes a seed carries above the lane a broadcast reads.
///
/// A broadcast takes the low byte of a whole register, so a seed whose only
/// set bits are that byte cannot tell a truncation that happened apart from
/// one that did not. These are the bytes that make the difference show, and
/// they are named once so the seed that carries them and the seeds that
/// carry nothing are the same byte in their lowest place.
const ABOVE_A_BYTE: [u8; 7] = [0x56, 0x34, 0x12, 0xef, 0xbe, 0xad, 0xde];

/// The bytes a seed carries above that lane when it carries none.
const ABOVE_A_BYTE_NOTHING: [u8; 7] = [0; 7];

/// A seed carrying the constant lane and nothing above it.
const SEEDED_WITH_A_CONSTANT: u64 = seeded(CONSTANT_LANE, ABOVE_A_BYTE_NOTHING);

/// A seed carrying the saturated lane and nothing above it.
const SEEDED_SATURATED: u64 = seeded(SATURATED_LANE, ABOVE_A_BYTE_NOTHING);

/// A seed carrying the constant lane with other bytes above it.
const SEEDED_ABOVE_A_BYTE: u64 = seeded(CONSTANT_LANE, ABOVE_A_BYTE);

/// Answers the whole register one seed occupies, low byte first.
const fn seeded(lane: u8, above: [u8; 7]) -> u64 {
    u64::from_le_bytes([
        lane, above[0], above[1], above[2], above[3], above[4], above[5],
        above[6],
    ])
}

/// Sixteen lanes every one of which carries the same constant the constant
/// fixtures name, so a comparison against it answers every lane.
const LANES_CONSTANT: &[u8] = &[CONSTANT_LANE; BLOCK_BYTES];

/// Sixteen lanes carrying the constant in some places and not others.
const LANES_PARTLY_CONSTANT: &[u8] = &[
    CONSTANT_LANE,
    0x00,
    CONSTANT_LANE,
    0x01,
    0x02,
    CONSTANT_LANE,
    CONSTANT_LANE,
    0x03,
    0x04,
    CONSTANT_LANE,
    0x05,
    0x06,
    CONSTANT_LANE,
    0x07,
    0x08,
    CONSTANT_LANE,
];

/// Sixteen lanes that agree with the ascending ones nowhere.
const LANES_DISAGREEING: &[u8] = &[
    0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb,
    0xfc, 0xfd, 0xfe, 0xff,
];

/// Sixteen lanes counting downward, which is the order a swizzle reverses by.
///
/// Every byte of it is a lane number and none of them has its high bit set,
/// so a swizzle reading it moves every lane and zeroes none: the answer says
/// where each lane went, and nothing in it can be mistaken for the zero a
/// negative order byte asks for.
const LANES_DESCENDING: &[u8] = &[
    0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a, 0x09, 0x08, 0x07, 0x06, 0x05, 0x04,
    0x03, 0x02, 0x01, 0x00,
];

/// Sixteen lanes that agree with the ascending ones in some places.
const LANES_PARTLY_ASCENDING: &[u8] = &[
    0x00, 0xf1, 0x02, 0xf3, 0x04, 0xf5, 0x06, 0xf7, 0x08, 0xf9, 0x0a, 0xfb,
    0x0c, 0xfd, 0x0e, 0xff,
];

/// Four registers laid end to end, each of them a different pattern.
///
/// The one block here that is wider than a register, for the one body that
/// reads four of them out of one address. Its quarters are the four patterns
/// above in order, so a lane that answers has exactly one quarter it can have
/// come from and a lowering that read the wrong quarter answers a different
/// word.
const LANES_FOUR_DEEP: &[u8] = &[
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
    0x0c, 0x0d, 0x0e, 0x0f, 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
    0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff, 0x24, 0x24, 0x24, 0x24,
    0x24, 0x24, 0x24, 0x24, 0x24, 0x24, 0x24, 0x24, 0x24, 0x24, 0x24, 0x24,
    0x24, 0x00, 0x24, 0x01, 0x02, 0x24, 0x24, 0x03, 0x04, 0x24, 0x05, 0x06,
    0x24, 0x07, 0x08, 0x24,
];

/// Every body both evaluators are asked about here.
///
/// Every one of them loads its register from an address this harness filled,
/// which is the shape a hand-written table cannot judge and the shape the
/// lane-address mutation turns red.
const THROUGHS: &[Through] = &[
    Through {
        source: VECTOR_SHIFT,
        entry: "shift_left",
        written: BLOCK_BYTES,
        cases: &[
            &[Handed::Bytes(LANES_ZEROED)],
            &[Handed::Bytes(LANES_ASCENDING)],
            &[Handed::Bytes(LANES_SIGNED)],
        ],
    },
    Through {
        source: VECTOR_SHIFT,
        entry: "shift_right_unsigned",
        written: BLOCK_BYTES,
        cases: &[
            &[Handed::Bytes(LANES_ASCENDING)],
            &[Handed::Bytes(LANES_SIGNED)],
            &[Handed::Bytes(LANES_DISAGREEING)],
        ],
    },
    Through {
        source: VECTOR_SHIFT,
        entry: "shift_right_signed",
        written: BLOCK_BYTES,
        cases: &[
            &[Handed::Bytes(LANES_ASCENDING)],
            &[Handed::Bytes(LANES_SIGNED)],
            &[Handed::Bytes(LANES_DISAGREEING)],
        ],
    },
    Through {
        source: VECTOR_SHIFT,
        entry: "shift_left_by",
        written: BLOCK_BYTES,
        cases: &[
            &[Handed::Word(0), Handed::Bytes(LANES_ASCENDING)],
            &[Handed::Word(1), Handed::Bytes(LANES_ASCENDING)],
            &[Handed::Word(7), Handed::Bytes(LANES_SIGNED)],
        ],
    },
    Through {
        source: VECTOR_SHIFT,
        entry: "shift_right_signed_by",
        written: BLOCK_BYTES,
        cases: &[
            &[Handed::Word(1), Handed::Bytes(LANES_SIGNED)],
            &[Handed::Word(4), Handed::Bytes(LANES_SIGNED)],
            &[Handed::Word(7), Handed::Bytes(LANES_DISAGREEING)],
        ],
    },
    Through {
        source: VECTOR_SHIFT_APART,
        entry: "shift_apart",
        written: BLOCK_BYTES,
        cases: &[
            &[Handed::Bytes(LANES_ASCENDING)],
            &[Handed::Bytes(LANES_SIGNED)],
            &[Handed::Bytes(LANES_DISAGREEING)],
        ],
    },
    Through {
        source: VECTOR_COMPARE,
        entry: "compare_bytes",
        written: BLOCK_BYTES,
        cases: &[
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_ASCENDING),
            ],
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_DISAGREEING),
            ],
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_PARTLY_ASCENDING),
            ],
        ],
    },
    Through {
        source: VECTOR_COMPARE,
        entry: "compare_then_mask",
        written: BLOCK_BYTES,
        cases: &[
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_PARTLY_ASCENDING),
                Handed::Bytes(LANES_SIGNED),
            ],
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_DISAGREEING),
            ],
        ],
    },
    Through {
        source: VECTOR_BITMASK,
        entry: "bitmask_bytes",
        written: WORD_BYTES,
        cases: &[
            &[Handed::Bytes(LANES_ZEROED)],
            &[Handed::Bytes(LANES_ASCENDING)],
            &[Handed::Bytes(LANES_SIGNED)],
            &[Handed::Bytes(LANES_DISAGREEING)],
        ],
    },
    Through {
        source: VECTOR_CONSTANT_LANES,
        entry: "equal_to_one_constant_byte",
        written: WORD_BYTES,
        cases: &[
            &[Handed::Bytes(LANES_CONSTANT)],
            &[Handed::Bytes(LANES_PARTLY_CONSTANT)],
            &[Handed::Bytes(LANES_ASCENDING)],
        ],
    },
    Through {
        source: VECTOR_CONSTANT_LANES,
        entry: "equal_to_zeroed_lanes",
        written: WORD_BYTES,
        cases: &[
            &[Handed::Bytes(LANES_ZEROED)],
            &[Handed::Bytes(LANES_ASCENDING)],
            &[Handed::Bytes(LANES_DISAGREEING)],
        ],
    },
    Through {
        source: VECTOR_CONSTANT_LANES,
        entry: "masked_by_one_constant_byte",
        written: BLOCK_BYTES,
        cases: &[
            &[Handed::Bytes(LANES_ASCENDING)],
            &[Handed::Bytes(LANES_SIGNED)],
            &[Handed::Bytes(LANES_DISAGREEING)],
        ],
    },
    Through {
        source: VECTOR_LANE_EXCLUSIVE,
        entry: "lanes_told_apart",
        written: WORD_BYTES,
        cases: &[
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_SIGNED),
                Handed::Bytes(LANES_SIGNED),
            ],
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_PARTLY_ASCENDING),
                Handed::Bytes(LANES_SIGNED),
                Handed::Bytes(LANES_SIGNED),
            ],
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_DISAGREEING),
                Handed::Bytes(LANES_CONSTANT),
                Handed::Bytes(LANES_PARTLY_CONSTANT),
            ],
        ],
    },
    Through {
        source: METADATA_OPERAND,
        entry: "copy_under_a_scope",
        written: WORD_BYTES,
        cases: &[
            &[Handed::Bytes(LANES_ASCENDING)],
            &[Handed::Bytes(LANES_SIGNED)],
        ],
    },
    Through {
        source: VECTOR_BITWISE,
        entry: "copy_through",
        written: BLOCK_BYTES,
        cases: &[
            &[Handed::Bytes(LANES_ASCENDING)],
            &[Handed::Bytes(LANES_SIGNED)],
        ],
    },
    Through {
        source: VECTOR_BITWISE,
        entry: "conjoin",
        written: BLOCK_BYTES,
        cases: &[
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_DISAGREEING),
            ],
            &[Handed::Bytes(LANES_SIGNED), Handed::Bytes(LANES_CONSTANT)],
        ],
    },
    Through {
        source: VECTOR_BITWISE,
        entry: "disjoin",
        written: BLOCK_BYTES,
        cases: &[
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_DISAGREEING),
            ],
            &[Handed::Bytes(LANES_SIGNED), Handed::Bytes(LANES_CONSTANT)],
        ],
    },
    Through {
        source: VECTOR_BITMASK_EQUAL,
        entry: "bitmask_equal_bytes",
        written: WORD_BYTES,
        cases: &[
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_ASCENDING),
            ],
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_PARTLY_ASCENDING),
            ],
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_DISAGREEING),
            ],
        ],
    },
    Through {
        source: VECTOR_BITMASK_ORDERING,
        entry: "bitmask_ordering",
        written: WORD_BYTES,
        cases: &[
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_DISAGREEING),
            ],
            &[Handed::Bytes(LANES_SIGNED), Handed::Bytes(LANES_ASCENDING)],
            &[Handed::Bytes(LANES_CONSTANT), Handed::Bytes(LANES_CONSTANT)],
        ],
    },
    Through {
        source: VECTOR_BITMASK_SIGNED_PAIR,
        entry: "bitmask_signed_pair",
        written: WORD_BYTES,
        cases: &[
            &[Handed::Bytes(LANES_SIGNED), Handed::Bytes(LANES_ASCENDING)],
            &[
                Handed::Bytes(LANES_DISAGREEING),
                Handed::Bytes(LANES_SIGNED),
            ],
        ],
    },
    Through {
        source: VECTOR_BITMASK_UNEQUAL,
        entry: "bitmask_unequal_bytes",
        written: WORD_BYTES,
        cases: &[
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_ASCENDING),
            ],
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_PARTLY_ASCENDING),
            ],
        ],
    },
    Through {
        source: VECTOR_BITMASK_UNEQUAL,
        entry: "bitmask_unequal_lowest",
        written: WORD_BYTES,
        cases: &[
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_PARTLY_ASCENDING),
            ],
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_ASCENDING),
            ],
        ],
    },
    Through {
        source: VECTOR_BITMASK_UNEQUAL,
        entry: "bitmask_unequal_zero",
        written: WORD_BYTES,
        cases: &[
            &[Handed::Bytes(LANES_ZEROED)],
            &[Handed::Bytes(LANES_ASCENDING)],
            &[Handed::Bytes(LANES_SIGNED)],
        ],
    },
    Through {
        source: VECTOR_COMPARE_ORDERING,
        entry: "compare_below",
        written: BLOCK_BYTES,
        cases: &[
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_DISAGREEING),
            ],
            &[Handed::Bytes(LANES_SIGNED), Handed::Bytes(LANES_CONSTANT)],
        ],
    },
    Through {
        source: VECTOR_COMPARE_WIDENED,
        entry: "compare_widened",
        written: BLOCK_BYTES,
        cases: &[
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_PARTLY_ASCENDING),
            ],
            &[Handed::Bytes(LANES_SIGNED), Handed::Bytes(LANES_SIGNED)],
        ],
    },
    Through {
        source: VECTOR_CONSTANT_LANES_DIFFER,
        entry: "equal_to_lanes_that_differ",
        written: WORD_BYTES,
        cases: &[
            &[Handed::Bytes(LANES_ASCENDING)],
            &[Handed::Bytes(LANES_ZEROED)],
            &[Handed::Bytes(LANES_DISAGREEING)],
        ],
    },
    Through {
        source: VECTOR_CROWDED,
        entry: "crowded",
        written: BLOCK_BYTES,
        cases: &[
            &[Handed::Bytes(LANES_ASCENDING)],
            &[Handed::Bytes(LANES_SIGNED)],
        ],
    },
    Through {
        source: VECTOR_HALF_LANES,
        entry: "half_lanes",
        written: BLOCK_BYTES,
        cases: &[
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_DISAGREEING),
            ],
            &[Handed::Bytes(LANES_SIGNED), Handed::Bytes(LANES_SIGNED)],
        ],
    },
    Through {
        source: VECTOR_LANE_CONJUNCTION,
        entry: "conjoined_lanes_bytes",
        written: WORD_BYTES,
        cases: &[
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_SIGNED),
                Handed::Bytes(LANES_SIGNED),
            ],
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_PARTLY_ASCENDING),
                Handed::Bytes(LANES_CONSTANT),
                Handed::Bytes(LANES_PARTLY_CONSTANT),
            ],
        ],
    },
    Through {
        source: VECTOR_LANE_CONJUNCTION,
        entry: "disjoined_lanes_bytes",
        written: WORD_BYTES,
        cases: &[
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_PARTLY_ASCENDING),
                Handed::Bytes(LANES_CONSTANT),
                Handed::Bytes(LANES_PARTLY_CONSTANT),
            ],
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_DISAGREEING),
                Handed::Bytes(LANES_SIGNED),
                Handed::Bytes(LANES_ZEROED),
            ],
        ],
    },
    Through {
        source: VECTOR_LANE_CONJUNCTION,
        entry: "conjoined_needle_named_last_first",
        written: WORD_BYTES,
        cases: &[
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_PARTLY_ASCENDING),
                Handed::Bytes(LANES_CONSTANT),
            ],
            &[
                Handed::Bytes(LANES_SIGNED),
                Handed::Bytes(LANES_SIGNED),
                Handed::Bytes(LANES_DISAGREEING),
            ],
        ],
    },
    Through {
        source: VECTOR_LANE_CONJUNCTION,
        entry: "disjoined_four_ways",
        written: WORD_BYTES,
        cases: &[
            &[
                Handed::Bytes(LANES_FOUR_DEEP),
                Handed::Bytes(LANES_PARTLY_ASCENDING),
            ],
            &[Handed::Bytes(LANES_FOUR_DEEP), Handed::Bytes(LANES_ZEROED)],
            &[
                Handed::Bytes(LANES_FOUR_DEEP),
                Handed::Bytes(LANES_CONSTANT),
            ],
        ],
    },
    Through {
        source: VECTOR_LANE_CONJUNCTION_ORDERING,
        entry: "conjoined_with_an_ordering",
        written: WORD_BYTES,
        cases: &[
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_DISAGREEING),
                Handed::Bytes(LANES_SIGNED),
                Handed::Bytes(LANES_CONSTANT),
            ],
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_SIGNED),
                Handed::Bytes(LANES_SIGNED),
            ],
        ],
    },
    Through {
        source: VECTOR_LANE_CONJUNCTION_WIDENED,
        entry: "conjoined_lanes_widened",
        written: BLOCK_BYTES,
        cases: &[
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_PARTLY_ASCENDING),
                Handed::Bytes(LANES_CONSTANT),
                Handed::Bytes(LANES_PARTLY_CONSTANT),
            ],
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_SIGNED),
                Handed::Bytes(LANES_SIGNED),
            ],
        ],
    },
    Through {
        source: VECTOR_LANE_HALVES,
        entry: "lanes_of_eight_bytes",
        written: WORD_BYTES,
        cases: &[
            &[Handed::Bytes(LANES_ASCENDING)],
            &[Handed::Bytes(LANES_SIGNED)],
        ],
    },
    Through {
        source: VECTOR_LANE_OUT,
        entry: "lanes_read_out_of_a_register",
        written: WORD_BYTES,
        cases: &[
            &[Handed::Narrow(0), Handed::Bytes(LANES_ASCENDING)],
            &[Handed::Narrow(1), Handed::Bytes(LANES_ASCENDING)],
            &[Handed::Narrow(15), Handed::Bytes(LANES_ASCENDING)],
            &[Handed::Narrow(7), Handed::Bytes(LANES_SIGNED)],
        ],
    },
    Through {
        source: VECTOR_LANE_TWICE,
        entry: "a_comparison_combined_and_gathered",
        written: WORD_BYTES,
        cases: &[
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_PARTLY_ASCENDING),
                Handed::Bytes(LANES_CONSTANT),
            ],
            &[
                Handed::Bytes(LANES_SIGNED),
                Handed::Bytes(LANES_SIGNED),
                Handed::Bytes(LANES_DISAGREEING),
            ],
        ],
    },
    Through {
        source: VECTOR_LANE_TWICE,
        entry: "a_comparison_gathered_and_combined",
        written: WORD_BYTES,
        cases: &[
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_PARTLY_ASCENDING),
                Handed::Bytes(LANES_CONSTANT),
            ],
            &[
                Handed::Bytes(LANES_SIGNED),
                Handed::Bytes(LANES_SIGNED),
                Handed::Bytes(LANES_DISAGREEING),
            ],
        ],
    },
    Through {
        source: VECTOR_LANE_TWICE,
        entry: "a_comparison_gathered_twice",
        written: WORD_BYTES,
        cases: &[
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_PARTLY_ASCENDING),
            ],
            &[Handed::Bytes(LANES_SIGNED), Handed::Bytes(LANES_SIGNED)],
        ],
    },
    Through {
        source: VECTOR_LANE_WRITTEN,
        entry: "lanes_written_into_a_register",
        written: BLOCK_BYTES,
        cases: &[
            &[
                Handed::Narrow(0),
                Handed::Narrow(0xfe),
                Handed::Bytes(LANES_ASCENDING),
            ],
            &[
                Handed::Narrow(1),
                Handed::Narrow(0x7f),
                Handed::Bytes(LANES_ASCENDING),
            ],
            &[
                Handed::Narrow(15),
                Handed::Narrow(0x01),
                Handed::Bytes(LANES_SIGNED),
            ],
        ],
    },
    Through {
        source: VECTOR_PHI_JOIN,
        entry: "a_vector_joined_at_a_block",
        written: BLOCK_BYTES,
        cases: &[
            &[
                Handed::Narrow(0),
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_DISAGREEING),
            ],
            &[
                Handed::Narrow(1),
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_DISAGREEING),
            ],
        ],
    },
    Through {
        source: VECTOR_REVERSED,
        entry: "reversed",
        written: BLOCK_BYTES,
        cases: &[
            &[Handed::Bytes(LANES_ASCENDING)],
            &[Handed::Bytes(LANES_SIGNED)],
        ],
    },
    Through {
        source: VECTOR_SHUFFLE,
        entry: "interleave_low",
        written: BLOCK_BYTES,
        cases: &[
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_DISAGREEING),
            ],
            &[Handed::Bytes(LANES_SIGNED), Handed::Bytes(LANES_CONSTANT)],
        ],
    },
    Through {
        source: VECTOR_SHUFFLE,
        entry: "take_the_right",
        written: BLOCK_BYTES,
        cases: &[
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_DISAGREEING),
            ],
            &[Handed::Bytes(LANES_SIGNED), Handed::Bytes(LANES_CONSTANT)],
        ],
    },
    Through {
        source: VECTOR_SPLAT,
        entry: "splat_then_conjoin",
        written: BLOCK_BYTES,
        cases: &[
            &[Handed::Word(0x0f), Handed::Bytes(LANES_ASCENDING)],
            &[Handed::Word(0xf0), Handed::Bytes(LANES_DISAGREEING)],
            &[Handed::Word(0xff), Handed::Bytes(LANES_SIGNED)],
        ],
    },
    Through {
        source: VECTOR_LANE_LATE_BLOCK,
        entry: "a_block_no_edge_reaches_stands_beside_a_late_comparison",
        written: WORD_BYTES,
        cases: &[
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_PARTLY_ASCENDING),
            ],
            &[Handed::Bytes(LANES_SIGNED), Handed::Bytes(LANES_SIGNED)],
        ],
    },
    Through {
        source: VECTOR_LANE_LATE_BLOCK,
        entry: "a_comparison_standing_in_a_block_laid_out_later",
        written: WORD_BYTES,
        cases: &[
            &[
                Handed::Narrow(0),
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_PARTLY_ASCENDING),
            ],
            &[
                Handed::Narrow(1),
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_PARTLY_ASCENDING),
            ],
        ],
    },
    Through {
        source: VECTOR_LANE_LATE_BLOCK,
        entry: "a_switch_arm_holding_a_late_comparison",
        written: WORD_BYTES,
        cases: &[
            &[
                Handed::Narrow(0),
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_PARTLY_ASCENDING),
            ],
            &[
                Handed::Narrow(1),
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_PARTLY_ASCENDING),
            ],
            &[
                Handed::Narrow(2),
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_PARTLY_ASCENDING),
            ],
        ],
    },
    Through {
        source: VECTOR_LANE_LATE_BLOCK,
        entry: "a_comparison_in_a_loop_laid_out_before_its_reader",
        written: WORD_BYTES,
        cases: &[
            &[
                Handed::Narrow(1),
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_PARTLY_ASCENDING),
            ],
            &[
                Handed::Narrow(3),
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_PARTLY_ASCENDING),
            ],
        ],
    },
    Through {
        source: VECTOR_LANE_ACROSS,
        entry: "a_comparison_gathered_in_another_block",
        written: WORD_BYTES,
        cases: &[
            &[
                Handed::Narrow(0),
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_PARTLY_ASCENDING),
            ],
            &[
                Handed::Narrow(1),
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_PARTLY_ASCENDING),
            ],
        ],
    },
    Through {
        source: VECTOR_LANE_ACROSS,
        entry: "a_comparison_combined_in_another_block",
        written: WORD_BYTES,
        cases: &[
            &[
                Handed::Narrow(0),
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_PARTLY_ASCENDING),
                Handed::Bytes(LANES_CONSTANT),
            ],
            &[
                Handed::Narrow(1),
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_PARTLY_ASCENDING),
                Handed::Bytes(LANES_CONSTANT),
            ],
        ],
    },
    Through {
        source: VECTOR_LANE_KEPT,
        entry: "a_side_used_after_the_comparison_it_feeds",
        written: WORD_BYTES,
        cases: &[
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_PARTLY_ASCENDING),
                Handed::Bytes(LANES_SIGNED),
            ],
            &[
                Handed::Bytes(LANES_SIGNED),
                Handed::Bytes(LANES_SIGNED),
                Handed::Bytes(LANES_CONSTANT),
            ],
        ],
    },
    Through {
        source: VECTOR_LANE_KEPT,
        entry: "a_side_used_after_the_comparison_it_widens",
        written: BLOCK_BYTES,
        cases: &[
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_PARTLY_ASCENDING),
                Handed::Bytes(LANES_SIGNED),
            ],
            &[
                Handed::Bytes(LANES_SIGNED),
                Handed::Bytes(LANES_SIGNED),
                Handed::Bytes(LANES_CONSTANT),
            ],
        ],
    },
    Through {
        source: VECTOR_LANE_KEPT,
        entry: "a_side_used_after_the_masks_that_read_it",
        written: WORD_BYTES,
        cases: &[
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_PARTLY_ASCENDING),
                Handed::Bytes(LANES_CONSTANT),
                Handed::Bytes(LANES_SIGNED),
            ],
            &[
                Handed::Bytes(LANES_SIGNED),
                Handed::Bytes(LANES_SIGNED),
                Handed::Bytes(LANES_DISAGREEING),
                Handed::Bytes(LANES_CONSTANT),
            ],
        ],
    },
    Through {
        source: VECTOR_BITMASK_EQUAL,
        entry: "bitmask_splatted_needle",
        written: WORD_BYTES,
        cases: &[
            &[Handed::Byte(CONSTANT_LANE), Handed::Bytes(LANES_CONSTANT)],
            &[
                Handed::Byte(CONSTANT_LANE),
                Handed::Bytes(LANES_PARTLY_CONSTANT),
            ],
            &[Handed::Byte(CONSTANT_LANE), Handed::Bytes(LANES_ASCENDING)],
            &[Handed::Byte(SATURATED_LANE), Handed::Bytes(LANES_SIGNED)],
        ],
    },
    Through {
        source: VECTOR_LANE_ELSEWHERE,
        entry: "broadcast_from_a_load",
        written: BLOCK_BYTES,
        cases: &[
            &[Handed::Bytes(LANES_ASCENDING)],
            &[Handed::Bytes(LANES_SIGNED)],
            &[Handed::Bytes(LANES_DISAGREEING)],
            &[Handed::Bytes(LANES_PARTLY_CONSTANT)],
        ],
    },
    Through {
        source: VECTOR_SWIZZLE,
        entry: "swizzle_bytes",
        written: BLOCK_BYTES,
        cases: &[
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_DESCENDING),
            ],
            &[Handed::Bytes(LANES_SIGNED), Handed::Bytes(LANES_DESCENDING)],
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_PARTLY_ASCENDING),
            ],
            &[Handed::Bytes(LANES_SIGNED), Handed::Bytes(LANES_ASCENDING)],
        ],
    },
    Through {
        source: VECTOR_LANES_FROM_A_LOAD,
        entry: "reversed_from_a_load",
        written: BLOCK_BYTES,
        cases: &[
            &[Handed::Bytes(LANES_ASCENDING)],
            &[Handed::Bytes(LANES_SIGNED)],
            &[Handed::Bytes(LANES_PARTLY_CONSTANT)],
        ],
    },
    Through {
        source: VECTOR_LANES_FROM_A_LOAD,
        entry: "almost_broadcast_from_a_load",
        written: BLOCK_BYTES,
        cases: &[
            &[Handed::Bytes(LANES_ASCENDING)],
            &[Handed::Bytes(LANES_SIGNED)],
            &[Handed::Bytes(LANES_PARTLY_CONSTANT)],
        ],
    },
    Through {
        source: VECTOR_LANES_FROM_A_LOAD,
        entry: "a_lane_written_into_a_load",
        written: BLOCK_BYTES,
        cases: &[
            &[Handed::Byte(CONSTANT_LANE), Handed::Bytes(LANES_ASCENDING)],
            &[Handed::Byte(SATURATED_LANE), Handed::Bytes(LANES_SIGNED)],
        ],
    },
    Through {
        source: VECTOR_LANES_FROM_A_LOAD,
        entry: "a_higher_lane_written_into_a_load",
        written: BLOCK_BYTES,
        cases: &[
            &[Handed::Byte(CONSTANT_LANE), Handed::Bytes(LANES_ASCENDING)],
            &[Handed::Byte(SATURATED_LANE), Handed::Bytes(LANES_SIGNED)],
        ],
    },
    Through {
        source: VECTOR_LANES_FROM_A_LOAD,
        entry: "two_loads_ordered_across",
        written: BLOCK_BYTES,
        cases: &[
            &[
                Handed::Bytes(LANES_ASCENDING),
                Handed::Bytes(LANES_DISAGREEING),
            ],
            &[
                Handed::Bytes(LANES_SIGNED),
                Handed::Bytes(LANES_PARTLY_CONSTANT),
            ],
        ],
    },
    Through {
        source: VECTOR_HALF_LANE_SHIFT,
        entry: "half_lanes_shifted",
        written: BLOCK_BYTES,
        cases: &[
            &[Handed::Bytes(LANES_ASCENDING)],
            &[Handed::Bytes(LANES_SIGNED)],
            &[Handed::Bytes(LANES_DISAGREEING)],
        ],
    },
    Through {
        source: VECTOR_PHI_CARRIED,
        entry: "a_vector_carried_round_a_loop",
        written: BLOCK_BYTES,
        cases: &[
            &[Handed::Narrow(1), Handed::Bytes(LANES_ASCENDING)],
            &[Handed::Narrow(2), Handed::Bytes(LANES_FOUR_DEEP)],
            &[Handed::Narrow(4), Handed::Bytes(LANES_FOUR_DEEP)],
        ],
    },
    Through {
        source: VECTOR_SPLAT,
        entry: "splat_bytes",
        written: BLOCK_BYTES,
        cases: &[
            &[Handed::Word(SEEDED_WITH_A_CONSTANT)],
            &[Handed::Word(SEEDED_SATURATED)],
            &[Handed::Word(SEEDED_ABOVE_A_BYTE)],
        ],
    },
    Through {
        source: VECTOR_LANE_WINDOW,
        entry: "four_windows_of_one_needle",
        written: WORD_BYTES,
        cases: &[
            &[Handed::Byte(CONSTANT_LANE), Handed::Bytes(LANES_FOUR_DEEP)],
            &[Handed::Byte(SATURATED_LANE), Handed::Bytes(LANES_FOUR_DEEP)],
            &[
                Handed::Byte(FIRST_WINDOW_LANE),
                Handed::Bytes(LANES_FOUR_DEEP),
            ],
            &[Handed::Byte(ABSENT_LANE), Handed::Bytes(LANES_FOUR_DEEP)],
        ],
    },
    Through {
        source: VECTOR_LANE_LOOP_WINDOW,
        entry: "four_windows_in_a_loop",
        written: WORD_BYTES,
        cases: &[
            &[
                Handed::Byte(CONSTANT_LANE),
                Handed::Narrow(1),
                Handed::Bytes(LANES_FOUR_DEEP),
            ],
            &[
                Handed::Byte(SATURATED_LANE),
                Handed::Narrow(1),
                Handed::Bytes(LANES_FOUR_DEEP),
            ],
            &[
                Handed::Byte(FIRST_WINDOW_LANE),
                Handed::Narrow(1),
                Handed::Bytes(LANES_FOUR_DEEP),
            ],
            &[
                Handed::Byte(ABSENT_LANE),
                Handed::Narrow(1),
                Handed::Bytes(LANES_FOUR_DEEP),
            ],
        ],
    },
    Through {
        source: VECTOR_LANE_WINDOW_TWICE,
        entry: "four_windows_told_apart",
        written: WORD_BYTES,
        cases: &[
            &[
                Handed::Byte(CONSTANT_LANE),
                Handed::Narrow(1),
                Handed::Bytes(LANES_FOUR_DEEP),
            ],
            &[
                Handed::Byte(SATURATED_LANE),
                Handed::Narrow(1),
                Handed::Bytes(LANES_FOUR_DEEP),
            ],
            &[
                Handed::Byte(FIRST_WINDOW_LANE),
                Handed::Narrow(1),
                Handed::Bytes(LANES_FOUR_DEEP),
            ],
            &[
                Handed::Byte(ABSENT_LANE),
                Handed::Narrow(1),
                Handed::Bytes(LANES_FOUR_DEEP),
            ],
        ],
    },
];

/// Every body above this frontend cannot yet spell, in the order they sort.
///
/// A refusal is not a colour this judgement gets to choose. A body that
/// stubs answers nothing, and nothing held against `lli` is not agreement, it
/// is a judgement that never happened, so the refusals are written down and
/// the set of them is held exactly: a body that begins refusing is a
/// regression and a body that stops is a name to strike from here. Neither
/// direction passes by default.
///
/// What the nine have in common is the spelling of the answer rather than the
/// comparison: eight of them join or widen a lane mask (`or`, `xor`, a `sext`
/// of an `icmp` over an ordering), and `shift_apart` shifts each lane by a
/// different constant.
///
/// `half_lanes` stood here as the one that was about width instead: its lanes
/// are two bytes each and every vector row this frontend reaches is spelled
/// over bytes. It reads no lanes, though. A conjunction combines every bit of
/// a register at once and what the source called those bits is no part of the
/// answer, so a load, a store and the two bitwise rows read the register a
/// vector occupies whatever its lanes are, and only the rows that do read
/// lanes still ask for bytes.
const STUBBED: &[&str] = &[
    "bitmask_ordering",
    "bitmask_signed_pair",
    "compare_below",
    "compare_widened",
    "conjoined_lanes_widened",
    "conjoined_with_an_ordering",
    "equal_to_lanes_that_differ",
    "half_lanes_shifted",
    "lanes_told_apart",
    "shift_apart",
];

/// Every bit of one answer byte both evaluators are held to answer alike.
const JUDGED: u8 = u8::MAX;

/// No bit of one answer byte, which is what a lane nothing wrote is held to.
///
/// Poison is not a disagreement. A lane no value reached may come out of one
/// evaluator as anything and out of the other as anything else without
/// either of them being wrong, so a judgement that read such a lane would be
/// reading a coin and calling it a fault. It is masked away here, and the
/// lanes beside it are still read, which is the whole reason these bodies
/// can be judged at all.
const UNJUDGED: u8 = 0;

/// The three highest lanes are the ones something wrote.
const SETTLED_TOP_THREE_LANES: &[u8] = &[
    UNJUDGED, UNJUDGED, UNJUDGED, UNJUDGED, UNJUDGED, UNJUDGED, UNJUDGED,
    UNJUDGED, UNJUDGED, UNJUDGED, UNJUDGED, UNJUDGED, UNJUDGED, JUDGED, JUDGED,
    JUDGED,
];

/// Every lane but the fourth is one something wrote.
const SETTLED_BUT_THE_FOURTH_LANE: &[u8] = &[
    JUDGED, JUDGED, JUDGED, UNJUDGED, JUDGED, JUDGED, JUDGED, JUDGED, JUDGED,
    JUDGED, JUDGED, JUDGED, JUDGED, JUDGED, JUDGED, JUDGED,
];

/// Every lane but the highest is one something wrote.
const SETTLED_BUT_THE_TOP_LANE: &[u8] = &[
    JUDGED, JUDGED, JUDGED, JUDGED, JUDGED, JUDGED, JUDGED, JUDGED, JUDGED,
    JUDGED, JUDGED, JUDGED, JUDGED, JUDGED, JUDGED, UNJUDGED,
];

/// Every lane but the lowest is one something wrote.
const SETTLED_BUT_THE_LOWEST_LANE: &[u8] = &[
    UNJUDGED, JUDGED, JUDGED, JUDGED, JUDGED, JUDGED, JUDGED, JUDGED, JUDGED,
    JUDGED, JUDGED, JUDGED, JUDGED, JUDGED, JUDGED, JUDGED,
];

/// The highest lane alone is the one something wrote.
const SETTLED_TOP_LANE_ONLY: &[u8] = &[
    UNJUDGED, UNJUDGED, UNJUDGED, UNJUDGED, UNJUDGED, UNJUDGED, UNJUDGED,
    UNJUDGED, UNJUDGED, UNJUDGED, UNJUDGED, UNJUDGED, UNJUDGED, UNJUDGED,
    UNJUDGED, JUDGED,
];

/// One body whose answer holds lanes nothing wrote, and the lanes it wrote.
///
/// These stood judged by a hand-written table and by nothing else, for the
/// reason the whole family did: their answer is written through a pointer.
/// What kept them out of the judgement beside them is narrower than that,
/// though. Every one of them names `poison` in a place the answer reads, so
/// holding the whole sixteen bytes against `lli` would be holding a lane
/// neither evaluator was told anything about, and a red reading there says
/// nothing about the lowering.
///
/// So the lanes something wrote are named, and only those are read. What is
/// judged is then exactly as much as can be: `insert_then_reverse` answers
/// one byte and `cleared_by_named_lanes` answers fifteen, and both of them
/// answer under the same lane arithmetic every body beside them uses.
struct Partly {
    /// The module text, which neither evaluator alters.
    source: &'static str,
    /// The function inside it both are entered at.
    entry: &'static str,
    /// How many bytes the body writes through its last argument.
    written: usize,
    /// One mask byte per answer byte, [`JUDGED`] or [`UNJUDGED`].
    settled: &'static [u8],
    /// Every argument list the pair is asked at, less the `out` pointer.
    cases: &'static [&'static [Handed]],
}

impl Partly {
    /// Answers this body as the shape both drivers already read.
    ///
    /// The two drivers place blocks, enter a body and read back what it
    /// wrote, and none of that changes because some of the answer is a lane
    /// nothing wrote. Only the comparison changes, so only the comparison is
    /// written again here and the two drivers are entered unaltered.
    const fn wholly(&self) -> Through {
        Through {
            source: self.source,
            entry: self.entry,
            written: self.written,
            cases: self.cases,
        }
    }
}

/// Every body whose answer is read at some of its lanes and not all of them.
const PARTLIES: &[Partly] = &[
    Partly {
        source: VECTOR_POISONED_LANES,
        entry: "masked_by_named_lanes",
        written: BLOCK_BYTES,
        settled: SETTLED_TOP_THREE_LANES,
        cases: &[
            &[Handed::Bytes(LANES_ASCENDING)],
            &[Handed::Bytes(LANES_SIGNED)],
            &[Handed::Bytes(LANES_DISAGREEING)],
        ],
    },
    Partly {
        source: VECTOR_POISONED_LANES,
        entry: "cleared_by_named_lanes",
        written: BLOCK_BYTES,
        settled: SETTLED_BUT_THE_FOURTH_LANE,
        cases: &[
            &[Handed::Bytes(LANES_ASCENDING)],
            &[Handed::Bytes(LANES_DISAGREEING)],
        ],
    },
    Partly {
        source: VECTOR_POISONED_LANES_DIFFER,
        entry: "named_lanes_that_disagree",
        written: BLOCK_BYTES,
        settled: SETTLED_TOP_THREE_LANES,
        cases: &[
            &[Handed::Bytes(LANES_ASCENDING)],
            &[Handed::Bytes(LANES_SIGNED)],
            &[Handed::Bytes(LANES_DISAGREEING)],
        ],
    },
    Partly {
        source: VECTOR_UNDEFINED_LANE,
        entry: "insert_then_undefined_lane",
        written: BLOCK_BYTES,
        settled: SETTLED_BUT_THE_TOP_LANE,
        cases: &[
            &[Handed::Word(SEEDED_WITH_A_CONSTANT)],
            &[Handed::Word(SEEDED_ABOVE_A_BYTE)],
        ],
    },
    Partly {
        source: VECTOR_ALMOST_BROADCAST,
        entry: "insert_then_almost_broadcast",
        written: BLOCK_BYTES,
        settled: SETTLED_BUT_THE_LOWEST_LANE,
        cases: &[
            &[Handed::Word(SEEDED_WITH_A_CONSTANT)],
            &[Handed::Word(SEEDED_ABOVE_A_BYTE)],
        ],
    },
    Partly {
        source: VECTOR_INSERT_THEN_REVERSE,
        entry: "insert_then_reverse",
        written: BLOCK_BYTES,
        settled: SETTLED_TOP_LANE_ONLY,
        cases: &[
            &[Handed::Word(SEEDED_SATURATED)],
            &[Handed::Word(SEEDED_ABOVE_A_BYTE)],
        ],
    },
];

/// Every partly written body this frontend cannot yet spell, sorted.
///
/// Held exactly in both directions for the reason [`STUBBED`] is.
///
/// `insert_then_undefined_lane` left this list when an order element LLVM
/// leaves undefined stopped being a refusal and started being the lowest
/// lane. An undefined element says the answer's lane is poison and poison is
/// refined by every value, so the lane is answered rather than refused, and
/// the body it stands in runs and agrees with LLVM at every argument this
/// judge asks it.
const PARTLY_STUBBED: &[&str] = &["named_lanes_that_disagree"];

/// The one sixteen-lane body left that no evaluator can be held to.
///
/// `insert_into_a_higher_lane` writes the lane above the lowest and then
/// broadcasts the lowest, so every one of the sixteen bytes it answers came
/// out of a lane nothing wrote. There is no mask that leaves anything to
/// read, and a case with no settled lane is a case that agrees with
/// everything, so it is named here rather than added above.
const NOTHING_TO_READ: &[&str] = &["insert_into_a_higher_lane"];

/// The state one run is handed, and the whole of what it is handed.
#[derive(Clone, Debug)]
struct Lent {
    floats: [u64; REGISTER_SET_WIDTH],
    linear: [u8; LINEAR],
    registers: [u64; REGISTER_SET_WIDTH],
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

    fn floats(&mut self) -> Option<&mut [u64]> {
        Some(&mut self.floats)
    }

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

/// How many steps one judged argument may take before it is refused.
const STEP_CEILING: u32 = {
    let places = u128::BITS;
    places * places * places
};

/// The ceiling, as the interpreter asks about it.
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

/// Answers the bytes a loader places in guest memory before a run.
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

/// Answers where the block at one argument's place is put.
fn placed_at(index: usize) -> Option<u64> {
    u64::try_from(index)
        .ok()
        .and_then(|index| index.checked_mul(BLOCK_STRIDE))
        .and_then(|offset| BLOCK_BASE.checked_add(offset))
}

/// Reads one answer's words out of the bytes a run left behind.
fn worded(bytes: &[u8]) -> Vec<u64> {
    bytes
        .chunks(WORD_BYTES)
        .filter_map(|chunk| <[u8; WORD_BYTES]>::try_from(chunk).ok())
        .map(u64::from_le_bytes)
        .collect()
}

/// Lowers one module, places the blocks, enters the body, and reads back
/// what it wrote.
fn polytime_answer(
    through: &Through,
    case: &[Handed],
) -> ::core::result::Result<Vec<u64>, String> {
    let mut options = LlvmFrontendOptions::default();
    options.entry = through.entry.into();
    options.opt_level = 0;
    let program =
        match LlvmFrontend::new(options).translate(through.source.as_bytes()) {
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
    for (index, handed) in case.iter().enumerate() {
        let held = match handed {
            Handed::Byte(byte) => u64::from(*byte),
            Handed::Narrow(narrow) => u64::from(*narrow),
            Handed::Word(word) => *word,
            Handed::Bytes(bytes) => {
                assert!(
                    bytes.len() <= WIDEST_BLOCK,
                    "a block outgrows the widest one this harness places"
                );
                let at =
                    placed_at(index).expect("a block is placed in the memory");
                let from =
                    at.try_to_usize().expect("a block's address is an offset");
                let to = from
                    .checked_add(bytes.len())
                    .expect("a block ends inside the memory");
                match lent.linear.get_mut(from..to) {
                    Some(window) => window.copy_from_slice(bytes),
                    None => panic!("a block outgrows the lent memory"),
                }
                at
            }
        };
        match lent.registers.get_mut(index) {
            Some(register) => *register = held,
            None => panic!("a body takes more arguments than the file holds"),
        }
    }
    let out = placed_at(case.len()).expect("the answer is placed");
    match lent.registers.get_mut(case.len()) {
        Some(register) => *register = out,
        None => panic!("a body takes more arguments than the file holds"),
    }
    if let Err(error) = InterpretBackend::default().perform_under::<Lent, _>(
        &program,
        Reach::Loaded,
        &mut lent,
        &Bounded,
    ) {
        return Err(format!("does not run: {error}{}", stubbing(through)));
    }
    let from = out
        .try_to_usize()
        .expect("the answer's address is an offset");
    let to = from
        .checked_add(through.written)
        .expect("the answer ends inside the memory");
    match lent.linear.get(from..to) {
        Some(window) => Ok(worded(window)),
        None => Err(String::from("the answer outgrows the lent memory")),
    }
}

/// Answers why a module's records were stubbed, where any of them were.
///
/// A body this frontend cannot spell is answered with a trap rather than by
/// refusing the whole image, and the interpreter reports reaching one as a
/// permission the guest denied itself. Which body, and what about it could
/// not be spelled, is said through `tracing` and this judgement does not
/// carry that feature, so the same module is lowered a second time with
/// stubbing withheld and what refuses then is the reason the first lowering
/// swallowed.
fn stubbing(through: &Through) -> String {
    let mut options = LlvmFrontendOptions::default();
    options.entry = through.entry.into();
    options.opt_level = 0;
    options.stub_unlowerable = false;
    match LlvmFrontend::new(options).translate(through.source.as_bytes()) {
        Ok(_) => String::new(),
        Err(error) => {
            format!(", and a record of this module is stubbed: {error}")
        }
    }
}

/// Spells one block of bytes as a module-level constant `lli` can read.
fn spelled(name: &str, bytes: &[u8]) -> String {
    let mut held = format!("@{name} = global [{} x i8] c\"", bytes.len());
    for byte in bytes {
        held.push_str(&format!("\\{byte:02X}"));
    }
    held.push_str("\", align 16\n");
    held
}

/// Answers what LLVM's own evaluator writes through the body's last pointer.
fn lli_answer(through: &Through, case: &[Handed]) -> Vec<u64> {
    let entry = through.entry;
    let mut driver = String::from(through.source);
    driver.push('\n');
    let mut spelling = Vec::new();
    for (index, handed) in case.iter().enumerate() {
        match handed {
            Handed::Byte(byte) => spelling.push(format!("i8 {byte}")),
            Handed::Narrow(narrow) => spelling.push(format!("i32 {narrow}")),
            Handed::Word(word) => spelling.push(format!("i64 {word}")),
            Handed::Bytes(bytes) => {
                let name = format!("polytime_block_{index}");
                driver.push_str(&spelled(&name, bytes));
                spelling.push(format!("ptr @{name}"));
            }
        }
    }
    driver.push_str(&spelled("polytime_out", &vec![0; through.written]));
    driver.push_str(
        "@polytime_format = private unnamed_addr constant [6 x i8] \
         c\"%llu\\0A\\00\"\ndeclare i32 @printf(ptr, ...)\ndefine i32 \
         @main() {\nentry:\n",
    );
    spelling.push(String::from("ptr @polytime_out"));
    driver
        .push_str(&format!("  call void @{entry}({})\n", spelling.join(", ")));
    let words = through.written.div_ceil(WORD_BYTES);
    for word in 0..words {
        let at = word.saturating_mul(WORD_BYTES);
        driver.push_str(&format!(
            "  %at{word} = getelementptr i8, ptr @polytime_out, i64 {at}\n  \
             %word{word} = load i64, ptr %at{word}, align 8\n  call i32 \
             (ptr, ...) @printf(ptr @polytime_format, i64 %word{word})\n"
        ));
    }
    driver.push_str("  ret i32 0\n}\n");

    let at = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("polytime-through-{entry}-{}.ll", case.len()));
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
        .split_whitespace()
        .map(|held| {
            held.parse()
                .unwrap_or_else(|_| panic!("{EVALUATOR} printed {printed:?}"))
        })
        .collect()
}

/// Every body that answers through memory agrees with LLVM's own evaluator.
#[test]
fn every_body_reached_through_memory_answers_what_llvm_answers() {
    let mut wrong = Vec::new();
    let mut short = Vec::new();
    let mut refusing = Vec::new();
    let mut asked = 0;
    for through in THROUGHS {
        for case in through.cases {
            let expected = lli_answer(through, case);
            assert!(
                !expected.is_empty(),
                "{} answers no word at all",
                through.entry
            );
            match polytime_answer(through, case) {
                Err(refusal) => {
                    refusing.push(through.entry);
                    short.push(format!("{} {refusal}", through.entry));
                }
                Ok(answered) => {
                    asked += 1;
                    if answered != expected {
                        wrong.push(format!(
                            "{} answers {answered:?} where {EVALUATOR} \
                             answers {expected:?}",
                            through.entry
                        ));
                    }
                }
            }
        }
    }
    refusing.sort_unstable();
    refusing.dedup();
    assert!(
        wrong.is_empty(),
        "{} of the arguments answered apart, of {asked} asked and {} \
         refused:\n{}\nevery refusal said:\n{}",
        wrong.len(),
        short.len(),
        wrong.join("\n"),
        short.join("\n")
    );
    assert_eq!(
        refusing,
        STUBBED,
        "the bodies this frontend refuses are not the ones written down, of \
         {asked} asked and {} refused and {} apart; every refusal said:\n{}",
        short.len(),
        wrong.len(),
        short.join("\n")
    );
    assert!(
        asked > 0,
        "no argument was judged at all, with {} refused and {} apart; every \
         refusal said:\n{}",
        short.len(),
        wrong.len(),
        short.join("\n")
    );
}

/// Every lane something wrote agrees with LLVM's own evaluator.
#[test]
fn every_settled_lane_answers_what_llvm_answers() {
    let mut wrong = Vec::new();
    let mut short = Vec::new();
    let mut refusing = Vec::new();
    let mut asked = 0;
    let mut lanes = 0;
    for partly in PARTLIES {
        let through = partly.wholly();
        assert_eq!(
            partly.settled.len(),
            partly.written,
            "{} names a mask over a different answer than it writes",
            partly.entry
        );
        assert!(
            partly.settled.iter().any(|held| *held == JUDGED),
            "{} names no lane to read, so nothing about it is judged here",
            partly.entry
        );
        let mask = worded(partly.settled);
        for case in partly.cases {
            let expected = lli_answer(&through, case);
            assert!(
                !expected.is_empty(),
                "{} answers no word at all",
                partly.entry
            );
            match polytime_answer(&through, case) {
                Err(refusal) => {
                    refusing.push(partly.entry);
                    short.push(format!("{} {refusal}", partly.entry));
                }
                Ok(answered) => {
                    asked += 1;
                    lanes += partly
                        .settled
                        .iter()
                        .filter(|held| **held == JUDGED)
                        .count();
                    let held: Vec<u64> = answered
                        .iter()
                        .zip(mask.iter())
                        .map(|(word, over)| word & over)
                        .collect();
                    let theirs: Vec<u64> = expected
                        .iter()
                        .zip(mask.iter())
                        .map(|(word, over)| word & over)
                        .collect();
                    if held != theirs {
                        wrong.push(format!(
                            "{} answers {held:?} where {EVALUATOR} answers \
                             {theirs:?}, over the lanes something wrote",
                            partly.entry
                        ));
                    }
                }
            }
        }
    }
    for named in NOTHING_TO_READ {
        assert!(
            !PARTLIES.iter().any(|partly| partly.entry == *named),
            "{named} is asked here and is written down as a body with no \
             lane to read, and one of the two is wrong; {} bodies are \
             written down with no lane to read",
            NOTHING_TO_READ.len()
        );
        assert!(
            !THROUGHS.iter().any(|through| through.entry == *named),
            "{named} is asked whole and is written down as a body with no \
             lane to read, and one of the two is wrong; {} bodies are \
             written down with no lane to read",
            NOTHING_TO_READ.len()
        );
    }
    refusing.sort_unstable();
    refusing.dedup();
    assert!(
        wrong.is_empty(),
        "{} of the arguments answered apart, of {asked} asked over {lanes} \
         lanes with {} refused:\n{}\nevery refusal said:\n{}",
        wrong.len(),
        short.len(),
        wrong.join("\n"),
        short.join("\n")
    );
    assert_eq!(
        refusing,
        PARTLY_STUBBED,
        "the partly written bodies this frontend refuses are not the ones \
         written down, of {asked} asked over {lanes} lanes with {} refused \
         and {} apart; every refusal said:\n{}",
        short.len(),
        wrong.len(),
        short.join("\n")
    );
    assert!(
        asked > 0,
        "no argument was judged at all, over {lanes} lanes with {} refused \
         and {} apart; every refusal said:\n{}",
        short.len(),
        wrong.len(),
        short.join("\n")
    );
    assert!(
        lanes > 0,
        "no lane was read at all, with {asked} asked and {} refused and {} \
         apart; every refusal said:\n{}",
        short.len(),
        wrong.len(),
        short.join("\n")
    );
}
