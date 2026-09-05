//! The widths this frontend is barely asked at, and the crowding ladder.
//!
//! `against_lli.rs` beside this one asks four hundred and sixteen arguments
//! at a whole register and three at one bit. A width that is asked three
//! times is a width whose faults are not being found, and a bit is the width
//! every comparison in this frontend answers at: a `select`, a `phi` over an
//! edge, a mask folded into a word, and the flag an overflow leaves are all
//! one bit wide, and all of them are read through a register that is sixty
//! four. Single precision is asked twice, and it is the one float that shares
//! its file with a double while occupying half of it.
//!
//! So this judgement is one body per way a bit or a single is made, moved,
//! joined and read, held against LLVM's own evaluator the way every other
//! answer in this tree is.
//!
//! # The ladder beside it
//!
//! `quad_ordering` answers a wrong word and the four bodies below it do not.
//! Asked one comparison at a time it is right, asked two it is right, asked
//! four it is right, and asked eight and twelve it answers the same wrong
//! number both times. That is not a predicate that is wrong: a wrong
//! predicate is wrong at one bit however many stand beside it. It is
//! crowding, and what a crowding fault has that a predicate fault has not is
//! a count where it begins.
//!
//! Four and eight are two counts and the fault is somewhere between them, so
//! the ladder here asks the same predicate list truncated at four, five, six,
//! seven and eight. Only the count changes from rung to rung, which is what
//! makes the first red rung a number and not a guess. Where the boundary
//! falls says whose it is: a file that runs out of seats is this lane's, and
//! a width the container cannot spell belongs where the bytes are laid out.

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

/// Every way a bit and a single are made, moved, joined and read.
const NARROW_WIDTHS: &str = include_str!("fixtures/narrow-widths.ll");

/// One predicate list truncated at four, five, six, seven and eight.
const QUAD_ORDERINGS_BETWEEN: &str =
    include_str!("fixtures/quad-orderings-between.ll");

/// How wide one argument or one answer is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Width {
    /// One bit, which LLVM spells `i1`.
    One,
    /// Thirty-two bits.
    Narrow,
    /// Sixty-four bits, the whole of a register.
    Wide,
    /// A thirty-two bit float, which lives in the other register file.
    ///
    /// Carried as bits at both ends, and spelled into the driver as a
    /// constant bitcast of the integer rather than as a hexadecimal float:
    /// LLVM writes a single-precision hexadecimal literal as the double the
    /// value widens to, and widening quiets a signalling NaN, so a pattern
    /// spelled that way reaches the parser in one class and leaves it in
    /// another.
    Single,
}

impl Width {
    /// Answers how LLVM spells this width in a call and a return.
    const fn spelling(self) -> &'static str {
        match self {
            Self::One => "i1",
            Self::Narrow => "i32",
            Self::Wide => "i64",
            Self::Single => "float",
        }
    }

    /// Answers every bit a value of this width occupies in a register.
    const fn mask(self) -> u64 {
        match self {
            Self::One => 1,
            Self::Narrow | Self::Single => NARROW_MASK,
            Self::Wide => u64::MAX,
        }
    }

    /// Whether a value of this width lives in the floating file.
    const fn is_float(self) -> bool {
        matches!(self, Self::Single)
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

/// Every bit a thirty-two-bit value occupies in the register holding it.
const NARROW_MASK: u64 = 0xffff_ffff;

/// One bit, both ways round.
const BOOLEANS: &[&[u64]] = &[&[0], &[1]];

/// Two bits, every way round.
const BOOLEAN_PAIRS: &[&[u64]] = &[&[0, 0], &[0, 1], &[1, 0], &[1, 1]];

/// Three bits, every way round.
///
/// All eight, because a chooser that read the wrong one of the three answers
/// correctly at six of them.
const BOOLEAN_TRIPLES: &[&[u64]] = &[
    &[0, 0, 0],
    &[0, 0, 1],
    &[0, 1, 0],
    &[0, 1, 1],
    &[1, 0, 0],
    &[1, 0, 1],
    &[1, 1, 0],
    &[1, 1, 1],
];

/// Words whose lowest bit is what a narrowing to one bit keeps.
///
/// Two and three stand beside zero and one because a narrowing that kept the
/// whole word rather than its lowest bit answers the same at zero and one and
/// differently at two.
const WORDS_NARROWED: &[&[u64]] =
    &[&[0], &[1], &[2], &[3], &[0xffff_fffe], &[0xffff_ffff]];

/// Words that straddle the top bit of a byte, of a short and of a word.
///
/// A widening reads the bit its type *states* is the top one, and a widening
/// that read the register's top bit instead answers the same at every small
/// number. So each width is asked just below its sign, just at it, and with
/// every bit above it set: a byte extension that read bit fifteen and one
/// that read bit seven part company at one hundred and twenty eight.
const WORDS_AT_EVERY_SIGN: &[&[u64]] = &[
    &[0],
    &[1],
    &[0x0000_007f],
    &[0x0000_0080],
    &[0x0000_00ff],
    &[0x0000_7fff],
    &[0x0000_8000],
    &[0x0000_ffff],
    &[0x1234_5678],
    &[0xffff_ff80],
    &[0x8000_0000],
    &[0xffff_ffff],
];

/// Pairs of words a comparison is asked at.
const WORD_PAIRS: &[&[u64]] = &[
    &[0, 0],
    &[0, 1],
    &[1, 0],
    &[0xffff_ffff, 1],
    &[1, 0xffff_ffff],
    &[0x8000_0000, 0x7fff_ffff],
];

/// One bit and the word that says which arm reaches the join.
const BIT_AND_A_WORD: &[&[u64]] =
    &[&[0, 0], &[0, 1], &[1, 0], &[1, 1], &[0, 37], &[1, 37]];

/// A count and the bit a loop adds that many times.
const A_COUNT_AND_A_BIT: &[&[u64]] =
    &[&[0, 0], &[0, 1], &[1, 1], &[7, 1], &[7, 0], &[64, 1]];

/// Every single-precision pattern the pairs below are drawn from.
///
/// Zero, one, minus one, two and a half, a large finite, an infinity and a
/// quiet NaN. A comparison that folded an ordering the wrong way round, and a
/// classification that put an infinity in the finite class, both answer
/// differently at one of them.
const SINGLE_PAIRS: &[&[u64]] = &[
    &[0x0000_0000, 0x0000_0000],
    &[0x3f80_0000, 0x3f80_0000],
    &[0x3f80_0000, 0xbf80_0000],
    &[0xbf80_0000, 0x3f80_0000],
    &[0x4020_0000, 0x3f80_0000],
    &[0x7f80_0000, 0x3f80_0000],
    &[0x3f80_0000, 0x7f80_0000],
    &[0x7fc0_0000, 0x3f80_0000],
    &[0x3f80_0000, 0x7fc0_0000],
    &[0x7fc0_0000, 0x7fc0_0000],
];

/// The same patterns, one at a time.
const SINGLES: &[&[u64]] = &[
    &[0x0000_0000],
    &[0x8000_0000],
    &[0x3f80_0000],
    &[0xbf80_0000],
    &[0x4020_0000],
    &[0x7f80_0000],
    &[0xff80_0000],
    &[0x7fc0_0000],
];

/// The same patterns, less the ones a conversion to a word has no answer for.
///
/// `fptosi` of a value the destination cannot hold is poison, and an
/// infinity, a NaN and anything past two billion are all such values. Two
/// evaluators answering different bits there are not disagreeing: they are
/// both allowed, and holding one against the other would report a fault where
/// the language states no answer. So the conversion is asked only where an
/// answer exists.
const SINGLES_IN_RANGE: &[&[u64]] = &[
    &[0x0000_0000],
    &[0x8000_0000],
    &[0x3f80_0000],
    &[0xbf80_0000],
    &[0x4020_0000],
    &[0x42c8_0000],
    &[0xc2c9_0000],
];

/// Words a single is built out of and converted from.
const WORDS_MADE_SINGLE: &[&[u64]] = &[
    &[0],
    &[1],
    &[0xffff_ffff],
    &[0x0000_0025],
    &[0x7fff_ffff],
    &[0x8000_0000],
];

/// A bit and two singles, for the chooser that reads all three.
const A_BIT_AND_TWO_SINGLES: &[&[u64]] = &[
    &[0, 0x3f80_0000, 0xbf80_0000],
    &[1, 0x3f80_0000, 0xbf80_0000],
    &[0, 0x7fc0_0000, 0x3f80_0000],
    &[1, 0x7fc0_0000, 0x3f80_0000],
];

/// A word and two singles, for the join that computes in both arms.
const A_WORD_AND_TWO_SINGLES: &[&[u64]] = &[
    &[0, 0x3f80_0000, 0x4020_0000],
    &[1, 0x3f80_0000, 0x4020_0000],
    &[0, 0x7f80_0000, 0x7f80_0000],
    &[1, 0x7f80_0000, 0x7f80_0000],
];

/// Two quads, as the four words each is built out of, low half first.
///
/// The fixture's own soft-float comparisons are what settle what a quad
/// ordering means here, and they read the low half as the magnitude and the
/// lowest bit of the high half as the flag that says a side is unordered.
/// That is the fixture stating a runtime rather than this tree reimplementing
/// one, and both evaluators follow the same statement.
///
/// So the arguments are chosen against what those bodies read: equal,
/// below and above both ways round, a signed low half against a small one,
/// and the unordered flag on each side and on both. A rung that answered
/// every ordering right except the unordered ones is told from one that
/// answered them all wrong by the last three.
const QUAD_PAIRS: &[&[u64]] = &[
    &[0, 0, 0, 0],
    &[5, 0, 5, 0],
    &[1, 0, 7, 0],
    &[7, 0, 1, 0],
    &[0xffff_ffff_ffff_ffff, 0, 1, 0],
    &[5, 1, 5, 0],
    &[5, 0, 5, 1],
    &[5, 1, 5, 1],
];

/// Every body both evaluators are asked about here.
const SUBJECTS: &[Subject] = &[
    Subject {
        source: NARROW_WIDTHS,
        entry: "one_conjoined",
        widths: &[Width::One, Width::One],
        answer: Width::One,
        cases: BOOLEAN_PAIRS,
    },
    Subject {
        source: NARROW_WIDTHS,
        entry: "one_disjoined",
        widths: &[Width::One, Width::One],
        answer: Width::One,
        cases: BOOLEAN_PAIRS,
    },
    Subject {
        source: NARROW_WIDTHS,
        entry: "one_apart",
        widths: &[Width::One, Width::One],
        answer: Width::One,
        cases: BOOLEAN_PAIRS,
    },
    Subject {
        source: NARROW_WIDTHS,
        entry: "one_chosen",
        widths: &[Width::One, Width::One, Width::One],
        answer: Width::One,
        cases: BOOLEAN_TRIPLES,
    },
    Subject {
        source: NARROW_WIDTHS,
        entry: "one_widened",
        widths: &[Width::One],
        answer: Width::Narrow,
        cases: BOOLEANS,
    },
    Subject {
        source: NARROW_WIDTHS,
        entry: "one_widened_with_a_sign",
        widths: &[Width::One],
        answer: Width::Wide,
        cases: BOOLEANS,
    },
    Subject {
        source: NARROW_WIDTHS,
        entry: "one_widened_with_a_sign_to_a_word",
        widths: &[Width::One],
        answer: Width::Narrow,
        cases: BOOLEANS,
    },
    Subject {
        source: NARROW_WIDTHS,
        entry: "one_widened_to_a_register",
        widths: &[Width::One],
        answer: Width::Wide,
        cases: BOOLEANS,
    },
    Subject {
        source: NARROW_WIDTHS,
        entry: "one_widened_with_a_sign_then_added",
        widths: &[Width::One],
        answer: Width::Narrow,
        cases: BOOLEANS,
    },
    Subject {
        source: NARROW_WIDTHS,
        entry: "one_narrowed_then_widened",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: WORDS_NARROWED,
    },
    Subject {
        source: NARROW_WIDTHS,
        entry: "one_narrowed_then_widened_with_a_sign",
        widths: &[Width::Narrow],
        answer: Width::Wide,
        cases: WORDS_NARROWED,
    },
    Subject {
        source: NARROW_WIDTHS,
        entry: "one_narrowed_then_chosen",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: WORDS_NARROWED,
    },
    Subject {
        source: NARROW_WIDTHS,
        entry: "one_narrowed_then_branched",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: WORDS_NARROWED,
    },
    Subject {
        source: NARROW_WIDTHS,
        entry: "byte_widened_with_a_sign",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: WORDS_AT_EVERY_SIGN,
    },
    Subject {
        source: NARROW_WIDTHS,
        entry: "byte_widened",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: WORDS_AT_EVERY_SIGN,
    },
    Subject {
        source: NARROW_WIDTHS,
        entry: "short_widened_with_a_sign",
        widths: &[Width::Narrow],
        answer: Width::Wide,
        cases: WORDS_AT_EVERY_SIGN,
    },
    Subject {
        source: NARROW_WIDTHS,
        entry: "short_widened",
        widths: &[Width::Narrow],
        answer: Width::Wide,
        cases: WORDS_AT_EVERY_SIGN,
    },
    Subject {
        source: NARROW_WIDTHS,
        entry: "word_widened_with_a_sign",
        widths: &[Width::Narrow],
        answer: Width::Wide,
        cases: WORDS_AT_EVERY_SIGN,
    },
    Subject {
        source: NARROW_WIDTHS,
        entry: "one_narrowed",
        widths: &[Width::Narrow],
        answer: Width::One,
        cases: WORDS_NARROWED,
    },
    Subject {
        source: NARROW_WIDTHS,
        entry: "one_round_trip",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::One,
        cases: WORD_PAIRS,
    },
    Subject {
        source: NARROW_WIDTHS,
        entry: "one_joined",
        widths: &[Width::One, Width::Narrow],
        answer: Width::One,
        cases: BIT_AND_A_WORD,
    },
    Subject {
        source: NARROW_WIDTHS,
        entry: "one_counted_in_a_loop",
        widths: &[Width::Narrow, Width::One],
        answer: Width::Narrow,
        cases: A_COUNT_AND_A_BIT,
    },
    Subject {
        source: NARROW_WIDTHS,
        entry: "single_summed",
        widths: &[Width::Single, Width::Single],
        answer: Width::Single,
        cases: SINGLE_PAIRS,
    },
    Subject {
        source: NARROW_WIDTHS,
        entry: "single_multiplied",
        widths: &[Width::Single, Width::Single],
        answer: Width::Single,
        cases: SINGLE_PAIRS,
    },
    Subject {
        source: NARROW_WIDTHS,
        entry: "single_below",
        widths: &[Width::Single, Width::Single],
        answer: Width::One,
        cases: SINGLE_PAIRS,
    },
    Subject {
        source: NARROW_WIDTHS,
        entry: "single_unordered",
        widths: &[Width::Single, Width::Single],
        answer: Width::One,
        cases: SINGLE_PAIRS,
    },
    Subject {
        source: NARROW_WIDTHS,
        entry: "single_chosen",
        widths: &[Width::One, Width::Single, Width::Single],
        answer: Width::Single,
        cases: A_BIT_AND_TWO_SINGLES,
    },
    Subject {
        source: NARROW_WIDTHS,
        entry: "single_bits",
        widths: &[Width::Single],
        answer: Width::Narrow,
        cases: SINGLES,
    },
    Subject {
        source: NARROW_WIDTHS,
        entry: "single_from_bits",
        widths: &[Width::Narrow],
        answer: Width::Single,
        cases: WORDS_MADE_SINGLE,
    },
    Subject {
        source: NARROW_WIDTHS,
        entry: "single_truncated_to_a_word",
        widths: &[Width::Single],
        answer: Width::Narrow,
        cases: SINGLES_IN_RANGE,
    },
    Subject {
        source: NARROW_WIDTHS,
        entry: "single_from_a_word",
        widths: &[Width::Narrow],
        answer: Width::Single,
        cases: WORDS_MADE_SINGLE,
    },
    Subject {
        source: NARROW_WIDTHS,
        entry: "single_negated",
        widths: &[Width::Single],
        answer: Width::Single,
        cases: SINGLES,
    },
    Subject {
        source: NARROW_WIDTHS,
        entry: "single_joined",
        widths: &[Width::Narrow, Width::Single, Width::Single],
        answer: Width::Single,
        cases: A_WORD_AND_TWO_SINGLES,
    },
    Subject {
        source: QUAD_ORDERINGS_BETWEEN,
        entry: "quad_four_in_a_row",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_PAIRS,
    },
    Subject {
        source: QUAD_ORDERINGS_BETWEEN,
        entry: "quad_five_in_a_row",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_PAIRS,
    },
    Subject {
        source: QUAD_ORDERINGS_BETWEEN,
        entry: "quad_six_in_a_row",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_PAIRS,
    },
    Subject {
        source: QUAD_ORDERINGS_BETWEEN,
        entry: "quad_seven_in_a_row",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_PAIRS,
    },
    Subject {
        source: QUAD_ORDERINGS_BETWEEN,
        entry: "quad_eight_in_a_row",
        widths: &[Width::Wide, Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: QUAD_PAIRS,
    },
];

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

/// Answers why a module's records were stubbed, where any of them were.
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

/// Lowers one module, enters the named function, and answers register zero.
fn polytime_answer(
    subject: &Subject,
    case: &[u64],
) -> ::core::result::Result<u64, String> {
    let mut options = LlvmFrontendOptions::default();
    options.entry = subject.entry.into();
    options.opt_level = 0;
    let program =
        match LlvmFrontend::new(options).translate(subject.source.as_bytes()) {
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
    for (index, held) in case.iter().enumerate() {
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

/// Answers what LLVM's own evaluator says the same module means.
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
        Width::Single => {
            driver.push_str(
                "  %held = bitcast float %answered to i32\n  %widened = zext \
                 i32 %held to i64\n",
            );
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
        .join(format!("polytime-narrow-{entry}-{}.ll", case.len()));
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

/// Every body here that this frontend cannot yet spell, in sorted order.
///
/// Held exactly, in both directions, for the reason every recorded number in
/// this tree is: a body that begins refusing is a regression and one that
/// stops is a name to strike, and neither passes by being under a bar.
const STUBBED: &[&str] = &[];

/// Every body here that answers a word LLVM's own evaluator does not.
///
/// Empty is the only honest resting state for this list. A name in it is a
/// fault this tree has read and not yet repaired, and it is written down so
/// the ones beside it keep being judged rather than being lost behind the
/// first failure.
///
/// `one_widened_with_a_sign` stood here and no longer does. It is `sext i1 %p
/// to i64`, and at a set bit LLVM answers every bit set because a sign
/// extension copies the sign of a value whose only bit *is* its sign. This
/// frontend answered one, which is what a zero extension gives, because the
/// extension rows read the register a width occupies and the register a bit
/// occupies is a byte: a one bit value was being sign extended from bit
/// seven. It answered right at a clear bit, which is why nothing until now
/// caught it.
///
/// The twelve bodies added beside it ask the same question every way it can
/// be asked, and two of them were red at the same reading: a bit made by
/// `trunc i32 %x to i1` reached a `select` and a `br` carrying every bit the
/// word had, so at two and at three it chose the arm a set bit chooses where
/// LLVM chooses the other. Both answers are the one repair. A width that
/// states fewer bits than its register holds is now cut down where it is
/// made and not where it is read, so a bit is one or nothing wherever it
/// arrives; the sign extension is the one reading that still needs its own
/// pair of shifts, because no row reads a sign below bit seven.
///
/// The two quad rungs stood here and no longer do. `quad_seven_in_a_row`
/// answered three of eight arguments otherwise and `quad_eight_in_a_row`
/// answered seven of eight, over one predicate list truncated at five
/// lengths: four, five and six were green and seven and eight were not. A
/// wrong predicate is wrong at one bit however many stand beside it, so what
/// the ladder said was never a predicate — it said the sixth and the seventh
/// live value is where the seats run out. Both rungs answer every argument
/// now, which is what a repair to the seating looks like from here.
const APART: &[&str] = &[];

/// How many bodies this judgement asks about.
///
/// Written here rather than read off the list, because a count read off the
/// thing it counts agrees with anything. A body that stops being asked, by a
/// list that was edited or by a fixture that stopped parsing, is what this
/// number is for.
const JUDGED_BODIES: usize = 38;

/// How many arguments those bodies are asked at, over all of them.
const JUDGED_ARGUMENTS: usize = 261;

/// How many of those arguments answer what LLVM's own evaluator answers.
///
/// Every one of them, which is what [`APART`] standing empty says another
/// way. The two numbers are held apart on purpose: this one is written down
/// and compared against what the run counts, so a body dropped from the list
/// above cannot pass by being absent from both.
const AGREEING_ARGUMENTS: usize = 261;

/// Every argument answers what LLVM's own evaluator answers.
#[test]
fn every_narrow_argument_answers_what_llvms_own_evaluator_answers() {
    let mut agreed = 0;
    let mut owed = 0;
    let mut refusing = Vec::new();
    let mut parting = Vec::new();
    let mut refused = Vec::new();
    let mut otherwise = Vec::new();
    for subject in SUBJECTS {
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
                    refusing.push(subject.entry);
                    refused.push(format!(
                        "{} at {case:?} {refusal}",
                        subject.entry
                    ));
                }
                Ok(held) => {
                    let ours = held & subject.answer.mask();
                    if ours == theirs {
                        agreed += 1;
                    } else {
                        parting.push(subject.entry);
                        otherwise.push(format!(
                            "{} at {case:?} answers {ours} where {EVALUATOR} \
                             answers {theirs}",
                            subject.entry
                        ));
                    }
                }
            }
        }
    }
    refusing.sort_unstable();
    refusing.dedup();
    parting.sort_unstable();
    parting.dedup();
    assert_eq!(
        refusing,
        STUBBED,
        "the bodies this frontend refuses are not the ones written down, of \
         {agreed} agreed and {owed} owed over {} bodies with {} refused and \
         {} otherwise; every refusal said:\n{}",
        SUBJECTS.len(),
        refused.len(),
        otherwise.len(),
        refused.join("\n")
    );
    assert_eq!(
        parting,
        APART,
        "the bodies that answer otherwise are not the ones written down, of \
         {agreed} agreed and {owed} owed over {} bodies with {} refused and \
         {} otherwise; every parting said:\n{}",
        SUBJECTS.len(),
        refused.len(),
        otherwise.len(),
        otherwise.join("\n")
    );
    assert!(
        agreed > 0,
        "no argument was judged at all, of {owed} owed over {} bodies with \
         {} refused and {} otherwise; every refusal said:\n{}",
        SUBJECTS.len(),
        refused.len(),
        otherwise.len(),
        refused.join("\n")
    );
    assert_eq!(
        SUBJECTS.len(),
        JUDGED_BODIES,
        "this judgement asks a different number of bodies than is written \
         down, with {agreed} agreed of {owed} owed and {} refused and {} \
         otherwise",
        refused.len(),
        otherwise.len()
    );
    assert_eq!(
        owed,
        JUDGED_ARGUMENTS,
        "this judgement asks a different number of arguments than is written \
         down, with {agreed} agreed over {} bodies and {} refused and {} \
         otherwise",
        SUBJECTS.len(),
        refused.len(),
        otherwise.len()
    );
    assert_eq!(
        agreed,
        AGREEING_ARGUMENTS,
        "a different number of arguments answers what {EVALUATOR} answers \
         than is written down, of {owed} owed over {} bodies with {} refused \
         and {} otherwise; every parting said:\n{}",
        SUBJECTS.len(),
        refused.len(),
        otherwise.len(),
        otherwise.join("\n")
    );
}
