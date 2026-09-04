//! How many steps this frontend spells one body as.
//!
//! `against_lli.rs` beside this one settles what a body answers, and it says
//! nothing at all about what a body costs. Two lowerings that agree with
//! LLVM's own evaluator at every argument can differ by a hundred steps, and
//! the one that costs a hundred more is the one a guest pays for. A change
//! that claims to shorten a body has to move a number here, and a change that
//! claims to cost nothing has to leave every number here where it was.
//!
//! The count is the body's own instructions and not its bytes. Bytes move
//! when a schema widens and say nothing about the work; a step is what a
//! machine performs.
//!
//! # Why a recorded number rather than a ceiling
//!
//! A ceiling passes every lowering below it, which means it passes a
//! regression that stays under the bar and it passes an improvement without
//! noticing one. The number is what the tree spells today, so both directions
//! are a failure that has to be read and either accepted by moving the number
//! or refused. A body that got shorter is a number to lower here; a body that
//! got longer is either a number to raise with a reason or a change to undo.
//!
//! # What handing every body the bank moved
//!
//! `Registers::reserve` used to withhold the fifteen bank registers from a
//! body that calls nothing, and every body now takes them and promises them
//! back. Nine of the ten numbers below moved for it and they moved in both
//! directions, which is the whole shape of what that costs and what it buys.
//!
//! Eight got shorter and the pairs got much shorter: `conjoined_then_apart_high`
//! by twenty steps, `pair_placed` by twenty-seven, the two bitwise halves by
//! six each. Fifteen more seats is fifteen fewer evictions, and an eviction
//! is a store and a load at every reading.
//!
//! One got longer, and it is the one that says what the promise costs where
//! nothing needs it: `broadcast_from_a_load` is four steps of work and is now
//! six, the two being the frame row that carries the promise and the restore
//! that pays it. A body with nothing to spill pays them anyway. That is the
//! whole cost, it is two steps, and `benchmarks/progressing/reserve-arm-bench.sh`
//! measured it at nothing a guest can see — with the sentence that narrows
//! how far the measurement reaches written where the change is, in
//! `Registers::reserve`.
//!
//! `lowest_lane_that_differs` did not move at all, which is the lane file
//! saying the bank is an integer question.

#![feature(const_trait_impl)]

use ::core::num::NonZeroUsize;

use ::polyasm_format::{
    decode_container, decode_sections, executable, ir::Program,
};
use ::polytime_frontend_llvm::{
    Frontend, LlvmFrontend, options::LlvmFrontendOptions,
};

/// Each bitwise step over a pair, asked alone and outside a loop.
const PAIR_BITWISE: &str = include_str!("fixtures/pair-bitwise.ll");

/// A pair handed to a record and read back, at four depths of body.
const PAIR_THROUGH_A_RECORD: &str =
    include_str!("fixtures/pair-through-a-record.ll");

/// A byte search's two halves, over lanes of one register.
const LANE_GATHER: &str = include_str!("fixtures/lane-gather.ll");

/// One lane read out of a register and one written into it.
const LANE_ELSEWHERE: &str = include_str!("fixtures/vector-lane-elsewhere.ll");

/// One lane written where the register's own width is named.
const LANE_WRITTEN: &str = include_str!("fixtures/vector-lane-written.ll");

/// One body, and how many steps this frontend spells it as.
struct Shaped {
    /// The module text the body is lowered out of.
    source: &'static str,
    /// The function inside it the lowering is entered at.
    entry: &'static str,
    /// The function inside the emitted image the steps are counted in.
    ///
    /// Usually the entry itself. It is named separately because a body worth
    /// counting is sometimes one the entry reaches rather than the entry: a
    /// record's own steps are what a loop pays a hundred and twenty-eight
    /// times over, and the caller around it is four.
    body: &'static str,
    /// How many steps that body is spelled as.
    steps: NonZeroUsize,
}

/// Answers a recorded count, refusing a body spelled as nothing.
///
/// A body of no steps is a body that was not emitted, and a table that
/// recorded one would pass whether or not the lowering ran. So the absence
/// has no spelling here at all.
const fn steps(count: usize) -> NonZeroUsize {
    match NonZeroUsize::new(count) {
        Some(held) => held,
        None => NonZeroUsize::MIN,
    }
}

/// Every body whose length this tree has settled.
const SHAPES: &[Shaped] = &[
    Shaped {
        source: PAIR_BITWISE,
        entry: "right_low",
        body: "right_low",
        steps: steps(48),
    },
    Shaped {
        source: PAIR_BITWISE,
        entry: "left_low",
        body: "left_low",
        steps: steps(47),
    },
    Shaped {
        source: PAIR_BITWISE,
        entry: "conjoined_high",
        body: "conjoined_high",
        steps: steps(74),
    },
    Shaped {
        source: PAIR_BITWISE,
        entry: "conjoined_then_both_high",
        body: "conjoined_then_both_high",
        steps: steps(78),
    },
    Shaped {
        source: PAIR_BITWISE,
        entry: "conjoined_then_both_low",
        body: "conjoined_then_both_low",
        steps: steps(59),
    },
    Shaped {
        source: PAIR_BITWISE,
        entry: "conjoined_then_apart_high",
        body: "conjoined_then_apart_high",
        steps: steps(79),
    },
    Shaped {
        source: PAIR_THROUGH_A_RECORD,
        entry: "placed_low",
        body: "pair_placed",
        steps: steps(103),
    },
    Shaped {
        source: LANE_GATHER,
        entry: "lowest_lane_that_differs",
        body: "lowest_lane_that_differs",
        steps: steps(75),
    },
    Shaped {
        source: LANE_ELSEWHERE,
        entry: "broadcast_from_a_load",
        body: "broadcast_from_a_load",
        steps: steps(6),
    },
    Shaped {
        source: LANE_WRITTEN,
        entry: "lanes_written_into_a_register",
        body: "lanes_written_into_a_register",
        steps: steps(16),
    },
];

/// Answers the steps one named body of one lowered module is spelled as.
///
/// Read out of the emitted image's own instruction stream, which is the same
/// place a machine reads it from. The steps are written out beside the count
/// because a count that moved says nothing about what moved, and the body is
/// what a person has to read to find out.
fn spelled(source: &str, entry: &str, body: &str) -> (usize, String) {
    let mut options = LlvmFrontendOptions::default();
    options.entry = entry.into();
    options.opt_level = 0;
    let program = LlvmFrontend::new(options)
        .translate(source.as_bytes())
        .unwrap_or_else(|error| panic!("{entry} lowers: {error}"));
    let bytes = Program::encoded(&program)
        .expect("the program carries its own encoding")
        .to_vec();
    let view = decode_container(&bytes).expect("the container decodes");
    let sections =
        decode_sections(view.payload()).expect("the section table decodes");
    let mut counted = 0;
    let mut held = String::new();
    for section in sections {
        let Ok(image) = executable::decode(&section) else {
            continue;
        };
        for function in image.functions() {
            if function.name() != body {
                continue;
            }
            for instruction in function.instructions() {
                counted += 1;
                held.push_str(&format!("  {:?}", instruction.opcode()));
                for operand in instruction.operands() {
                    held.push_str(&format!(" {operand:02x}"));
                }
                held.push('\n');
            }
        }
    }
    (counted, held)
}

/// Every body this tree has settled the length of is still that long.
#[test]
fn every_body_is_spelled_as_many_steps_as_it_was() {
    let mut apart = Vec::new();
    let mut lengths = Vec::new();
    for shape in SHAPES {
        let (counted, held) = spelled(shape.source, shape.entry, shape.body);
        lengths.push(format!("{}\t{counted}", shape.body));
        if counted != shape.steps.get() {
            apart.push(format!(
                "{} is spelled as {counted} steps where this tree recorded \
                 {}:\n{held}",
                shape.body,
                shape.steps
            ));
        }
    }
    assert!(
        apart.is_empty(),
        "{} of {} bodies changed length:\n{}\n\nwhat each body is spelled \
         as:\n{}",
        apart.len(),
        SHAPES.len(),
        apart.join("\n"),
        lengths.join("\n")
    );
}
