//! Canaries on the `.poly` census, both directions.
//!
//! A census whose difference is always empty carries every reading green, and
//! a census whose difference is never empty carries every reading red. Neither
//! failure is visible from a single arm, so both are gated here:
//!
//! * **positive** — two spellings of one record answer no difference on any
//!   axis, and [`::polyasm_format::census::Difference::agrees`] answers `true`.
//! * **negative** — one row replaced answers a difference on **that row**, on
//!   the pairs it stands in, and on nothing else. The rows named are asserted
//!   exactly, so a census that had started reporting the whole alphabet fails
//!   here rather than passing as "a difference was found".
//!
//! The negative arm's other three shapes stand beside it, because a census
//! that only separated row names would answer "no difference" to each of them
//! and each is a difference in what an image runs: a constant widened, a body
//! lost, and two steps swapped.

use ::polyasm_format::{
    bank::{Bank, SCHEMA_SLOTS},
    census::{Census, Compared, Counts, Magnitude, Pair, compared},
    decode::Fields,
    executable::Opcode,
    immediate::Immediate,
    register::Register,
};

/// Answers one step of the shape the census reads, with nothing on the fields
/// no axis of it names.
///
/// The four the census does read are the parameters, and the rest carry the
/// values a row that names them would have been handed. A helper and not a
/// literal at each site, because a census counts four things about a step and
/// a literal spelling twelve fields at every site would bury which four moved.
fn step(
    opcode: Opcode,
    registers: [Option<Register>; SCHEMA_SLOTS],
    immediate: i64,
    auxiliary: u32,
) -> Fields<'static> {
    Fields {
        opcode,
        registers,
        immediate,
        auxiliary,
        step: 0,
        mask: 0,
        landing: None,
        address: 0,
        target_index: 0,
        target_offset: 0,
        arms: &[],
        site: 0,
    }
}

/// Answers a register slot array naming two integer registers.
fn two() -> [Option<Register>; SCHEMA_SLOTS] {
    let mut slots = [None; SCHEMA_SLOTS];
    slots[0] = Some(Register::R1);
    slots[1] = Some(Register::R2);
    slots
}

/// Answers a register slot array naming one integer register.
fn one() -> [Option<Register>; SCHEMA_SLOTS] {
    let mut slots = [None; SCHEMA_SLOTS];
    slots[0] = Some(Register::R1);
    slots
}

/// The record every arm here reads, as the census reads one.
///
/// Five steps, three rows, one immediate and two register files' worth of
/// nothing, which is the smallest body that has something to say on every
/// axis at once.
fn standing() -> Vec<Fields<'static>> {
    vec![
        step(Opcode::Xconst32, one(), 7, 0),
        step(Opcode::Xmov, two(), 0, 0),
        step(Opcode::Xmov, two(), 0, 0),
        step(Opcode::Nop, [None; SCHEMA_SLOTS], 0, 0),
        step(Opcode::Ret, [None; SCHEMA_SLOTS], 0, 0),
    ]
}

/// Answers the census of one record of steps.
fn counted(steps: &[Fields<'_>]) -> Census {
    let mut census = Census::EMPTY;
    {
        let mut record = census.record();
        for one in steps {
            record.step(one);
        }
    }
    census
}

#[test]
fn two_spellings_of_one_record_differ_on_no_axis() {
    let lhs = counted(&standing());
    let rhs = counted(&standing());
    let difference = compared(Compared {
        lhs: &lhs,
        rhs: &rhs,
    });
    assert!(difference.agrees(), "{difference:?}");
    assert_eq!(difference.rows().count(), 0);
    assert_eq!(difference.banks().count(), 0);
    assert_eq!(difference.fills().count(), 0);
    assert_eq!(difference.magnitudes().count(), 0);
    assert_eq!(difference.transitions().count(), 0);
    assert_eq!(difference.records(), Counts { lhs: 1, rhs: 1 });
    assert_eq!(difference.steps(), Counts { lhs: 5, rhs: 5 });
}

#[test]
fn the_census_counts_the_axes_it_names() {
    let census = counted(&standing());
    assert_eq!(census.records(), 1);
    assert_eq!(census.steps(), 5);
    let rows: Vec<(Opcode, u64)> = census.rows().collect();
    assert_eq!(
        rows,
        vec![
            (Opcode::Nop, 1),
            (Opcode::Ret, 1),
            (Opcode::Xmov, 2),
            (Opcode::Xconst32, 1),
        ]
    );
    assert_eq!(
        census.banks().collect::<Vec<(Bank, u64)>>(),
        vec![(Bank::Integer, 5)]
    );
    assert_eq!(
        census.fills().collect::<Vec<(Immediate, u64)>>(),
        vec![(Immediate::Signed, 1)]
    );
    assert_eq!(
        census.magnitudes().collect::<Vec<(Magnitude, u64)>>(),
        vec![(Magnitude::Eight, 1)]
    );
    assert_eq!(census.transitions().count(), 4);
}

#[test]
fn one_row_replaced_differs_on_that_row_and_its_pairs_alone() {
    let lhs = counted(&standing());
    let mut steps = standing();
    steps[2] = step(Opcode::Nop, [None; SCHEMA_SLOTS], 0, 0);
    let rhs = counted(&steps);
    let difference = compared(Compared {
        lhs: &lhs,
        rhs: &rhs,
    });
    assert!(!difference.agrees());
    assert_eq!(difference.records(), Counts { lhs: 1, rhs: 1 });
    assert_eq!(difference.steps(), Counts { lhs: 5, rhs: 5 });
    assert_eq!(
        difference.rows().collect::<Vec<(Opcode, Counts)>>(),
        vec![
            (Opcode::Nop, Counts { lhs: 1, rhs: 2 }),
            (Opcode::Xmov, Counts { lhs: 2, rhs: 1 }),
        ]
    );
    assert_eq!(
        difference.banks().collect::<Vec<(Bank, Counts)>>(),
        vec![(Bank::Integer, Counts { lhs: 5, rhs: 3 })]
    );
    assert_eq!(difference.fills().count(), 0);
    assert_eq!(difference.magnitudes().count(), 0);
    assert_eq!(
        difference.transitions().collect::<Vec<(Pair, Counts)>>(),
        vec![
            (
                Pair {
                    lhs: Opcode::Nop,
                    rhs: Opcode::Nop,
                },
                Counts { lhs: 0, rhs: 1 },
            ),
            (
                Pair {
                    lhs: Opcode::Xmov,
                    rhs: Opcode::Xmov,
                },
                Counts { lhs: 1, rhs: 0 },
            ),
        ]
    );
}

#[test]
fn one_constant_widened_differs_on_the_magnitude_alone() {
    let lhs = counted(&standing());
    let mut steps = standing();
    steps[0] = step(Opcode::Xconst32, one(), i64::from(i32::MAX), 0);
    let rhs = counted(&steps);
    let difference = compared(Compared {
        lhs: &lhs,
        rhs: &rhs,
    });
    assert!(!difference.agrees());
    assert_eq!(difference.rows().count(), 0);
    assert_eq!(difference.banks().count(), 0);
    assert_eq!(difference.fills().count(), 0);
    assert_eq!(difference.transitions().count(), 0);
    assert_eq!(
        difference
            .magnitudes()
            .collect::<Vec<(Magnitude, Counts)>>(),
        vec![
            (Magnitude::Eight, Counts { lhs: 1, rhs: 0 }),
            (Magnitude::ThirtyTwo, Counts { lhs: 0, rhs: 1 }),
        ]
    );
}

#[test]
fn a_lost_body_differs_on_the_record_count_alone() {
    let steps = standing();
    let mut lhs = Census::EMPTY;
    for _ in 0..2 {
        let mut record = lhs.record();
        for one in &steps {
            record.step(one);
        }
    }
    let mut rhs = Census::EMPTY;
    {
        let mut record = rhs.record();
        for one in &steps {
            record.step(one);
        }
    }
    let difference = compared(Compared {
        lhs: &lhs,
        rhs: &rhs,
    });
    assert_eq!(difference.records(), Counts { lhs: 2, rhs: 1 });
    assert_eq!(difference.steps(), Counts { lhs: 10, rhs: 5 });
    assert_eq!(difference.rows().count(), 4);
}

#[test]
fn two_steps_swapped_differ_on_the_transitions_alone() {
    let lhs = counted(&standing());
    let mut steps = standing();
    steps.swap(0, 3);
    let rhs = counted(&steps);
    let difference = compared(Compared {
        lhs: &lhs,
        rhs: &rhs,
    });
    assert!(!difference.agrees());
    assert_eq!(difference.rows().count(), 0);
    assert_eq!(difference.banks().count(), 0);
    assert_eq!(difference.fills().count(), 0);
    assert_eq!(difference.magnitudes().count(), 0);
    assert!(difference.transitions().count() > 0);
}

#[test]
fn a_pair_is_never_formed_across_a_record_boundary() {
    let steps = standing();
    let mut split = Census::EMPTY;
    for one in &steps {
        let mut record = split.record();
        record.step(one);
    }
    assert_eq!(split.records(), 5);
    assert_eq!(split.steps(), 5);
    assert_eq!(split.transitions().count(), 0);
    let whole = counted(&steps);
    let difference = compared(Compared {
        lhs: &whole,
        rhs: &split,
    });
    assert_eq!(difference.rows().count(), 0);
    assert_eq!(difference.transitions().count(), 4);
}
