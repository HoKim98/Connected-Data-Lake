//! What the IR this frontend builds answers through [`Program`].
//!
//! These are the tests of the boundary rather than of the translation: that a
//! walk sees what the lowering put there, that a rewrite through `replace`
//! is visible to the next walk, that `stage` moves nothing until `commit` and
//! that `commit` repairs every index and every target it displaced, including
//! the arms of a jump table.

mod support;

use ::polyasm_format::{
    ir::Site as IrSite,
    operands::{self, OpCode},
};
use ::polytime_frontend_c::{
    CFrontend, CIr, Frontend, Options, Program, Shape,
};

use self::support::{Machine, run_c};

fn lower(source: &str) -> CIr {
    CFrontend::new(Options::default())
        .translate(source.as_bytes())
        .expect("the unit should lower")
}

const COUNTED: &str = "
int probe(int count) {
    int total = 0;
    for (int index = 0; index < count; index = index + 1) {
        total = total + index;
    }
    return total;
}
";

fn target(opcode: &OpCode<'_>) -> Option<u32> {
    match opcode {
        OpCode::Jump(operands) => Some(operands.target),
        OpCode::BrIf(operands) => Some(operands.target),
        OpCode::BrIfNot(operands) => Some(operands.target),
        OpCode::BrIfXeq64(operands) => Some(operands.target),
        OpCode::BrIfXeq64I32(operands) => Some(operands.target),
        OpCode::BrIfXugteq64U32(operands) => Some(operands.target),
        _ => None,
    }
}

#[test]
fn a_walk_sees_every_record_and_every_step() {
    let ir = lower(
        "
int first(int a) { return a + 1; }
int second(int a) { return first(a) * 2; }
",
    );
    assert_eq!(ir.records(), 2);
    assert_eq!(ir.record_name(0), "first");
    assert_eq!(ir.record_name(1), "second");
    assert_eq!(ir.record_name(2), "", "an ordinal past the end names none");
    for ordinal in 0..ir.records() {
        let record = ir.record(ordinal).expect("a record at every ordinal");
        assert_eq!(record.ordinal, ordinal);
        assert_eq!(record.steps, ir.length(ordinal));
        assert_eq!(
            record.code_size, record.steps,
            "this program counts its program counter in steps"
        );
        for index in 0..record.steps {
            let site = IrSite {
                record: ordinal,
                index,
            };
            let counter = ir.counter(site).expect("a counter at every index");
            assert_eq!(
                counter,
                record.pc + index,
                "a step's program counter is its position in the program"
            );
        }
        assert!(
            ir.at(IrSite {
                record: ordinal,
                index: record.steps,
            })
            .is_none()
        );
    }
    assert!(ir.record(ir.records()).is_none());
}

#[test]
fn every_program_counter_maps_back_to_the_line_that_wrote_it() {
    let ir = lower(COUNTED);
    let record = ir.record(0).expect("one record");
    let mut lines: Vec<u32> = Vec::new();
    for index in 0..record.steps {
        let counter = ir
            .counter(IrSite { record: 0, index })
            .expect("a counter for every step");
        let site = ir.site(counter).expect("a site for every step");
        assert!(site.line > 0, "every step names the line that wrote it");
        lines.push(site.line);
    }
    lines.sort_unstable();
    lines.dedup();
    assert!(
        lines.len() >= 3,
        "a five-line body should reach more than two lines: {lines:?}"
    );
    assert_eq!(ir.holder(record.pc), Some(0));
    let directed: u32 = (0..ir.records())
        .filter_map(|ordinal| ir.record(ordinal))
        .map(|held| held.steps)
        .sum();
    assert!(
        ir.site(directed).is_none(),
        "one counter past the last step this program directed names no line"
    );
}

#[test]
fn a_program_built_from_source_carries_no_canonical_bytes() {
    let ir = lower(COUNTED);
    assert!(
        ir.encoded().is_none(),
        "nothing here is ever a `.poly`, so there is nothing to copy \
         through"
    );
}

#[test]
fn a_replaced_step_is_what_the_next_walk_reads() {
    let mut ir = lower(COUNTED);
    let mut replaced = None;
    for index in 0..ir.length(0) {
        let site = IrSite { record: 0, index };
        let Some(OpCode::Xadd64(operands)) = ir.at(site) else {
            continue;
        };
        let replacement = OpCode::Xsub64(operands::Xsub64 {
            into: operands.into,
            lhs: operands.lhs,
            rhs: operands.rhs,
        });
        ir.replace(site, &replacement).expect("the rewrite lands");
        replaced = Some(index);
        break;
    }
    let replaced = replaced.expect("the body carries an addition");
    assert!(matches!(
        ir.at(IrSite {
            record: 0,
            index: replaced,
        }),
        Some(OpCode::Xsub64(_))
    ));
    let outside = IrSite {
        record: 0,
        index: ir.length(0),
    };
    assert!(
        ir.replace(outside, &OpCode::Nop(operands::Nop {})).is_err(),
        "an index past the end names no step"
    );
}

#[test]
fn nothing_moves_until_a_commit_and_everything_is_repaired_by_one() {
    let mut ir = lower(COUNTED);
    let before = ir.length(0);
    let transfers: Vec<(u32, u32)> = (0..before)
        .filter_map(|index| {
            let opcode = ir.at(IrSite { record: 0, index })?;
            target(&opcode).map(|target| (index, target))
        })
        .collect();
    assert!(!transfers.is_empty(), "a loop carries transfers");
    for index in 0..before {
        ir.stage(IrSite { record: 0, index }, &OpCode::Nop(operands::Nop {}))
            .expect("a staged step");
    }
    assert_eq!(
        ir.length(0),
        before,
        "staging moves nothing, so a walk in progress stays valid"
    );
    ir.commit().expect("the insertions apply");
    assert_eq!(ir.length(0), before * 2);
    for (index, target) in transfers {
        let moved = ir
            .at(IrSite {
                record: 0,
                index: index * 2 + 1,
            })
            .expect("the displaced step");
        assert_eq!(
            self::target(&moved),
            Some(target * 2 + 1),
            "a transfer follows the step it named"
        );
    }
}

#[test]
fn a_jump_table_reads_into_a_caller_owned_buffer() {
    let source = "
int probe(int value) {
    switch (value) {
        case 0: return 10;
        case 1: return 11;
        case 2: return 12;
        case 3: return 13;
        default: return 0;
    }
}
";
    let ir = lower(source);
    let mut found = None;
    for index in 0..ir.length(0) {
        if let Some(OpCode::BrTable32(operands)) =
            ir.at(IrSite { record: 0, index })
        {
            found = Some((index, operands.arms));
        }
    }
    let (index, arms) = found.expect("a dense switch builds a table");
    assert!(
        arms.iter()
            .all(|target| target.is_some_and(|at| at < ir.length(0))),
        "every arm names a step of this record: {arms:?}"
    );
    assert!(
        !arms.is_empty(),
        "a dense switch carries at least one table arm"
    );
    assert!(matches!(
        ir.at(IrSite { record: 0, index }),
        Some(OpCode::BrTable32(_))
    ));
    assert!(
        !matches!(
            ir.at(IrSite {
                record: 0,
                index: 0,
            }),
            Some(OpCode::BrTable32(_))
        ),
        "a step with no table does not borrow any arms"
    );
}

#[test]
fn a_committed_program_still_runs_the_same_way() {
    let source = "
int probe(int value) {
    switch (value) {
        case 0: return 10;
        case 1: return 11;
        case 2: return 12;
        case 3: return 13;
        default: return 99;
    }
}
";
    let mut ir = lower(source);
    for index in 0..ir.length(0) {
        ir.stage(IrSite { record: 0, index }, &OpCode::Nop(operands::Nop {}))
            .expect("a staged step");
    }
    ir.commit().expect("the insertions apply");
    let base = Options::default().constants_base;
    for value in 0..4_u64 {
        let mut machine = Machine::new(&ir, base);
        assert_eq!(
            machine.enter(0, &[value]),
            10 + value,
            "a jump table survives the repair"
        );
    }
    let mut machine = Machine::new(&ir, base);
    assert_eq!(machine.enter(0, &[7]), 99);
}

#[test]
fn a_unit_that_does_nothing_is_still_a_program() {
    let ir = lower("int probe(void) { return 0; }");
    assert_eq!(ir.constants(), &[] as &[u8]);
    assert_eq!(ir.entry(), Some(0));
    let nothing = ();
    assert_eq!(nothing.records(), 0);
    assert!(nothing.record(0).is_none());
}

#[test]
fn the_entry_follows_the_name_and_not_the_order() {
    let ir = lower(
        "
int helper(int a) { return a; }
int main(void) { return helper(1); }
",
    );
    let entry = ir.entry().expect("a unit with a main names an entry");
    assert_eq!(
        ir.record_name(entry),
        "main",
        "the entry is found by name after the whole unit is read"
    );
}

#[test]
fn the_shape_of_a_record_says_what_a_machine_will_be_handed() {
    let ir = lower(COUNTED);
    let shape = Shape::of(&ir, 0);
    assert_eq!(shape.steps, ir.length(0));
    assert_eq!(shape.nops, 0, "the frontend hands over no dead steps");
    assert!(shape.transfers >= 2, "a loop tests and repeats");
    assert_eq!(shape.calls, 0);
    assert_eq!(Shape::total(&ir).steps, shape.steps);
    assert_eq!(run_c(COUNTED, "probe", &[5]), 10);
}
