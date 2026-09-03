//! What the pass promises, asked of Cranelift itself.
//!
//! Every fixture here is CLIF text read by `cranelift-reader` and run by
//! `cranelift-interpreter`, before the pass and after it, on the same
//! arguments. A pass that changed an answer fails here regardless of what it
//! did to the instruction count, and a pass that changed nothing fails the
//! cases that insist the memory traffic is gone. Nothing in this file knows
//! what compiles the functions it reads, which is the point: the pass is
//! Cranelift's, not any one front end's.

use cranelift_codegen::{
    data_value::DataValue,
    ir::{Function, Opcode},
    settings::Flags,
    verifier::verify_function,
};
use cranelift_interpreter::{
    environment::FunctionStore,
    interpreter::{Interpreter, InterpreterState},
    step::ControlFlow,
};
use cranelift_reader::parse_functions;
use staging_mem2reg::{AcrossCalls, Options, Report};

/// Every function a fixture defines, in the order it defines them.
fn read_all(text: &str) -> Vec<Function> {
    parse_functions(text).expect("the fixture is valid CLIF")
}

/// The one function a fixture defines.
fn read(text: &str) -> Function {
    let mut functions = read_all(text);
    assert_eq!(functions.len(), 1, "a fixture defines exactly one function");
    functions.remove(0)
}

/// What the interpreter answers for one call into the first function of a
/// fixture, or the trap it took.
///
/// Every function of the fixture goes into the store, so a fixture whose first
/// function calls another of them runs the real callee rather than a stub, and
/// a call is a step the answers are taken across instead of a hole in them.
fn answer(
    functions: &[Function],
    arguments: &[DataValue],
) -> Result<Vec<DataValue>, String> {
    let mut store = FunctionStore::default();
    for function in functions {
        store.add(function.name.to_string(), function);
    }
    let Some(entry) = functions.first() else {
        return Err(String::from("the fixture defines no function"));
    };
    let state = InterpreterState::default().with_function_store(store);
    match Interpreter::new(state)
        .call_by_name(&entry.name.to_string(), arguments)
    {
        Ok(ControlFlow::Return(results)) => Ok(results.to_vec()),
        Ok(other) => Err(format!("{other:?}")),
        Err(trap) => Err(format!("{trap:?}")),
    }
}

/// How many plain loads and stores the function still carries.
fn traffic(func: &Function) -> (usize, usize) {
    let mut loads = 0;
    let mut stores = 0;
    for block in func.layout.blocks() {
        for inst in func.layout.block_insts(block) {
            match func.dfg.insts[inst].opcode() {
                Opcode::Load => loads += 1,
                Opcode::Store => stores += 1,
                _ => {}
            }
        }
    }
    (loads, stores)
}

/// Runs the pass over the first function of a fixture and insists the answers
/// did not move.
///
/// Only the first function is promoted; the rest are the callees it needs, and
/// leaving them alone is what makes a changed answer the promoted function's
/// doing.
fn same_answers_with(
    text: &str,
    arguments: &[Vec<DataValue>],
    options: &Options,
) -> (Vec<Function>, Report) {
    let before = read_all(text);
    let expected: Vec<Result<Vec<DataValue>, String>> =
        arguments.iter().map(|args| answer(&before, args)).collect();

    let mut after = read_all(text);
    let report = match after.first_mut() {
        Some(entry) => staging_mem2reg::run(entry, options),
        None => Report::default(),
    };
    for function in &after {
        verify_function(
            function,
            &Flags::new(cranelift_codegen::settings::builder()),
        )
        .expect("the promoted function verifies");
    }

    for (args, want) in arguments.iter().zip(expected.iter()) {
        let got = answer(&after, args);
        assert_eq!(
            &got, want,
            "arguments {args:?} answered differently after promotion"
        );
    }
    (after, report)
}

/// [`same_answers_with`] on a one-function fixture and the default options.
fn same_answers(
    text: &str,
    arguments: &[Vec<DataValue>],
) -> (Function, Report) {
    let (mut after, report) =
        same_answers_with(text, arguments, &Options::default());
    assert_eq!(after.len(), 1, "a fixture defines exactly one function");
    (after.remove(0), report)
}

/// A counter and an accumulator carried through a loop in one slot.
///
/// This is the shape a front end that spills addressable locals hands over, and
/// the shape no amount of load forwarding can fix, because the value crosses a
/// back edge.
const LOOP_CARRIED: &str = r#"
function %sum(i32) -> i32 {
    ss0 = explicit_slot 8

block0(v0: i32):
    v1 = stack_addr.i64 ss0
    v2 = iconst.i32 0
    store v2, v1
    store v2, v1+4
    jump block1

block1:
    v3 = stack_addr.i64 ss0
    v4 = load.i32 v3
    v5 = icmp ult v4, v0
    brif v5, block2, block3

block2:
    v6 = stack_addr.i64 ss0
    v7 = load.i32 v6
    v8 = load.i32 v6+4
    v9 = iadd v8, v7
    store v9, v6+4
    v13 = iconst.i32 1
    v10 = iadd v7, v13
    store v10, v6
    jump block1

block3:
    v11 = stack_addr.i64 ss0
    v12 = load.i32 v11+4
    return v12
}
"#;

#[test]
fn a_loop_carries_its_cells_in_values() {
    let arguments: Vec<Vec<DataValue>> = [0, 1, 5, 17, 100]
        .into_iter()
        .map(|n| vec![DataValue::I32(n)])
        .collect();
    let (after, report) = same_answers(LOOP_CARRIED, &arguments);

    assert_eq!(traffic(&after), (0, 0), "the loop keeps no memory traffic");
    assert_eq!(report.promoted_cells, 2, "the counter and the accumulator");
    assert_eq!(report.removed_loads, 4);
    assert_eq!(report.removed_stores, 4);
    assert!(
        report.added_block_params >= 2,
        "the back edge carries both cells"
    );
    assert_eq!(report.emptied_slots, 1, "the slot gives its bytes back");
    assert_eq!(
        after.fixed_stack_size(),
        u32::default(),
        "the frame goes with it"
    );
    assert!(report.changed());
}

/// Two paths writing one cell, read at the join.
const DIAMOND: &str = r#"
function %pick(i32) -> i32 {
    ss0 = explicit_slot 4

block0(v0: i32):
    v1 = stack_addr.i64 ss0
    v6 = iconst.i32 10
    v2 = icmp ugt v0, v6
    brif v2, block1, block2

block1:
    v3 = iconst.i32 100
    store v3, v1
    jump block3

block2:
    v4 = iconst.i32 200
    store v4, v1
    jump block3

block3:
    v5 = load.i32 v1
    return v5
}
"#;

#[test]
fn a_join_takes_the_cell_as_a_parameter() {
    let arguments: Vec<Vec<DataValue>> = [0, 10, 11, 4096]
        .into_iter()
        .map(|n| vec![DataValue::I32(n)])
        .collect();
    let (after, report) = same_answers(DIAMOND, &arguments);

    assert_eq!(traffic(&after), (0, 0));
    assert_eq!(report.promoted_cells, 1);
    assert_eq!(
        report.added_block_params, 1,
        "one parameter, on the join alone"
    );
}

/// A slot whose address is handed to a call.
const ESCAPED: &str = r#"
function %escaped(i32) -> i32 {
    ss0 = explicit_slot 4
    sig0 = (i64) -> i32 system_v
    fn0 = colocated %helper sig0

block0(v0: i32):
    v1 = stack_addr.i64 ss0
    store v0, v1
    v2 = call fn0(v1)
    v3 = load.i32 v1
    v4 = iadd v2, v3
    return v4
}
"#;

#[test]
fn a_slot_handed_to_a_call_keeps_its_memory() {
    let before = read(ESCAPED);
    let mut after = read(ESCAPED);
    let report = staging_mem2reg::run(&mut after, &Options::default());

    assert!(
        !report.changed(),
        "the pass declines a slot it cannot see the end of"
    );
    assert_eq!(
        report.emptied_slots,
        usize::default(),
        "an escaping slot keeps its frame"
    );
    assert_eq!(after.display().to_string(), before.display().to_string());
}

/// One cell written at a width another access reads at.
const MIXED_WIDTH: &str = r#"
function %mixed(i32) -> i32 {
    ss0 = explicit_slot 8

block0(v0: i32):
    v1 = stack_addr.i64 ss0
    store v0, v1
    v2 = load.i16 v1
    v3 = uextend.i32 v2
    return v3
}
"#;

#[test]
fn overlapping_widths_keep_their_memory() {
    let before = read(MIXED_WIDTH);
    let mut after = read(MIXED_WIDTH);
    let report = staging_mem2reg::run(&mut after, &Options::default());

    assert!(
        !report.changed(),
        "the pass declines a cell another access overlaps"
    );
    assert_eq!(after.display().to_string(), before.display().to_string());
}

/// One slot holding a promotable cell beside an overlapped one.
///
/// The declined cell must cost the other nothing, which is what makes the
/// decision per cell rather than per function.
const MIXED_AND_CLEAN: &str = r#"
function %partly(i32) -> i32 {
    ss0 = explicit_slot 8

block0(v0: i32):
    v1 = stack_addr.i64 ss0
    store v0, v1
    v2 = load.i16 v1
    v3 = uextend.i32 v2
    store v3, v1+4
    v4 = load.i32 v1+4
    v5 = iadd v3, v4
    return v5
}
"#;

#[test]
fn a_declined_cell_costs_its_neighbour_nothing() {
    let arguments: Vec<Vec<DataValue>> = [0, 7, 65537]
        .into_iter()
        .map(|n| vec![DataValue::I32(n)])
        .collect();
    let (after, report) = same_answers(MIXED_AND_CLEAN, &arguments);

    assert_eq!(report.promoted_cells, 1, "only the cell nothing overlaps");
    assert_eq!(
        traffic(&after),
        (1, 1),
        "the overlapped cell keeps its own traffic"
    );
}

/// A load of a cell no store on any path reached.
const UNWRITTEN: &str = r#"
function %unwritten() -> i32 {
    ss0 = explicit_slot 4

block0:
    v0 = stack_addr.i64 ss0
    v1 = load.i32 v0
    return v1
}
"#;

#[test]
fn a_read_no_store_reached_still_verifies() {
    let mut after = read(UNWRITTEN);
    let report = staging_mem2reg::run(&mut after, &Options::default());
    verify_function(
        &after,
        &Flags::new(cranelift_codegen::settings::builder()),
    )
    .expect("the promoted function verifies");

    assert_eq!(traffic(&after), (0, 0));
    assert_eq!(report.removed_loads, 1);
    assert!(
        answer(std::slice::from_ref(&after), &[]).is_ok(),
        "the promoted function still answers"
    );
}

/// Two loops, one inside the other, over three cells of two slots.
const NESTED: &str = r#"
function %nested(i32, i32) -> i32 {
    ss0 = explicit_slot 8
    ss1 = explicit_slot 4

block0(v0: i32, v1: i32):
    v2 = stack_addr.i64 ss0
    v3 = stack_addr.i64 ss1
    v4 = iconst.i32 0
    store v4, v2
    store v4, v2+4
    jump block1

block1:
    v5 = stack_addr.i64 ss0
    v6 = load.i32 v5
    v7 = icmp ult v6, v0
    brif v7, block2, block6

block2:
    v8 = iconst.i32 0
    store v8, v3
    jump block3

block3:
    v9 = load.i32 v3
    v10 = icmp ult v9, v1
    brif v10, block4, block5

block4:
    v11 = load.i32 v3
    v12 = stack_addr.i64 ss0
    v13 = load.i32 v12+4
    v14 = iadd v13, v11
    store v14, v12+4
    v21 = iconst.i32 1
    v15 = iadd v11, v21
    store v15, v3
    jump block3

block5:
    v16 = stack_addr.i64 ss0
    v17 = load.i32 v16
    v22 = iconst.i32 1
    v18 = iadd v17, v22
    store v18, v16
    jump block1

block6:
    v19 = stack_addr.i64 ss0
    v20 = load.i32 v19+4
    return v20
}
"#;

#[test]
fn nested_loops_carry_every_cell() {
    let arguments: Vec<Vec<DataValue>> = [(0, 0), (1, 1), (3, 4), (9, 9)]
        .into_iter()
        .map(|(a, b)| vec![DataValue::I32(a), DataValue::I32(b)])
        .collect();
    let (after, report) = same_answers(NESTED, &arguments);

    assert_eq!(traffic(&after), (0, 0));
    assert_eq!(
        report.promoted_cells, 3,
        "two cells of one slot and one of the other"
    );
}

#[test]
fn a_bound_below_the_peak_declines_the_function() {
    let mut after = read(LOOP_CARRIED);
    let unbounded =
        staging_mem2reg::run(&mut read(LOOP_CARRIED), &Options::default());
    let bounded = staging_mem2reg::run(
        &mut after,
        &Options {
            live_cells_limit: unbounded.peak_live_cells.checked_sub(1),
            ..Options::default()
        },
    );

    assert!(unbounded.changed());
    assert!(
        !bounded.changed(),
        "over the bound the function keeps all of its memory"
    );
    assert_eq!(bounded.peak_live_cells, unbounded.peak_live_cells);
    assert_eq!(
        after.display().to_string(),
        read(LOOP_CARRIED).display().to_string()
    );
}

/// A loop whose body calls, carrying one cell over the call and one not.
///
/// The accumulator at `+4` is read after the call and written after that, so
/// every turn has it live across the call. The counter at `+0` is read before
/// the call and written after it, so no call ever spans it. That is the split
/// [`AcrossCalls`] decides on, and a fixture with only one of the two could
/// not tell a per-cell answer from a per-function one.
const CALL_IN_LOOP: &str = r#"
function %driver(i32) -> i32 {
    ss0 = explicit_slot 8
    sig0 = (i32) -> i32 system_v
    fn0 = %sink sig0

block0(v0: i32):
    v1 = stack_addr.i64 ss0
    v2 = iconst.i32 0
    store v2, v1
    store v2, v1+4
    jump block1

block1:
    v3 = stack_addr.i64 ss0
    v4 = load.i32 v3
    v5 = icmp ult v4, v0
    brif v5, block2, block3

block2:
    v6 = stack_addr.i64 ss0
    v7 = load.i32 v6
    v8 = call fn0(v7)
    v9 = load.i32 v6+4
    v10 = iadd v9, v8
    store v10, v6+4
    v11 = iadd_imm v7, 1
    store v11, v6
    jump block1

block3:
    v12 = stack_addr.i64 ss0
    v13 = load.i32 v12+4
    return v13
}

function %sink(i32) -> i32 {
block0(v0: i32):
    v1 = imul_imm v0, 3
    return v1
}
"#;

/// The arguments both call fixtures answer on.
fn loop_counts() -> Vec<Vec<DataValue>> {
    [0, 1, 2, 5]
        .into_iter()
        .map(|count| vec![DataValue::I32(count)])
        .collect()
}

#[test]
fn a_call_in_the_loop_promotes_both_cells_by_default() {
    let (after, report) = same_answers_with(
        CALL_IN_LOOP,
        &loop_counts(),
        &Options::default(),
    );

    assert_eq!(
        traffic(after.first().expect("the driver")),
        (0, 0),
        "the default carries the accumulator over the call"
    );
    assert_eq!(report.promoted_cells, 2);
    assert_eq!(report.declined_across_calls, 0);
}

#[test]
fn declining_calls_leaves_the_spanned_cell_in_memory() {
    let (after, report) = same_answers_with(
        CALL_IN_LOOP,
        &loop_counts(),
        &Options {
            across_calls: AcrossCalls::Decline,
            ..Options::default()
        },
    );

    assert_eq!(
        report.declined_across_calls, 1,
        "the accumulator is the one cell a call has live across it"
    );
    assert_eq!(
        report.promoted_cells, 1,
        "the counter no call spans is promoted all the same"
    );
    assert_eq!(
        traffic(after.first().expect("the driver")),
        (2, 2),
        "the accumulator keeps both of its loads and both of its stores"
    );
    assert!(report.changed());
}

#[test]
fn declining_calls_changes_nothing_in_a_loop_that_calls_nothing() {
    let declined = staging_mem2reg::run(
        &mut read(LOOP_CARRIED),
        &Options {
            across_calls: AcrossCalls::Decline,
            ..Options::default()
        },
    );
    let promoted =
        staging_mem2reg::run(&mut read(LOOP_CARRIED), &Options::default());

    assert_eq!(
        declined, promoted,
        "with no call to span a cell the choice is not reachable"
    );
}

#[test]
fn a_second_run_finds_nothing_left() {
    let mut func = read(LOOP_CARRIED);
    let first = staging_mem2reg::run(&mut func, &Options::default());
    let second = staging_mem2reg::run(&mut func, &Options::default());

    assert!(first.changed());
    assert!(!second.changed(), "the pass reaches a fixpoint in one run");
}
