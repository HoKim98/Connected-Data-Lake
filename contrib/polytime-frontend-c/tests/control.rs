//! What C's control flow means, checked by running the lowering.

mod support;

use ::wasm_direct_core::primitive::{Primitive, SignedPrimitive};

use ::polytime_frontend_c::{CFrontend, Frontend, Options, Shape};

use self::support::run_c;

fn shape(source: &str, function: &str) -> Shape {
    let ir = CFrontend::new(Options::default())
        .translate(source.as_bytes())
        .expect("the unit should lower");
    let record = ir.ordinal(function).expect("a record under that name");
    Shape::of(&ir, record)
}

#[test]
fn an_if_takes_one_arm() {
    let source = "
int probe(int value) {
    if (value > 10) { return 1; }
    else if (value > 5) { return 2; }
    return 3;
}
";
    assert_eq!(run_c(source, "probe", &[20]), 1);
    assert_eq!(run_c(source, "probe", &[7]), 2);
    assert_eq!(run_c(source, "probe", &[1]), 3);
}

#[test]
fn a_while_repeats_until_its_condition_fails() {
    let source = "
int probe(int count) {
    int total = 0;
    int index = 0;
    while (index < count) { total = total + index; index = index + 1; }
    return total;
}
";
    assert_eq!(run_c(source, "probe", &[0]), 0);
    assert_eq!(run_c(source, "probe", &[5]), 0 + 1 + 2 + 3 + 4);
}

#[test]
fn a_do_runs_its_body_once_before_testing() {
    let source = "
int probe(int count) {
    int total = 0;
    do { total = total + 1; } while (total < count);
    return total;
}
";
    assert_eq!(run_c(source, "probe", &[0]), 1);
    assert_eq!(run_c(source, "probe", &[4]), 4);
}

#[test]
fn a_for_reads_each_clause_from_where_it_was_written() {
    let source = "
int probe(int count) {
    int total = 0;
    for (int index = 0; index < count; index = index + 1) {
        total = total + index * index;
    }
    return total;
}
";
    assert_eq!(run_c(source, "probe", &[4]), 0 + 1 + 4 + 9);
}

#[test]
fn a_for_with_missing_clauses_is_still_read_correctly() {
    let source = "
int probe(int count) {
    int total = 0;
    int index = 0;
    for (; index < count;) { total = total + 1; index = index + 1; }
    for (int extra = 0; ; extra = extra + 1) {
        if (extra >= count) { break; }
        total = total + 10;
    }
    return total;
}
";
    assert_eq!(run_c(source, "probe", &[3]), 3 + 30);
}

#[test]
fn break_and_continue_reach_the_right_construct() {
    let source = "
int probe(int count) {
    int total = 0;
    for (int index = 0; index < count; index = index + 1) {
        if (index == 2) { continue; }
        if (index == 5) { break; }
        total = total + index;
    }
    return total;
}
";
    assert_eq!(run_c(source, "probe", &[10]), 0 + 1 + 3 + 4);
}

#[test]
fn a_dense_switch_becomes_one_jump_table() {
    let source = "
int probe(int value) {
    switch (value) {
        case 0: return 100;
        case 1: return 101;
        case 2: return 102;
        case 3: return 103;
        default: return -1;
    }
}
";
    for value in 0..4_u64 {
        assert_eq!(run_c(source, "probe", &[value]), 100 + value);
    }
    assert_eq!(run_c(source, "probe", &[9]), (-1_i64).to_unsigned());
    assert_eq!(
        shape(source, "probe").tables,
        1,
        "four consecutive arms should be dispatched by one table"
    );
}

#[test]
fn a_sparse_switch_becomes_a_chain() {
    let source = "
int probe(int value) {
    switch (value) {
        case 1: return 10;
        case 1000: return 20;
        default: return 30;
    }
}
";
    assert_eq!(run_c(source, "probe", &[1]), 10);
    assert_eq!(run_c(source, "probe", &[1000]), 20);
    assert_eq!(run_c(source, "probe", &[7]), 30);
    assert_eq!(
        shape(source, "probe").tables,
        0,
        "two arms a thousand apart should never build a table"
    );
}

#[test]
fn a_switch_falls_through_where_no_break_is_written() {
    let source = "
int probe(int value) {
    int total = 0;
    switch (value) {
        case 0: total = total + 1;
        case 1: total = total + 10;
                break;
        case 2: total = total + 100;
    }
    return total;
}
";
    assert_eq!(run_c(source, "probe", &[0]), 11);
    assert_eq!(run_c(source, "probe", &[1]), 10);
    assert_eq!(run_c(source, "probe", &[2]), 100);
    assert_eq!(run_c(source, "probe", &[3]), 0);
}

#[test]
fn a_goto_reaches_a_label_written_after_it() {
    let source = "
int probe(int value) {
    int total = 0;
    if (value == 0) { goto done; }
    total = 5;
done:
    total = total + 1;
    return total;
}
";
    assert_eq!(run_c(source, "probe", &[0]), 1);
    assert_eq!(run_c(source, "probe", &[1]), 6);
}

#[test]
fn nested_loops_carry_their_own_break() {
    let source = "
int probe(int rows, int columns) {
    int total = 0;
    for (int row = 0; row < rows; row = row + 1) {
        for (int column = 0; column < columns; column = column + 1) {
            if (column == 2) { break; }
            total = total + 1;
        }
        total = total + 100;
    }
    return total;
}
";
    assert_eq!(run_c(source, "probe", &[3, 5]), 3 * 2 + 3 * 100);
}

#[test]
fn a_leaf_takes_no_frame_and_saves_nothing() {
    let source = "
int probe(int a, int b) { return a * b - a; }
";
    let read = shape(source, "probe");
    assert_eq!(read.frame, 0, "a leaf allocates no frame");
    assert_eq!(read.nops, 0, "nothing dead survives the compaction");
    assert_eq!(read.loads, 0, "a leaf with no address taken never loads");
    assert_eq!(read.stores, 0, "nor stores");
}

#[test]
fn taking_an_address_is_what_puts_a_local_in_the_frame() {
    let held = "
int probe(int value) { int local = value; return local + 1; }
";
    let escaped = "
int bump(int *cell) { *cell = *cell + 1; return *cell; }
int probe(int value) { int local = value; return bump(&local); }
";
    assert_eq!(shape(held, "probe").frame, 0);
    assert!(
        shape(escaped, "probe").frame > 0,
        "a local whose address is taken needs somewhere to live"
    );
    assert_eq!(run_c(escaped, "probe", &[41]), 42);
}
