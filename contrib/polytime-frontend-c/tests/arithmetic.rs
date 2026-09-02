//! What C's operators mean, checked by running the lowering.

mod support;

use ::wasm_direct_core::primitive::{Primitive, SignedPrimitive};

use ::polytime_frontend_c::Frontend;

use self::support::run_c;

/// Answers the value one expression has when run through the lowering.
fn expression(
    declarations: &str,
    ty: &str,
    body: &str,
    arguments: &[u64],
) -> u64 {
    let source = ::std::format!("{declarations}\n{ty} probe({body}\n");
    run_c(&source, "probe", arguments)
}

/// The low sixteen bits of a wider value, read back as a C `short`.
///
/// A `short` conversion in C keeps the low half and reads it signed, and that
/// is what the frontend has to emit. Spelled from the bytes so the narrowing
/// is the operation this test asserts and not one a reader has to infer from
/// a cast.
fn short(value: i32) -> i16 {
    let [low, high, ..] = value.to_le_bytes();
    i16::from_le_bytes([low, high])
}

#[test]
fn integer_arithmetic_wraps_at_its_own_width() {
    assert_eq!(
        expression("", "int", "int a, int b) { return a + b; }", &[7, 5]),
        12
    );
    assert_eq!(
        expression("", "int", "int a, int b) { return a - b; }", &[5, 7]),
        (-2_i64).to_unsigned()
    );
    assert_eq!(
        expression("", "int", "int a, int b) { return a * b; }", &[6, 7]),
        42
    );
    assert_eq!(
        expression(
            "",
            "int",
            "int a, int b) { return a / b; }",
            &[(-7_i64).to_unsigned(), 2]
        ),
        (-3_i64).to_unsigned()
    );
    assert_eq!(
        expression(
            "",
            "int",
            "int a, int b) { return a % b; }",
            &[(-7_i64).to_unsigned(), 2]
        ),
        (-1_i64).to_unsigned()
    );
    assert_eq!(
        expression(
            "",
            "unsigned",
            "unsigned a, unsigned b) { return a / b; }",
            &[7, 2]
        ),
        3
    );
}

#[test]
fn a_narrow_type_carries_its_own_extension() {
    assert_eq!(
        expression(
            "",
            "signed char",
            "signed char a, signed char b) { return a + b; }",
            &[100, 100]
        ),
        (-56_i64).to_unsigned(),
        "two signed chars summing past their width wrap and stay signed"
    );
    assert_eq!(
        expression(
            "",
            "unsigned char",
            "unsigned char a, unsigned char b) { return a + b; }",
            &[200, 100]
        ),
        44,
        "two unsigned chars summing past their width wrap and stay unsigned"
    );
    assert_eq!(
        expression(
            "",
            "short",
            "short a) { return (short)(a * 1000); }",
            &[100]
        ),
        i64::from(short(100_i32 * 1000)).to_unsigned()
    );
}

#[test]
fn a_comparison_answers_zero_or_one_and_reads_its_operands() {
    assert_eq!(
        expression(
            "",
            "int",
            "int a, int b) { return a < b; }",
            &[(-1_i64).to_unsigned(), 1]
        ),
        1,
        "a signed comparison of a negative and a positive"
    );
    assert_eq!(
        expression(
            "",
            "int",
            "unsigned a, unsigned b) { return a < b; }",
            &[u64::from(u32::MAX), 1]
        ),
        0,
        "the same bits compared unsigned answer the other way"
    );
    assert_eq!(
        expression("", "int", "int a, int b) { return a >= b; }", &[5, 5]),
        1
    );
    assert_eq!(
        expression("", "int", "int a, int b) { return a != b; }", &[5, 5]),
        0
    );
}

#[test]
fn bitwise_and_shift_follow_the_operands_signedness() {
    assert_eq!(
        expression(
            "",
            "int",
            "int a) { return a >> 1; }",
            &[(-8_i64).to_unsigned()]
        ),
        (-4_i64).to_unsigned()
    );
    assert_eq!(
        expression(
            "",
            "unsigned",
            "unsigned a) { return a >> 1; }",
            &[u64::from(u32::MAX)]
        ),
        u64::from(u32::MAX >> 1)
    );
    assert_eq!(
        expression("", "int", "int a) { return ~a; }", &[0]),
        (-1_i64).to_unsigned()
    );
    assert_eq!(
        expression(
            "",
            "int",
            "int a, int b) { return a ^ b; }",
            &[0b1100, 0b1010]
        ),
        0b0110
    );
    assert_eq!(expression("", "int", "int a) { return a << 3; }", &[5]), 40);
}

#[test]
fn logical_operators_short_circuit() {
    let source = "
int calls;
int bump(void) { calls = calls + 1; return 1; }
int probe(int gate) { calls = 0; return (gate && bump()) ? calls : -1; }
";
    assert_eq!(run_c(source, "probe", &[0]), (-1_i64).to_unsigned());
    assert_eq!(run_c(source, "probe", &[1]), 1);
}

#[test]
fn a_conditional_evaluates_only_the_arm_it_takes() {
    let source = "
int seen;
int mark(int value) { seen = value; return value; }
int probe(int gate) { seen = 0; mark(gate ? 7 : 9); return seen; }
";
    assert_eq!(run_c(source, "probe", &[1]), 7);
    assert_eq!(run_c(source, "probe", &[0]), 9);
}

#[test]
fn increment_answers_the_value_its_position_promises() {
    assert_eq!(
        expression(
            "",
            "int",
            "int a) { int b = a++; return b * 100 + a; }",
            &[3]
        ),
        3 * 100 + 4
    );
    assert_eq!(
        expression(
            "",
            "int",
            "int a) { int b = ++a; return b * 100 + a; }",
            &[3]
        ),
        4 * 100 + 4
    );
}

#[test]
fn floating_arithmetic_runs_in_its_own_bank() {
    let source = "
double probe(double a, double b) { return a * b + 1.5; }
";
    let ir = ::polytime_frontend_c::CFrontend::new(
        ::polytime_frontend_c::Options::default(),
    )
    .translate(source.as_bytes())
    .expect("the unit should lower");
    let record = ir.ordinal("probe").expect("a record named `probe`");
    let mut machine = self::support::Machine::new(&ir, 0x1_0000);
    machine.f[0] = 2.5_f64.to_bits();
    machine.f[1] = 4.0_f64.to_bits();
    machine.enter(record, &[]);
    assert!(
        (f64::from_bits(machine.f[0]) - (2.5 * 4.0 + 1.5)).abs() < 1e-12,
        "the answer is {}",
        f64::from_bits(machine.f[0])
    );
}
