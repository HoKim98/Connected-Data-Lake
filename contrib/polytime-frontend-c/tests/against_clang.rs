//! What C means, settled by a C compiler rather than by a number in a test.
//!
//! Every other fixture in this crate runs a lowering and compares the answer
//! against a value written into the assertion by hand. That checks the
//! lowering against whoever wrote the number, and where C's own answer is
//! surprising, the number and the lowering can be wrong together: an integer
//! promotion nobody applied, a shift whose count reaches the width, a
//! division that truncates toward zero rather than down. The assertion agrees
//! and C disagrees.
//!
//! Here the same source goes two ways. One copy is lowered by this crate and
//! run on the interpreting machine; the other is handed to `clang -O0`,
//! linked with a driver that calls it, and run as a native program. The two
//! answers are compared. What is being asserted is that this crate lowers C
//! to something that computes what C computes, and the authority for what C
//! computes is a C compiler.
//!
//! `-O0` because the claim is about meaning and not about what an optimiser
//! can prove. A higher level would fold most of these to a constant, which is
//! still C's answer, and would also stop exercising the code a compiler
//! generates for the operator itself.

mod support;

use self::support::run_c;

/// The compiler this crate's lowering is checked against.
///
/// A missing compiler fails the assertion rather than skipping it: an unmade
/// check reported as a pass is the trap these fixtures exist to avoid.
const COMPILER: &str = "clang";

/// The optimisation level the reference is built at.
const LEVEL: &str = "-O0";

/// The name every fixture gives the function under test.
const PROBE: &str = "probe";

/// Answers a name no two units share.
///
/// Two fixtures compiling at once into one path is one of them reading the
/// other's program, and the answer that comes back is for source this call
/// never wrote. The name is taken from the unit itself so it is stable across
/// runs and distinct across sources.
fn distinct(unit: &str) -> String {
    let mut held: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in unit.as_bytes() {
        held ^= u64::from(*byte);
        held = held.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{held:016x}")
}

/// Answers what `clang` computes for one function, run as a native program.
///
/// The unit is the source the lowering is given plus a `main` that calls the
/// function and prints its answer. The answer is widened to sixty-four bits
/// through a signed conversion, because that is what the interpreting machine
/// hands back for a signed result and comparing the two under different
/// widenings would fail on a negative answer for a reason that is about the
/// harness.
fn clang_answer(source: &str, arguments: &[u64]) -> u64 {
    use std::process::Command;

    let mut call = String::new();
    for (at, argument) in arguments.iter().enumerate() {
        if at > 0 {
            call.push_str(", ");
        }
        call.push_str(&format!("{argument}LL"));
    }
    let unit = format!(
        "{source}\n\
         extern int printf(const char *, ...);\n\
         int main(void) {{\n\
         printf(\"%llu\\n\", (unsigned long long)(long long){PROBE}({call}));\n\
         return 0;\n\
         }}\n"
    );

    let named = distinct(&unit);
    let directory = std::env::temp_dir();
    let unit_path = directory.join(format!("polytime-frontend-c-{named}.c"));
    let program_path = directory.join(format!("polytime-frontend-c-{named}"));
    std::fs::write(&unit_path, &unit).expect("the unit reaches a file");

    let built = Command::new(COMPILER)
        .arg(LEVEL)
        .arg("-o")
        .arg(&program_path)
        .arg(&unit_path)
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "this assertion needs {COMPILER} and it is not on this \
                 machine ({error}); what C computes cannot be settled \
                 without it"
            )
        });
    assert!(
        built.status.success(),
        "{COMPILER} refused this unit:\n{unit}\n{}",
        String::from_utf8_lossy(&built.stderr)
    );

    let ran = Command::new(&program_path)
        .output()
        .expect("the program the compiler wrote runs");
    assert!(
        ran.status.success(),
        "the reference program stopped before it answered: {}",
        String::from_utf8_lossy(&ran.stderr)
    );
    String::from_utf8_lossy(&ran.stdout)
        .trim()
        .parse()
        .expect("the reference program prints one number")
}

/// Asserts that this crate's lowering and `clang` answer one source alike.
fn agrees(declarations: &str, ty: &str, body: &str, arguments: &[u64]) {
    let source = format!("{declarations}\n{ty} {PROBE}({body}\n");
    let lowered = run_c(&source, PROBE, arguments);
    let compiled = clang_answer(&source, arguments);
    assert_eq!(
        lowered, compiled,
        "this crate lowers `{body}` to something answering {lowered} and \
         {COMPILER} answers {compiled} for the same source, so the lowering \
         does not mean what C means"
    );
}

/// Asserts the same of one source at every argument list it is given.
///
/// One operator asked at one pair of numbers agrees with a compiler for
/// reasons that have nothing to do with the operator: seven plus five and
/// seven times five differ, but seven plus zero and seven minus zero do not.
/// Asking each one where the sign changes, where a narrow width overflows and
/// where an operand is zero is what makes an agreement mean the operator.
fn agrees_at(declarations: &str, ty: &str, body: &str, cases: &[&[u64]]) {
    for arguments in cases {
        agrees(declarations, ty, body, arguments);
    }
}

/// Argument pairs every two-operand arithmetic operator is asked at.
///
/// Zero on each side, two positives, and both signs, because a lowering that
/// zero extended where C sign extends answers alike on every non-negative
/// pair and differs on the rest.
const SIGNED_PAIRS: &[&[u64]] = &[
    &[0, 0],
    &[7, 5],
    &[5, 7],
    &[7_u64.wrapping_neg(), 5],
    &[7, 5_u64.wrapping_neg()],
    &[7_u64.wrapping_neg(), 5_u64.wrapping_neg()],
];

/// Argument pairs a division or a remainder is asked at.
///
/// The same spread with no zero divisor, because C leaves a division by zero
/// undefined and two evaluators owe each other no agreement about it.
const DIVIDING_PAIRS: &[&[u64]] = &[
    &[0, 3],
    &[7, 2],
    &[7_u64.wrapping_neg(), 2],
    &[7, 2_u64.wrapping_neg()],
    &[7_u64.wrapping_neg(), 2_u64.wrapping_neg()],
    &[2147483647, 3],
];

/// Argument pairs a shift is asked at.
///
/// Every count stays under the width of an `int`, because a count that
/// reaches it is undefined in C and answers whatever a machine happens to do.
const SHIFTING_PAIRS: &[&[u64]] = &[
    &[1, 0],
    &[1, 10],
    &[1, 31],
    &[7_u64.wrapping_neg(), 3],
    &[2147483647, 1],
];

/// The operators this crate lowers mean what a C compiler means by them.
#[test]
fn the_operators_this_crate_lowers_mean_what_a_c_compiler_means() {
    agrees_at("", "int", "int a, int b) { return a + b; }", SIGNED_PAIRS);
    agrees_at("", "int", "int a, int b) { return a - b; }", SIGNED_PAIRS);
    agrees_at("", "int", "int a, int b) { return a * b; }", SIGNED_PAIRS);
    agrees_at("", "int", "int a, int b) { return a & b; }", SIGNED_PAIRS);
    agrees_at("", "int", "int a, int b) { return a | b; }", SIGNED_PAIRS);
    agrees_at("", "int", "int a, int b) { return a ^ b; }", SIGNED_PAIRS);
    agrees_at("", "int", "int a, int b) { return a / b; }", DIVIDING_PAIRS);
    agrees_at("", "int", "int a, int b) { return a % b; }", DIVIDING_PAIRS);
    agrees_at(
        "",
        "int",
        "int a, int b) { return a << b; }",
        SHIFTING_PAIRS,
    );
    agrees_at(
        "",
        "int",
        "int a, int b) { return a >> b; }",
        SHIFTING_PAIRS,
    );
    agrees_at("", "int", "int a, int b) { return a > b; }", SIGNED_PAIRS);
    agrees_at("", "int", "int a, int b) { return a < b; }", SIGNED_PAIRS);
    agrees_at("", "int", "int a, int b) { return a == b; }", SIGNED_PAIRS);
    agrees_at("", "int", "int a, int b) { return a != b; }", SIGNED_PAIRS);
    agrees_at("", "int", "int a, int b) { return a >= b; }", SIGNED_PAIRS);
}

/// A division that reaches below zero truncates the way C truncates.
///
/// The case a hand-written number is most likely to get wrong, because two
/// answers are defensible and only one is C's: integer division truncates
/// toward zero, so a negative quotient rounds up rather than down.
#[test]
fn a_division_below_zero_truncates_the_way_c_truncates() {
    agrees(
        "",
        "int",
        "int a, int b) { return a / b; }",
        &[7_u64.wrapping_neg(), 2],
    );
    agrees(
        "",
        "int",
        "int a, int b) { return a % b; }",
        &[7_u64.wrapping_neg(), 2],
    );
}

/// A narrowing conversion keeps what C keeps.
#[test]
fn a_narrowing_conversion_keeps_what_c_keeps() {
    agrees("", "short", "int a) { return (short)a; }", &[70_000]);
    agrees("", "int", "int a) { return (unsigned char)a; }", &[0x1234]);
}
