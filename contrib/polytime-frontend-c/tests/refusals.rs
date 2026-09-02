//! What this frontend refuses, and that it refuses rather than approximates.
//!
//! A frontend that guessed would be worse than one that said no, so every
//! construct with no PolyASM spelling is a refusal at the site that wrote
//! it. These tests are the record of which constructs those are: each one
//! failing would mean something was silently lowered to an approximation of
//! itself.

mod support;

use ::polytime_frontend_c::{CFrontend, CxxFrontend, Frontend, Options};

fn refused_c(source: &str) -> bool {
    CFrontend::new(Options::default())
        .translate(source.as_bytes())
        .is_err()
}

fn refused_cxx(source: &str) -> bool {
    CxxFrontend::new(Options::default())
        .translate(source.as_bytes())
        .is_err()
}

#[test]
fn a_source_clang_refuses_is_refused_here_too() {
    assert!(refused_c("int probe(void) { return undeclared_name; }"));
    assert!(refused_c("int probe(void) { this is not C }"));
}

#[test]
fn an_undefined_callee_that_is_no_host_operation_is_refused() {
    assert!(refused_c(
        "int elsewhere(int a);\nint probe(int a) { return elsewhere(a); }"
    ));
}

#[test]
fn an_aggregate_passed_by_value_is_refused() {
    assert!(refused_c(
        "struct Pair { int a; int b; };
         int probe(struct Pair pair) { return pair.a; }"
    ));
}

#[test]
fn a_bit_field_is_refused() {
    assert!(refused_c(
        "struct Packed { unsigned low : 3; unsigned high : 5; };
         int probe(struct Packed *packed) { return packed->low; }"
    ));
}

#[test]
fn a_long_double_is_refused() {
    assert!(refused_c(
        "long double probe(long double a) { return a + a; }"
    ));
}

#[test]
fn an_indirect_call_is_refused() {
    assert!(refused_c(
        "int probe(int (*through)(int), int a) { return through(a); }"
    ));
}

#[test]
fn a_virtual_dispatch_is_refused() {
    assert!(refused_cxx(
        "struct Base { virtual int pick(); };
         struct Derived : Base { int pick() override { return 1; } };"
    ));
}

#[test]
fn a_throw_is_refused() {
    assert!(refused_cxx(
        "int probe(int a) { if (a) { throw 1; } return a; }"
    ));
}

#[test]
fn a_variable_length_array_is_refused() {
    assert!(refused_c(
        "int probe(int count) { int cells[count]; return cells[0]; }"
    ));
}

#[test]
fn an_aggregate_copy_past_the_inline_limit_is_refused() {
    let source = "
struct Wide { long cells[64]; };
int probe(struct Wide *into, struct Wide *from) { *into = *from; return 0; }
";
    let mut options = Options::default();
    options.inline_copy_bytes = 64;
    assert!(
        CFrontend::new(options)
            .translate(source.as_bytes())
            .is_err(),
        "a copy the frontend would have to write a loop for is refused"
    );
}

#[test]
fn an_aggregate_copy_within_the_limit_is_lowered() {
    let source = "
struct Pair { long low; long high; };
int probe(struct Pair *into, struct Pair *from) { *into = *from; return 0; }
";
    assert!(
        CFrontend::new(Options::default())
            .translate(source.as_bytes())
            .is_ok()
    );
}

#[test]
fn a_missing_libclang_is_a_refusal_naming_the_search() {
    let mut options = Options::default();
    options.libclang = String::from("libclang-that-is-not-installed.so");
    assert!(
        CFrontend::new(options)
            .translate(b"int probe(void) { return 0; }")
            .is_err(),
        "a library that will not open is a refusal and never a crash"
    );
}
