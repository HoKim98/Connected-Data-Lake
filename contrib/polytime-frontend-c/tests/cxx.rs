//! What C++ adds over C, checked by running the lowering.
//!
//! Every one of these is a construct clang resolves before this frontend
//! sees it, and the point of each test is that the lowering therefore has
//! nothing new to do: an overload is a distinct mangled name and so a
//! distinct record, a namespace is part of that name, a reference is a
//! pointer, and a template is whatever it is instantiated as.

mod support;

use ::wasm_direct_core::primitive::{BigPrimitive, Primitive};

use ::polytime_frontend_c::{CxxFrontend, Frontend, Options, Program};

use self::support::{Machine, run_cxx};

fn names(source: &str) -> Vec<String> {
    let ir = CxxFrontend::new(Options::default())
        .translate(source.as_bytes())
        .expect("the unit should lower");
    (0..ir.records())
        .map(|ordinal| String::from(ir.record_name(ordinal)))
        .collect()
}

#[test]
fn two_overloads_become_two_records() {
    let source = "
int pick(int value) { return value + 1; }
long pick(long value) { return value + 2; }
";
    let found = names(source);
    assert_eq!(found.len(), 2, "two overloads are two records: {found:?}");
    assert!(
        found.iter().all(|name| name != "pick"),
        "neither record is named by the written spelling: {found:?}"
    );
    assert_eq!(run_cxx(source, "_Z4picki", &[5]), 6);
    assert_eq!(run_cxx(source, "_Z4pickl", &[5]), 7);
}

#[test]
fn a_namespace_is_part_of_the_records_name() {
    let source = "
namespace outer { namespace inner { int probe(int a) { return a * 3; } } }
";
    let found = names(source);
    assert_eq!(found.len(), 1);
    assert!(
        found[0].contains("outer") && found[0].contains("inner"),
        "the mangling carries both namespaces: {found:?}"
    );
    assert_eq!(run_cxx(source, &found[0], &[7]), 21);
}

#[test]
fn a_reference_is_lowered_as_a_pointer() {
    let source = "
int probe(int &cell) { cell = cell * 2; return cell + 1; }
";
    let options = Options::default();
    let base = options.constants_base;
    let ir = CxxFrontend::new(options)
        .translate(source.as_bytes())
        .expect("the unit should lower");
    let record = 0;
    let mut machine = Machine::new(&ir, base);
    let cell = 0x2_0000_usize;
    machine.memory[cell..cell + 4].copy_from_slice(&20_i32.to_le_bytes());
    assert_eq!(machine.enter(record, &[u64::from_usize(cell)]), 41);
    assert_eq!(
        i32::from_le_bytes(
            machine.memory[cell..cell + 4]
                .try_into()
                .expect("four bytes")
        ),
        40
    );
}

#[test]
fn a_member_function_takes_its_object_as_the_first_argument() {
    let source = "
struct Counter {
    int held;
    int bump(int by) { held = held + by; return held; }
};
";
    let options = Options::default();
    let base = options.constants_base;
    let ir = CxxFrontend::new(options)
        .translate(source.as_bytes())
        .expect("the unit should lower");
    assert_eq!(ir.records(), 1);
    let mut machine = Machine::new(&ir, base);
    let object = 0x2_0000_usize;
    machine.memory[object..object + 4].copy_from_slice(&10_i32.to_le_bytes());
    assert_eq!(machine.enter(0, &[u64::from_usize(object), 5]), 15);
    assert_eq!(
        i32::from_le_bytes(
            machine.memory[object..object + 4]
                .try_into()
                .expect("four bytes")
        ),
        15
    );
}

#[test]
fn a_member_function_is_called_through_its_object() {
    let source = "
struct Counter {
    int held;
    int bump(int by) { held = held + by; return held; }
};
int probe(Counter *counter) { return counter->bump(4) + counter->bump(6); }
";
    let options = Options::default();
    let base = options.constants_base;
    let ir = CxxFrontend::new(options)
        .translate(source.as_bytes())
        .expect("the unit should lower");
    let record = ir
        .ordinal("_Z5probeP7Counter")
        .expect("a record for `probe`");
    let mut machine = Machine::new(&ir, base);
    let object = 0x2_0000_usize;
    machine.memory[object..object + 4].copy_from_slice(&0_i32.to_le_bytes());
    assert_eq!(machine.enter(record, &[u64::from_usize(object)]), 4 + 10);
}

#[test]
fn a_template_is_lowered_once_per_instantiation() {
    let source = "
template <typename T> T twice(T value) { return value + value; }
int probe(int a, long b) {
    return (int)(twice<int>(a) + (int)twice<long>(b));
}
";
    let found = names(source);
    assert!(
        found.len() >= 3,
        "the two instantiations and `probe` are three records: {found:?}"
    );
    let record = found
        .iter()
        .position(|name| name.contains("probe"))
        .expect("a record for `probe`");
    let record = u32::try_from_usize(record).expect("the record number fits");
    let options = Options::default();
    let base = options.constants_base;
    let ir = CxxFrontend::new(options)
        .translate(source.as_bytes())
        .expect("the unit should lower");
    let mut machine = Machine::new(&ir, base);
    assert_eq!(machine.enter(record, &[3, 4]), 6 + 8);
}

#[test]
fn bool_and_nullptr_carry_their_own_widths() {
    let source = "
bool probe(const int *cell) { return cell != nullptr; }
";
    assert_eq!(run_cxx(source, "_Z5probePKi", &[0]), 0);
    assert_eq!(run_cxx(source, "_Z5probePKi", &[0x2_0000]), 1);
}

#[test]
fn a_static_cast_is_the_conversion_it_names() {
    let source = "
int probe(unsigned value) { return static_cast<int>(value >> 1); }
";
    assert_eq!(
        run_cxx(source, "_Z5probej", &[u64::from(u32::MAX)]),
        u64::from(u32::MAX >> 1)
    );
}

#[test]
fn a_default_argument_is_supplied_by_clang() {
    let source = "
int add(int a, int b = 10) { return a + b; }
int probe(int a) { return add(a); }
";
    assert_eq!(run_cxx(source, "_Z5probei", &[5]), 15);
}

#[test]
fn a_virtual_member_function_is_refused_by_name() {
    let source = "
struct Base { virtual int pick() { return 1; } };
";
    let outcome =
        CxxFrontend::new(Options::default()).translate(source.as_bytes());
    assert!(
        outcome.is_err(),
        "a virtual dispatch has no PolyASM spelling and must be refused"
    );
}

#[test]
fn a_constexpr_is_folded_before_this_frontend_sees_it() {
    let source = "
constexpr int square(int value) { return value * value; }
int probe(void) { return square(7) + square(3); }
";
    assert_eq!(run_cxx(source, "_Z5probev", &[]), 49 + 9);
}
