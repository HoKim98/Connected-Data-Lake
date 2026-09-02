//! What C's objects mean, checked by running the lowering.

mod support;

use ::wasm_direct_core::primitive::{BigPrimitive, ShortPrimitive};

use ::polytime_frontend_c::{CFrontend, Frontend, Options, Program, Shape};

use self::support::{Machine, run_c};

#[test]
fn a_pointer_reads_and_writes_through_its_pointee() {
    let source = "
int probe(int *cell) { *cell = *cell * 3; return *cell + 1; }
";
    let options = Options::default();
    let base = options.constants_base;
    let ir = CFrontend::new(options)
        .translate(source.as_bytes())
        .expect("the unit should lower");
    let record = ir.ordinal("probe").expect("a record named `probe`");
    let mut machine = Machine::new(&ir, base);
    let cell = 0x2_0000_u64;
    machine.memory[cell.to_usize()..cell.to_usize() + 4]
        .copy_from_slice(&14_i32.to_le_bytes());
    assert_eq!(machine.enter(record, &[cell]), 43);
    assert_eq!(
        i32::from_le_bytes(
            machine.memory[cell.to_usize()..cell.to_usize() + 4]
                .try_into()
                .expect("four bytes")
        ),
        42,
        "the store through the pointer reached memory"
    );
}

#[test]
fn pointer_arithmetic_scales_by_the_pointee() {
    let source = "
int probe(int *base, int count) {
    int total = 0;
    for (int *cursor = base; cursor < base + count; cursor = cursor + 1) {
        total = total + *cursor;
    }
    return total;
}
";
    let options = Options::default();
    let base = options.constants_base;
    let ir = CFrontend::new(options)
        .translate(source.as_bytes())
        .expect("the unit should lower");
    let record = ir.ordinal("probe").expect("a record named `probe`");
    let mut machine = Machine::new(&ir, base);
    let at = 0x2_0000_usize;
    for index in 0..5_i32 {
        let slot = at + index.to_usize() * 4;
        machine.memory[slot..slot + 4]
            .copy_from_slice(&((index + 1) * 10).to_le_bytes());
    }
    assert_eq!(
        machine.enter(record, &[u64::from_usize(at), 5]),
        10 + 20 + 30 + 40 + 50
    );
}

#[test]
fn a_pointer_difference_divides_by_the_pointee() {
    let source = "
long probe(int *base, int *cursor) { return cursor - base; }
";
    let options = Options::default();
    let base = options.constants_base;
    let ir = CFrontend::new(options)
        .translate(source.as_bytes())
        .expect("the unit should lower");
    let record = ir.ordinal("probe").expect("a record named `probe`");
    let mut machine = Machine::new(&ir, base);
    assert_eq!(machine.enter(record, &[0x2_0000, 0x2_0000 + 7 * 4]), 7);
}

#[test]
fn an_array_local_lives_in_the_frame_and_is_addressed_by_index() {
    let source = "
int probe(int count) {
    int cells[8];
    for (int index = 0; index < count; index = index + 1) {
        cells[index] = index * index;
    }
    int total = 0;
    for (int index = 0; index < count; index = index + 1) {
        total = total + cells[index];
    }
    return total;
}
";
    assert_eq!(run_c(source, "probe", &[5]), 0 + 1 + 4 + 9 + 16);
    let ir = CFrontend::new(Options::default())
        .translate(source.as_bytes())
        .expect("the unit should lower");
    let record = ir.ordinal("probe").expect("a record named `probe`");
    let shape = Shape::of(&ir, record);
    assert!(shape.frame >= 32, "eight ints need eight ints of frame");
}

#[test]
fn a_struct_member_is_read_at_the_offset_clang_gives_it() {
    let source = "
struct Pair { int low; long high; };
long probe(struct Pair *pair) {
    pair->low = pair->low + 1;
    return pair->high + pair->low;
}
";
    let options = Options::default();
    let base = options.constants_base;
    let ir = CFrontend::new(options)
        .translate(source.as_bytes())
        .expect("the unit should lower");
    let record = ir.ordinal("probe").expect("a record named `probe`");
    let mut machine = Machine::new(&ir, base);
    let at = 0x2_0000_usize;
    machine.memory[at..at + 4].copy_from_slice(&41_i32.to_le_bytes());
    machine.memory[at + 8..at + 16].copy_from_slice(&1000_i64.to_le_bytes());
    assert_eq!(machine.enter(record, &[u64::from_usize(at)]), 1042);
}

#[test]
fn a_struct_local_is_initialised_from_folded_bytes() {
    let source = "
struct Pair { int low; int high; };
int probe(void) {
    struct Pair pair = { 7, 35 };
    return pair.low + pair.high;
}
";
    assert_eq!(run_c(source, "probe", &[]), 42);
}

#[test]
fn an_array_initialiser_is_folded_and_copied() {
    let source = "
int probe(int index) {
    int table[4] = { 10, 20, 30, 40 };
    return table[index];
}
";
    for index in 0..4_u64 {
        assert_eq!(run_c(source, "probe", &[index]), 10 * (index + 1));
    }
}

#[test]
fn a_global_lives_in_the_programs_constants_and_survives_a_write() {
    let source = "
int counter = 5;
int probe(int by) { counter = counter + by; return counter; }
";
    let options = Options::default();
    let base = options.constants_base;
    let ir = CFrontend::new(options)
        .translate(source.as_bytes())
        .expect("the unit should lower");
    assert!(
        ir.constants().len() >= 4,
        "the global's initialiser is carried in the program's constants"
    );
    let record = ir.ordinal("probe").expect("a record named `probe`");
    let mut machine = Machine::new(&ir, base);
    assert_eq!(machine.enter(record, &[3]), 8);
    assert_eq!(machine.enter(record, &[4]), 12, "the write persisted");
}

#[test]
fn a_string_literal_is_interned_with_its_terminator() {
    let source = "
const char *probe(void) { return \"hi\"; }
";
    let options = Options::default();
    let base = options.constants_base;
    let ir = CFrontend::new(options)
        .translate(source.as_bytes())
        .expect("the unit should lower");
    let record = ir.ordinal("probe").expect("a record named `probe`");
    let mut machine = Machine::new(&ir, base);
    let address = machine.enter(record, &[]).to_usize();
    assert_eq!(&machine.memory[address..address + 3], b"hi\0");
}

#[test]
fn a_char_walk_reads_one_byte_at_a_time() {
    let source = "
int probe(const char *text) {
    int length = 0;
    while (*text != 0) { length = length + 1; text = text + 1; }
    return length;
}
";
    let options = Options::default();
    let base = options.constants_base;
    let ir = CFrontend::new(options)
        .translate(source.as_bytes())
        .expect("the unit should lower");
    let record = ir.ordinal("probe").expect("a record named `probe`");
    let mut machine = Machine::new(&ir, base);
    let at = 0x2_0000_usize;
    machine.memory[at..at + 6].copy_from_slice(b"abcde\0");
    assert_eq!(machine.enter(record, &[u64::from_usize(at)]), 5);
}

#[test]
fn a_record_that_calls_keeps_its_locals_across_the_call() {
    let source = "
int twice(int value) { return value * 2; }
int probe(int a, int b) {
    int held = a + b;
    int first = twice(a);
    int second = twice(b);
    return held + first + second;
}
";
    assert_eq!(run_c(source, "probe", &[3, 4]), 7 + 6 + 8);
}

#[test]
fn a_call_inside_an_expression_spills_what_it_would_lose() {
    let source = "
int twice(int value) { return value * 2; }
int probe(int a, int b) { return twice(a) * 100 + twice(b); }
";
    assert_eq!(run_c(source, "probe", &[3, 4]), 6 * 100 + 8);
}

#[test]
fn a_recursive_record_reaches_itself() {
    let source = "
int fib(int n) { if (n < 2) { return n; } return fib(n - 1) + fib(n - 2); }
";
    assert_eq!(run_c(source, "fib", &[10]), 55);
}

#[test]
fn a_union_shares_the_bytes_of_its_members() {
    let source = "
union Both { int whole; unsigned char parts[4]; };
int probe(int value) {
    union Both both;
    both.whole = value;
    return both.parts[0];
}
";
    assert_eq!(run_c(source, "probe", &[0x1234_5678]), 0x78);
}

#[test]
fn an_enumerator_is_folded_to_its_value() {
    let source = "
enum Colour { Red = 1, Green = 4, Blue = 9 };
int probe(void) { return Red + Green + Blue; }
";
    assert_eq!(run_c(source, "probe", &[]), 14);
}

#[test]
fn sizeof_is_read_from_clangs_own_layout() {
    let source = "
struct Padded { char tag; long payload; };
int probe(void) { return (int)(sizeof(struct Padded) * 100 + sizeof(int)); }
";
    assert_eq!(run_c(source, "probe", &[]), 16 * 100 + 4);
}
