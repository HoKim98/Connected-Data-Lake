//! How long one unit takes to become a program, by the shape it exercises.
//!
//! The fixtures are named for what they make the lowering do (a straight line
//! of arithmetic, a counted loop, a dense dispatch, a body that calls, a body
//! that addresses memory), and never for a scenario or a harness. Each is
//! measured twice: the whole translation, which is dominated by clang's parse,
//! and the lowering alone over a parsed unit, which is the part this
//! crate owns.

use ::criterion::{Criterion, criterion_group, criterion_main};
use ::polyasm_format::ir::Site;
use ::polytime_frontend_c::{
    CFrontend, Frontend, Language, Options, Program, clang::Unit,
    lower::Lowering,
};

/// A body of scalar arithmetic and nothing else.
const STRAIGHT: &str = "
int probe(int a, int b, int c, int d) {
    int first = a * b + c;
    int second = first - d * 3;
    int third = (first ^ second) & 0xff;
    return first + second + third;
}
";

/// A counted loop over a register-resident accumulator.
const COUNTED: &str = "
int probe(int count) {
    int total = 0;
    for (int index = 0; index < count; index = index + 1) {
        total = total + index * index;
    }
    return total;
}
";

/// A dense dispatch, which is what builds a jump table.
const DISPATCH: &str = "
int probe(int value) {
    switch (value) {
        case 0: return 10;
        case 1: return 11;
        case 2: return 12;
        case 3: return 13;
        case 4: return 14;
        case 5: return 15;
        case 6: return 16;
        case 7: return 17;
        default: return 0;
    }
}
";

/// A body that reaches other records, which is what forces a frame.
const CALLING: &str = "
int one(int a) { return a + 1; }
int two(int a) { return one(a) * 2; }
int probe(int a, int b) { return two(a) + one(b) + two(b); }
";

/// A body that addresses memory through a pointer and an array.
const ADDRESSING: &str = "
struct Pair { int low; long high; };
long probe(struct Pair *pairs, int count) {
    long total = 0;
    int cells[4] = { 1, 2, 3, 4 };
    for (int index = 0; index < count; index = index + 1) {
        total = total + pairs[index].high + pairs[index].low;
        total = total + cells[index & 3];
    }
    return total;
}
";

/// Every fixture, by the shape it exercises.
const FIXTURES: [(&str, &str); 5] = [
    ("straight", STRAIGHT),
    ("counted", COUNTED),
    ("dispatch", DISPATCH),
    ("calling", CALLING),
    ("addressing", ADDRESSING),
];

fn translation(criterion: &mut Criterion) {
    let frontend = CFrontend::new(Options::default());
    let mut group = criterion.benchmark_group("translate");
    for (name, source) in FIXTURES {
        let bytes = source.as_bytes();
        assert!(
            frontend.translate(bytes).is_ok(),
            "{name} should lower before it is measured"
        );
        group.bench_function(name, |bencher| {
            bencher.iter(|| {
                let program =
                    frontend.translate(bytes).expect("the unit lowers");
                ::std::hint::black_box(program.records())
            });
        });
    }
    group.finish();
}

fn lowering(criterion: &mut Criterion) {
    let options = Options::default();
    let arguments = options.clang_arguments(Language::C);
    let mut group = criterion.benchmark_group("lower");
    for (name, source) in FIXTURES {
        let bytes = source.as_bytes();
        group.bench_function(name, |bencher| {
            bencher.iter(|| {
                let unit =
                    Unit::parse(&options.libclang, "unit.c", bytes, &arguments)
                        .expect("the unit parses");
                let program = Lowering::new(&unit, &options, bytes)
                    .run(Language::C)
                    .expect("the unit lowers");
                ::std::hint::black_box(program.records())
            });
        });
    }
    group.finish();
}

fn steps(criterion: &mut Criterion) {
    let frontend = CFrontend::new(Options::default());
    let mut group = criterion.benchmark_group("walk");
    for (name, source) in FIXTURES {
        let program = frontend
            .translate(source.as_bytes())
            .expect("the unit lowers");
        group.bench_function(name, |bencher| {
            bencher.iter(|| {
                let mut carried = 0_u64;
                for record in 0..program.records() {
                    for index in 0..program.length(record) {
                        if let Some(opcode) = program.at(Site { record, index })
                        {
                            carried += u64::from(opcode.opcode().tag());
                        }
                    }
                }
                ::std::hint::black_box(carried)
            });
        });
    }
    group.finish();
}

criterion_group!(shapes, translation, lowering, steps);
criterion_main!(shapes);
