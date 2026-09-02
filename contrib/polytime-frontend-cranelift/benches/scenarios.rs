//! How long it takes to translate each guest body.
//!
//! A benchmark times; a test asserts. The properties this frontend claims are
//! asserted in `tests/emission.rs` against the emitted opcodes, so nothing here
//! decides whether an optimization happened. It only reports what the whole
//! pipeline costs per scenario, and what each stage of it costs.

use ::criterion::{Criterion, criterion_group, criterion_main};
use ::polytime_frontend_cranelift::{
    CraneliftFrontend, Frontend, Options, Shape, shape, source,
};

use self::fixtures::SCENARIOS;

/// The source units this benchmark times, read from where they live.
///
/// A frontend ships a translator and not a table of bodies to translate, so
/// the fixtures are the emission suite's and this includes that file rather
/// than keeping a second copy that would drift from it.
#[path = "../tests/fixtures.rs"]
mod fixtures;

const SHAPE_CAPACITY: usize = 8;

fn reading(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("read");
    for scenario in &SCENARIOS {
        group.bench_function(scenario.name, |bencher| {
            bencher.iter(|| {
                source::read(::std::hint::black_box(scenario.source.as_bytes()))
                    .expect("the reader refused a scenario")
            })
        });
    }
    group.finish()
}

fn compiling(criterion: &mut Criterion) {
    let frontend = CraneliftFrontend::<32>::new(Options::default());
    let mut group = criterion.benchmark_group("compile");
    for scenario in &SCENARIOS {
        group.bench_function(scenario.name, |bencher| {
            bencher.iter(|| {
                frontend
                    .compile(::std::hint::black_box(scenario.source.as_bytes()))
                    .expect("the frontend refused a scenario")
            })
        });
    }
    group.finish()
}

fn translating(criterion: &mut Criterion) {
    let frontend = CraneliftFrontend::<32>::new(Options::default());
    let mut group = criterion.benchmark_group("translate");
    for scenario in &SCENARIOS {
        group.bench_function(scenario.name, |bencher| {
            bencher.iter(|| {
                frontend
                    .translate(::std::hint::black_box(
                        scenario.source.as_bytes(),
                    ))
                    .expect("the frontend refused a scenario")
            })
        });
    }
    group.finish()
}

fn reading_shapes(criterion: &mut Criterion) {
    let frontend = CraneliftFrontend::<32>::new(Options::default());
    let mut group = criterion.benchmark_group("shape");
    for scenario in &SCENARIOS {
        let image = frontend
            .compile(scenario.source.as_bytes())
            .expect("the frontend refused a scenario");
        group.bench_function(scenario.name, |bencher| {
            let mut shapes = [Shape::default(); SHAPE_CAPACITY];
            bencher.iter(|| {
                shape::read(::std::hint::black_box(&image), &mut shapes)
                    .expect("a record had no shape")
            })
        });
    }
    group.finish()
}

criterion_group!(scenarios, reading, compiling, translating, reading_shapes);
criterion_main!(scenarios);
