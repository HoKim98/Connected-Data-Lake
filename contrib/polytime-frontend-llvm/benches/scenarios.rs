//! What each body shape costs this frontend to lower.
//!
//! The tests decide whether an optimization happened; this only says how long
//! deciding it takes, one shape at a time, so a change to the pipeline or
//! the selection can be seen in the frontend rather than in a guest.

use ::criterion::{Criterion, criterion_group, criterion_main};
use ::polytime_frontend_llvm::{
    Frontend, LlvmFrontend, options::LlvmFrontendOptions,
};

const IMAGE_BYTES: usize = 4 * 1024 * 1024;

const SCENARIOS: &[(&str, &str)] = &[
    (
        "empty-body",
        include_str!("../tests/fixtures/empty-body.ll"),
    ),
    (
        "copy-one-word",
        include_str!("../tests/fixtures/copy-one-word.ll"),
    ),
    (
        "copy-one-cache-line",
        include_str!("../tests/fixtures/copy-one-cache-line.ll"),
    ),
    (
        "copy-one-page",
        include_str!("../tests/fixtures/copy-one-page.ll"),
    ),
    (
        "copy-one-word-in-loop",
        include_str!("../tests/fixtures/copy-one-word-in-loop.ll"),
    ),
    (
        "allocate-one-word",
        include_str!("../tests/fixtures/allocate-one-word.ll"),
    ),
    (
        "allocate-one-word-in-loop",
        include_str!("../tests/fixtures/allocate-one-word-in-loop.ll"),
    ),
    (
        "pattern-build",
        include_str!("../tests/fixtures/pattern-build.ll"),
    ),
    (
        "pattern-match",
        include_str!("../tests/fixtures/pattern-match.ll"),
    ),
    (
        "pipeline-build",
        include_str!("../tests/fixtures/pipeline-build.ll"),
    ),
    (
        "pipeline-run",
        include_str!("../tests/fixtures/pipeline-run.ll"),
    ),
];

fn scenarios(criterion: &mut Criterion) {
    let frontend = LlvmFrontend::new(LlvmFrontendOptions::default());
    let mut image = vec![0_u8; IMAGE_BYTES];
    let mut group = criterion.benchmark_group("translate");
    for (name, source) in SCENARIOS {
        group.bench_function(*name, |bencher| {
            bencher.iter(|| {
                let _ = frontend.translate(source.as_bytes(), &mut image);
            })
        });
    }
    group.finish();
}

criterion_group!(benches, scenarios);
criterion_main!(benches);
