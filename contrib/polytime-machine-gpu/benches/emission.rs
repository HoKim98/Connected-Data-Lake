//! Emitting PTX, one directive at a time.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use polyasm_format::executable::Opcode;
use polytime_machine_gpu::{Emitter, GpuMachine, GpuMachineOptions};

/// How wide a register file the emitted body carries.
const REGISTERS: usize = 16;

/// How many records the table holds.
const RECORDS: usize = 8;

/// How much room the emitted image is given.
const OBJECT_BYTES: usize = 1 << 22;

/// How many directives one benchmarked record is directed with.
const DIRECTIVES: u32 = 64;

fn emission(criterion: &mut Criterion) {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let Ok(mut machine) = GpuMachine::<REGISTERS, RECORDS>::new(
        &mut object,
        GpuMachineOptions::default(),
    ) else {
        return;
    };

    let mut group = criterion.benchmark_group("gpu-emit");
    group.bench_function("one-directive", |bencher| {
        Emitter::open(&mut machine, 0)
            .expect("the record the loop below emits into is opened");
        bencher.iter(|| {
            black_box(Emitter::emit_binary(
                &mut machine,
                black_box(u32::from(Opcode::Xadd64.tag())),
                1,
                2,
                3,
            ))
        });
        Emitter::close(&mut machine)
            .expect("the record the loop above emitted into is closed");
    });
    group.bench_function("one-branch", |bencher| {
        Emitter::open(&mut machine, 0)
            .expect("the record the loop below emits into is opened");
        bencher.iter(|| {
            black_box(Emitter::emit_branch(
                &mut machine,
                black_box(u32::from(Opcode::BrIfXult64.tag())),
                1,
                2,
                0,
                0,
            ))
        });
        Emitter::close(&mut machine)
            .expect("the record the loop above emitted into is closed");
    });
    group.bench_function("one-record", |bencher| {
        bencher.iter(|| {
            let _measured = black_box(Emitter::open(&mut machine, 0));
            for step in 0..DIRECTIVES {
                let _measured = black_box(Emitter::emit_const(
                    &mut machine,
                    u32::from(Opcode::Xconst64.tag()),
                    1,
                    u128::from(step),
                ));
            }
            black_box(Emitter::close(&mut machine))
        })
    });
    group.finish()
}

criterion_group!(benches, emission);
criterion_main!(benches);
