//! Emitting PTX, one directive at a time.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use polyasm_format::executable::Opcode;
use polytime_machine_gpu::{GpuMachine, GpuMachineOptions, Machine};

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
        let _ = machine.open(0);
        bencher.iter(|| {
            black_box(machine.emit_binary(
                black_box(u32::from(Opcode::Xadd64.tag())),
                1,
                2,
                3,
            ))
        });
        let _ = machine.close();
    });
    group.bench_function("one-branch", |bencher| {
        let _ = machine.open(0);
        bencher.iter(|| {
            black_box(machine.emit_branch(
                black_box(u32::from(Opcode::BrIfXult64.tag())),
                1,
                2,
                0,
                0,
            ))
        });
        let _ = machine.close();
    });
    group.bench_function("one-record", |bencher| {
        bencher.iter(|| {
            let _ = black_box(machine.open(0));
            for step in 0..DIRECTIVES {
                let _ = black_box(machine.emit_const(1, u64::from(step)));
            }
            black_box(machine.close())
        })
    });
    group.finish()
}

criterion_group!(benches, emission);
criterion_main!(benches);
