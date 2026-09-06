//! Emitting PTX, one directive at a time.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use polyasm_format::{
    bank::IntegerFile,
    operands::carried,
    register::{Banked, Register},
};
use polytime_machine_dpu::{DpuMachine, DpuMachineOptions, Emitter};

/// How wide a register file the emitted body carries.
const REGISTERS: usize = 16;

/// How many records the table holds.
const RECORDS: usize = 8;

/// How much room the emitted image is given.
const OBJECT_BYTES: usize = 1 << 22;

/// How many directives one benchmarked record is directed with.
const DIRECTIVES: u32 = 64;

#[inline]
const fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

fn emission(criterion: &mut Criterion) {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let Ok(mut machine) = DpuMachine::<REGISTERS, RECORDS>::new(
        &mut object,
        DpuMachineOptions::default(),
    ) else {
        return;
    };

    let mut group = criterion.benchmark_group("dpu-emit");
    group.bench_function("one-directive", |bencher| {
        Emitter::open(&mut machine, 0)
            .expect("the record the loop below emits into is opened");
        bencher.iter(|| {
            black_box(Emitter::emit_Xadd64(
                &mut machine,
                black_box(&carried::Xadd64 {
                    into: integer(Register::R1),
                    lhs: integer(Register::R2),
                    rhs: integer(Register::R3),
                }),
            ))
        });
        Emitter::close(&mut machine)
            .expect("the record the loop above emitted into is closed");
    });
    group.bench_function("one-branch", |bencher| {
        Emitter::open(&mut machine, 0)
            .expect("the record the loop below emits into is opened");
        bencher.iter(|| {
            black_box(Emitter::emit_BrIfXult64(
                &mut machine,
                black_box(&carried::BrIfXult64 {
                    lhs: integer(Register::R1),
                    rhs: integer(Register::R2),
                    target: 0,
                }),
            ))
        });
        Emitter::close(&mut machine)
            .expect("the record the loop above emitted into is closed");
    });
    group.bench_function("one-record", |bencher| {
        bencher.iter(|| {
            let _measured = black_box(Emitter::open(&mut machine, 0));
            for step in 0..DIRECTIVES {
                let _measured = black_box(Emitter::emit_Xconst64(
                    &mut machine,
                    &carried::Xconst64 {
                        into: integer(Register::R1),
                        immediate: i64::from(step),
                    },
                ));
            }
            black_box(Emitter::close(&mut machine))
        })
    });
    group.finish()
}

criterion_group!(benches, emission);
criterion_main!(benches);
