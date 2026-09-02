//! Emitting Verilog, one directive at a time.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use polyasm_format::executable::Opcode;
use polytime_machine_verilog::{
    Emitter, VerilogMachine, VerilogMachineOptions,
};

/// How wide a register file the emitted design carries.
const REGISTERS: usize = 8;

/// How much room the emitted design is given.
const OBJECT_BYTES: usize = 1 << 20;

/// How much linear memory the design is built over.
const LINEAR_BYTES: usize = 1 << 16;

/// How many directives one benchmarked record is directed with.
const DIRECTIVES: u32 = 64;

/// The bodies the design under measurement is built over.
///
/// One record whose window is empty, because this benchmark emits rather than
/// runs: the module is opened for record zero and nothing here reads its
/// instruction image.
const ONE_EMPTY_BODY: &[[u32; 3]] = &[[0, 0, 0]];

fn emit(criterion: &mut Criterion) {
    let mut linear = vec![0_u8; LINEAR_BYTES];
    let mut object = vec![0_u8; OBJECT_BYTES];
    let Ok(mut design) = VerilogMachine::<REGISTERS>::new(
        &[],
        ONE_EMPTY_BODY,
        &mut linear,
        &mut object,
        VerilogMachineOptions::default(),
    ) else {
        return;
    };

    let mut group = criterion.benchmark_group("verilog-emit");
    group.bench_function("one-record", |bencher| {
        bencher.iter(|| {
            black_box(Emitter::open(&mut design, 0)).ok();
            for step in 0..DIRECTIVES {
                black_box(Emitter::emit_const(
                    &mut design,
                    u32::from(Opcode::Xconst64.tag()),
                    1,
                    u128::from(step),
                ))
                .ok();
            }
            black_box(Emitter::close(&mut design))
        })
    });
    group.bench_function("one-directive", |bencher| {
        Emitter::open(&mut design, 0).ok();
        bencher.iter(|| {
            black_box(Emitter::emit_binary(
                &mut design,
                black_box(u32::from(Opcode::Xadd64.tag())),
                1,
                2,
                3,
            ))
        });
        Emitter::close(&mut design).ok();
    });
    group.finish()
}

criterion_group!(benches, emit);
criterion_main!(benches);
