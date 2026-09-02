//! Emitting Verilog for the demo-guest bodies, one directive at a time.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use polyasm_format::executable::Opcode;
use polytime_machine_host::scenario::Program;
use polytime_machine_verilog::{
    Emitter, VerilogMachine, VerilogMachineOptions,
};

/// How wide a register file the emitted design carries.
const REGISTERS: usize = 8;

/// How much room the emitted design is given.
const OBJECT_BYTES: usize = 1 << 20;

/// How many directives one benchmarked record is directed with.
const DIRECTIVES: u32 = 64;

fn emit(criterion: &mut Criterion) {
    let Ok(program) = Program::all() else { return };
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let Ok(mut design) = VerilogMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        VerilogMachineOptions::default(),
    ) else {
        return;
    };

    let mut group = criterion.benchmark_group("verilog-emit");
    group.bench_function("one-record", |bencher| {
        bencher.iter(|| {
            let _ = black_box(Emitter::open(&mut design, 0));
            for step in 0..DIRECTIVES {
                let _ = black_box(Emitter::emit_const(
                    &mut design,
                    u32::from(Opcode::Xconst64.tag()),
                    1,
                    u128::from(step),
                ));
            }
            black_box(Emitter::close(&mut design))
        })
    });
    group.bench_function("one-directive", |bencher| {
        let _ = Emitter::open(&mut design, 0);
        bencher.iter(|| {
            black_box(Emitter::emit_binary(
                &mut design,
                black_box(u32::from(Opcode::Xadd64.tag())),
                1,
                2,
                3,
            ))
        });
        let _ = Emitter::close(&mut design);
    });
    group.finish()
}

criterion_group!(benches, emit);
criterion_main!(benches);
