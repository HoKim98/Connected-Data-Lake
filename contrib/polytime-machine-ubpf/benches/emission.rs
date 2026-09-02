//! Emitting and running userspace BPF, one directive and one step at a time.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use polyasm_format::executable::Opcode;
use polytime_machine_ubpf::{
    Emitter, Environment, UbpfMachine, UbpfMachineOptions,
};

/// How wide a register file the machine under test carries.
const REGISTERS: usize = 8;

/// How many instruction slots the arena holds.
const STEPS: usize = 1 << 12;

/// How deep the return stack is.
const DEPTH: usize = 16;

/// How many directives one benchmarked record is directed with.
const DIRECTIVES: u32 = 64;

/// How many times the benchmarked loop body runs.
const ROUNDS: u64 = 1 << 12;

fn emission(criterion: &mut Criterion) {
    let mut linear = vec![0_u8; 1 << 16];
    let mut machine = UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
        &mut linear,
        UbpfMachineOptions::as_the_kernel_would(),
    );

    let mut group = criterion.benchmark_group("ubpf");
    group.bench_function("one-record", |bencher| {
        bencher.iter(|| {
            machine.forget();
            let _ = black_box(Emitter::open(&mut machine, 0));
            for step in 0..DIRECTIVES {
                let _ = black_box(Emitter::emit_const(
                    &mut machine,
                    u32::from(Opcode::Xconst64.tag()),
                    1,
                    u128::from(step),
                ));
            }
            black_box(Emitter::close(&mut machine))
        })
    });
    group.bench_function("one-directive", |bencher| {
        machine.forget();
        let _ = Emitter::open(&mut machine, 0);
        bencher.iter(|| {
            black_box(Emitter::emit_binary(
                &mut machine,
                black_box(u32::from(Opcode::Xadd64.tag())),
                1,
                2,
                3,
            ))
        });
        let _ = Emitter::close(&mut machine);
    });
    group.finish();

    let mut group = criterion.benchmark_group("ubpf-run");
    machine.forget();
    let _ = Emitter::open(&mut machine, 0);
    let _ = Emitter::emit_const(
        &mut machine,
        u32::from(Opcode::Xconst64.tag()),
        1,
        u128::from(ROUNDS),
    );
    let _ = Emitter::emit_const(
        &mut machine,
        u32::from(Opcode::Xconst64.tag()),
        0,
        0,
    );
    let _ = Emitter::emit_label(&mut machine, 2);
    let _ = Emitter::emit_binary_constant(
        &mut machine,
        u32::from(Opcode::Xadd64U32.tag()),
        0,
        0,
        1,
    );
    let _ = Emitter::emit_branch(
        &mut machine,
        u32::from(Opcode::BrIfXult64.tag()),
        0,
        1,
        0,
        2,
    );
    let _ = Emitter::emit_return(&mut machine);
    let _ = Emitter::close(&mut machine);
    group.bench_function("counted-loop", |bencher| {
        bencher.iter(|| black_box(machine.enter(0)))
    });
    group.finish()
}

criterion_group!(benches, emission);
criterion_main!(benches);
