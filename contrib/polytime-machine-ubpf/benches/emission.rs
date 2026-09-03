//! Emitting and running userspace BPF, one directive and one step at a time.
//!
//! Every directive here is taken rather than discarded. A machine that
//! refuses one and is measured anyway is timed on the run that is left, and
//! the number reads as a faster machine.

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
            black_box(Emitter::open(&mut machine, 0))
                .expect("a record refused to open");
            for step in 0..DIRECTIVES {
                black_box(Emitter::emit_const(
                    &mut machine,
                    u32::from(Opcode::Xconst64.tag()),
                    1,
                    u128::from(step),
                ))
                .expect("a constant is refused");
            }
            black_box(Emitter::close(&mut machine))
        })
    });
    group.bench_function("one-directive", |bencher| {
        machine.forget();
        Emitter::open(&mut machine, 0).expect("a record refused to open");
        bencher.iter(|| {
            black_box(Emitter::emit_binary(
                &mut machine,
                black_box(u32::from(Opcode::Xadd64.tag())),
                1,
                2,
                3,
            ))
            .expect("an arithmetic directive is refused")
        });
        Emitter::close(&mut machine).expect("a record refused to close");
    });
    group.finish();

    let mut group = criterion.benchmark_group("ubpf-run");
    machine.forget();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_const(
        &mut machine,
        u32::from(Opcode::Xconst64.tag()),
        1,
        u128::from(ROUNDS),
    )
    .expect("the round count is refused");
    Emitter::emit_const(&mut machine, u32::from(Opcode::Xconst64.tag()), 0, 0)
        .expect("the counter is refused");
    Emitter::emit_label(&mut machine, 2).expect("the landing is refused");
    Emitter::emit_binary_constant(
        &mut machine,
        u32::from(Opcode::Xadd64U32.tag()),
        0,
        0,
        1,
    )
    .expect("the increment is refused");
    Emitter::emit_branch(
        &mut machine,
        u32::from(Opcode::BrIfXult64.tag()),
        0,
        1,
        0,
        2,
    )
    .expect("the back edge is refused");
    Emitter::emit_return(&mut machine).expect("the return is refused");
    Emitter::close(&mut machine).expect("a record refused to close");
    group.bench_function("counted-loop", |bencher| {
        bencher.iter(|| black_box(machine.enter(0)))
    });
    group.finish()
}

criterion_group!(benches, emission);
criterion_main!(benches);
