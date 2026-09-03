//! What one directive costs this machine, and what a whole record costs it.
//!
//! A machine that emits is measured on emission and on nothing else: none of
//! these enters a body, because eBPF is run by a kernel and this crate never
//! loads one. Each case is named for the shape of the emission it drives.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use polyasm_format::executable::Opcode;
use polytime_machine_ebpf::{BpfMachine, BpfMachineOptions, Emitter};

/// How wide a guest register file the benchmarked machine carries.
const REGISTERS: usize = 8;

/// How many instruction slots the benchmarked machine holds.
const SLOTS: usize = 4096;

/// How many directives one benchmarked record is directed with.
const DIRECTIVES: u32 = 64;

fn emission(criterion: &mut Criterion) {
    let mut machine = Box::new(BpfMachine::<REGISTERS, SLOTS>::new(
        BpfMachineOptions::literal(),
    ));

    let mut group = criterion.benchmark_group("ebpf-machine");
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
    group.bench_function("one-arithmetic-directive", |bencher| {
        machine.forget();
        Emitter::open(&mut machine, 0).expect("a record refused to open");
        bencher.iter(|| {
            if machine.instructions().len() + 4 >= SLOTS {
                machine.forget();
                Emitter::open(&mut machine, 0)
                    .expect("a record refused to open");
            }
            black_box(Emitter::emit_binary(
                &mut machine,
                black_box(u32::from(Opcode::Xadd64.tag())),
                1,
                1,
                2,
            ))
            .expect("an arithmetic directive is refused")
        });
        Emitter::close(&mut machine).expect("a record refused to close");
    });
    group.bench_function("one-staged-directive", |bencher| {
        machine.forget();
        Emitter::open(&mut machine, 0).expect("a record refused to open");
        bencher.iter(|| {
            if machine.instructions().len() + 4 >= SLOTS {
                machine.forget();
                Emitter::open(&mut machine, 0)
                    .expect("a record refused to open");
            }
            black_box(Emitter::emit_binary(
                &mut machine,
                black_box(u32::from(Opcode::Xsub64.tag())),
                3,
                1,
                2,
            ))
            .expect("a staged directive is refused")
        });
        Emitter::close(&mut machine).expect("a record refused to close");
    });
    group.finish()
}

criterion_group!(benches, emission);
criterion_main!(benches);
