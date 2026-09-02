//! Every body shape, run on the machine this host is.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use polytime_machine_host::{
    Environment, HostMachine, HostMachineOptions, scenario::Program,
};
use wasm_direct_core::primitive::Primitive;

/// How wide a register file the benchmarked machine carries.
const REGISTERS: usize = 8;

/// The byte a copying record's source is filled with.
const FILLER: u8 = 42;

/// How much room an emitted record is given.
const OBJECT_BYTES: usize = 1 << 20;

fn scenarios(criterion: &mut Criterion) {
    let Ok(program) = Program::all() else { return };
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let Ok(mut machine) = HostMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        HostMachineOptions::default(),
    ) else {
        return;
    };
    machine.linear()[..4096].fill(FILLER);

    let mut group = criterion.benchmark_group("host-machine");
    for (record, named) in program.named().iter().enumerate() {
        let record =
            u32::try_from_usize(record).expect("the record numbers fit");
        group.bench_function(named.name, |bencher| {
            bencher.iter(|| black_box(machine.enter(black_box(record))))
        });
    }
    group.finish()
}

criterion_group!(benches, scenarios);
criterion_main!(benches);
