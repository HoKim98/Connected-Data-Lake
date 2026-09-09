//! Emitting Verilog, one directive at a time.

use std::hint::black_box;

use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use polyasm_format::{
    bank::IntegerFile,
    operands,
    register::{Banked, Register},
};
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
const ONE_EMPTY_BODY: &[::polytime_machine_verilog::machine::Body] =
    &[::polytime_machine_verilog::machine::Body {
        offset: 0,
        length: 0,
        code_size: 0,
    }];

/// Names an integer register operand without erasing its bank.
fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

fn emit(criterion: &mut Criterion) {
    let options = VerilogMachineOptions::default();

    let mut group = criterion.benchmark_group("verilog-emit");
    group.bench_function("one-record", |bencher| {
        bencher.iter_batched_ref(
            || {
                (
                    vec![0_u8; LINEAR_BYTES],
                    vec![0_u8; OBJECT_BYTES],
                    Some(options.clone()),
                )
            },
            |(linear, object, options)| {
                let mut design = VerilogMachine::<REGISTERS>::new(
                    ::polytime_machine_verilog::machine::Creating {
                        code: &[],
                        bodies: ONE_EMPTY_BODY,
                        linear: linear,
                        object: object,
                        options: options
                            .take()
                            .expect("the benchmark options are present"),
                    },
                )
                .expect("the benchmark design is valid");
                black_box(Emitter::open(&mut design, 0))
                    .expect("the record opens");
                for step in 0..DIRECTIVES {
                    black_box(Emitter::emit(
                        &mut design,
                        &operands::OpCode::Xconst64(operands::Xconst64 {
                            into: integer(Register::R1),
                            immediate: i64::from(step),
                        }),
                    ))
                    .expect("the directive emits");
                }
                black_box(Emitter::close(&mut design))
                    .expect("the record closes")
            },
            BatchSize::SmallInput,
        )
    });
    group.bench_function("one-directive", |bencher| {
        bencher.iter_batched_ref(
            || {
                (
                    vec![0_u8; LINEAR_BYTES],
                    vec![0_u8; OBJECT_BYTES],
                    Some(options.clone()),
                )
            },
            |(linear, object, options)| {
                let mut design = VerilogMachine::<REGISTERS>::new(
                    ::polytime_machine_verilog::machine::Creating {
                        code: &[],
                        bodies: ONE_EMPTY_BODY,
                        linear: linear,
                        object: object,
                        options: options
                            .take()
                            .expect("the benchmark options are present"),
                    },
                )
                .expect("the benchmark design is valid");
                Emitter::open(&mut design, 0).expect("the record opens");
                black_box(Emitter::emit(
                    &mut design,
                    black_box(&operands::OpCode::Xadd64(operands::Xadd64 {
                        into: integer(Register::R1),
                        lhs: integer(Register::R2),
                        rhs: integer(Register::R3),
                    })),
                ))
                .expect("the directive emits");
                Emitter::close(&mut design).expect("the record closes")
            },
            BatchSize::SmallInput,
        )
    });
    group.bench_function("one-atomic-directive", |bencher| {
        bencher.iter_batched_ref(
            || {
                (
                    vec![0_u8; LINEAR_BYTES],
                    vec![0_u8; OBJECT_BYTES],
                    Some(options.clone()),
                )
            },
            |(linear, object, options)| {
                let mut design = VerilogMachine::<REGISTERS>::new(
                    ::polytime_machine_verilog::machine::Creating {
                        code: &[],
                        bodies: ONE_EMPTY_BODY,
                        linear: linear,
                        object: object,
                        options: options
                            .take()
                            .expect("the benchmark options are present"),
                    },
                )
                .expect("the benchmark design is valid");
                Emitter::open(&mut design, 0).expect("the record opens");
                black_box(Emitter::emit(
                    &mut design,
                    black_box(&operands::OpCode::AtomicAddI64Little(
                        operands::AtomicAddI64Little {
                            into: integer(Register::R1),
                            base: integer(Register::R2),
                            displacement: 0,
                            operand: integer(Register::R3),
                        },
                    )),
                ))
                .expect("the atomic directive emits");
                Emitter::close(&mut design).expect("the record closes")
            },
            BatchSize::SmallInput,
        )
    });
    group.finish()
}

criterion_group!(benches, emit);
criterion_main!(benches);
