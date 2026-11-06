use ::polytime_backend_interpret::InterpretBackend;
use ::polytime_core::{
    Result,
    backend::{Backend, Compile},
    ir::{
        Access, Binary, Bytes, Compare, Convert, Instruction, Label, Program,
        Record, Register, Type, Unary, Value,
    },
    machine::Machine,
    plugin::Guard,
};
use ::polytime_machine_polyasm::PolyasmMachine;
use ::polytime_plugin_admission::AdmissionPlugin;
use ::polytime_plugin_cost::CostPlugin;
use ::std::{collections::BTreeSet, f64::consts::E};
use ::wasm_direct_core::error::ErrorKind;

#[test]
fn test_backend_name() {
    assert_eq!(InterpretBackend.name(), "interpret");
}

#[test]
fn test_backend_load() {
    // A program of zero entries steps zero records, the record holding `Trap`
    // among them.
    let program = Program {
        entry: None,
        ..self::program(vec![self::record(Vec::new(), vec![Instruction::Trap])])
    };
    assert_eq!(self::run(&program, &(), &mut []).unwrap(), None);
    let empty = Program::default();
    assert_eq!(self::run(&empty, &(), &mut []).unwrap(), None);
}

#[test]
fn test_backend_integers() {
    let [x, y, k, sum, quotient, rest, shifted, rotated, zeros, byte] =
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9].map(|index| self::at(index, Type::I32));
    let [extended, below, less, low] =
        [10, 11, 12, 13].map(|index| self::at(index, Type::I32));
    let [ones, twice, wide] =
        [14, 15, 16].map(|index| self::at(index, Type::I64));
    let values = self::alone(vec![
        self::constant(x, Value::I32(0xffff_fff0)),
        self::constant(y, Value::I32(3)),
        self::constant(k, Value::I32(31)),
        self::binary(Binary::Add, sum, x, y),
        self::binary(Binary::DivS, quotient, x, y),
        self::binary(Binary::RemS, rest, x, y),
        self::binary(Binary::ShrS, shifted, x, y),
        self::binary(Binary::Rotl, rotated, y, k),
        self::unary(Unary::Clz, zeros, y),
        self::constant(byte, Value::I32(0x80)),
        self::unary(Unary::Extend8S, extended, byte),
        self::compare(Compare::LtU, below, y, x),
        self::compare(Compare::LtS, less, y, x),
        self::constant(ones, Value::I64(u64::MAX)),
        self::binary(Binary::Add, twice, ones, ones),
        self::convert(Convert::Wrap, low, twice),
        self::convert(Convert::ExtendS, wide, x),
        Instruction::Return(vec![
            sum, quotient, rest, shifted, rotated, zeros, extended, below,
            less, twice, low, wide,
        ]),
    ]);
    let expected = [
        Value::I32(0xffff_fff3),
        Value::I32(0xffff_fffb),
        Value::I32(0xffff_ffff),
        Value::I32(0xffff_fffe),
        Value::I32(0x8000_0001),
        Value::I32(30),
        Value::I32(0xffff_ff80),
        Value::I32(1),
        Value::I32(0),
        Value::I64(0xffff_ffff_ffff_fffe),
        Value::I32(0xffff_fffe),
        Value::I64(0xffff_ffff_ffff_fff0),
    ];
    assert_eq!(values.unwrap(), Some(expected.to_vec()));
}

#[test]
fn test_backend_floats() {
    let [two, root, ties, nearest, negative, zero, least, nan, most] =
        [0, 1, 2, 3, 4, 5, 6, 7, 8].map(|index| self::at(index, Type::F64));
    let [big, third] = [9, 10].map(|index| self::at(index, Type::F64));
    let [tenth, fifth, sum, demoted, rounded] =
        [11, 12, 13, 14, 15].map(|index| self::at(index, Type::F32));
    let [saturated, clamped, unequal, equal] =
        [16, 17, 18, 19].map(|index| self::at(index, Type::I32));
    let (ones, promoted) = (self::at(20, Type::I64), self::at(21, Type::F64));
    let wide = |x: f64| Value::F64(x.to_bits());
    let narrow = |x: f32| Value::F32(x.to_bits());
    let values = self::alone(vec![
        self::constant(two, wide(2.0)),
        self::unary(Unary::Sqrt, root, two),
        self::constant(ties, wide(2.5)),
        self::unary(Unary::Nearest, nearest, ties),
        self::constant(negative, wide(-0.0)),
        self::constant(zero, wide(0.0)),
        self::binary(Binary::Min, least, zero, negative),
        self::constant(nan, wide(f64::NAN)),
        self::binary(Binary::Max, most, two, nan),
        self::constant(big, wide(1e10)),
        self::constant(third, wide(1.0 / 3.0)),
        self::constant(tenth, narrow(0.1)),
        self::constant(fifth, narrow(0.2)),
        self::binary(Binary::Add, sum, tenth, fifth),
        self::convert(Convert::Demote, demoted, third),
        self::convert(Convert::TruncSatS, saturated, nan),
        self::convert(Convert::TruncSatS, clamped, big),
        self::compare(Compare::Ne, unequal, nan, nan),
        self::compare(Compare::Eq, equal, negative, zero),
        self::constant(ones, Value::I64(u64::MAX)),
        self::convert(Convert::FloatU, rounded, ones),
        self::convert(Convert::Promote, promoted, tenth),
        Instruction::Return(vec![
            root, nearest, least, sum, demoted, saturated, clamped, unequal,
            equal, rounded, promoted, most,
        ]),
    ]);
    let values = values.unwrap().unwrap();
    let expected = [
        wide(2.0_f64.sqrt()),
        wide(2.0),
        wide(-0.0),
        narrow(0.1 + 0.2),
        narrow(1.0 / 3.0),
        Value::I32(0),
        Value::I32(0x7fff_ffff),
        Value::I32(1),
        Value::I32(1),
        narrow(18_446_744_073_709_551_616.0),
        wide(f64::from(0.1_f32)),
    ];
    assert_eq!(values[..11], expected);
    let nan = |bits| f64::from_bits(bits).is_nan();
    assert!(matches!(values[11], Value::F64(bits) if nan(bits)));
}

#[test]
fn test_backend_exp() {
    // `Exp` steps through the base instructions of its default body.
    let [one, e] = [0, 1].map(|index| self::at(index, Type::F64));
    let [zero, unit] = [2, 3].map(|index| self::at(index, Type::F32));
    let values = self::alone(vec![
        self::constant(one, Value::F64(1.0_f64.to_bits())),
        Instruction::Exp { to: e, from: one },
        self::constant(zero, Value::F32(0.0_f32.to_bits())),
        Instruction::Exp {
            to: unit,
            from: zero,
        },
        Instruction::Return(vec![e, unit]),
    ]);
    let values = values.unwrap().unwrap();
    let near = |bits| (f64::from_bits(bits) - E).abs() < 4.0 * f64::EPSILON;
    assert!(matches!(values[0], Value::F64(bits) if near(bits)));
    assert_eq!(values[1], Value::F32(1.0_f32.to_bits()));
}

#[test]
fn test_backend_control() {
    // The entry sums 10 down to 1 in a loop, switches on 1, and calls the
    // square record directly and through its ordinal.
    let [sum, count, one, done, picked, square, callee, other, chosen] =
        [0, 1, 2, 3, 4, 5, 6, 7, 8].map(|index| self::at(index, Type::I32));
    let [top, end, first, second, fallback, join] =
        [0, 1, 2, 3, 4, 5].map(Label);
    let entry = vec![
        self::constant(sum, Value::I32(0)),
        self::constant(count, Value::I32(10)),
        self::constant(one, Value::I32(1)),
        Instruction::Label(top),
        self::unary(Unary::Eqz, done, count),
        Instruction::Branch {
            condition: done,
            to: end,
        },
        self::binary(Binary::Add, sum, sum, count),
        self::binary(Binary::Sub, count, count, one),
        Instruction::Jump(top),
        Instruction::Label(end),
        Instruction::Switch {
            index: one,
            targets: vec![first, second],
            default: fallback,
        },
        Instruction::Label(first),
        self::constant(picked, Value::I32(20)),
        Instruction::Jump(join),
        Instruction::Label(second),
        self::constant(picked, Value::I32(30)),
        Instruction::Jump(join),
        Instruction::Label(fallback),
        self::constant(picked, Value::I32(40)),
        Instruction::Label(join),
        Instruction::Call {
            record: 1,
            arguments: vec![sum],
            results: vec![square],
        },
        self::constant(callee, Value::I32(1)),
        Instruction::CallIndirect {
            callee,
            arguments: vec![picked],
            results: vec![other],
        },
        Instruction::Select {
            to: chosen,
            condition: one,
            then: square,
            otherwise: other,
        },
        Instruction::Return(vec![sum, picked, square, other, chosen]),
    ];
    let [x, y] = [0, 1].map(|index| self::at(index, Type::I32));
    let squared = vec![
        self::binary(Binary::Mul, y, x, x),
        Instruction::Return(vec![y]),
    ];
    let program = self::program(vec![
        self::record(Vec::new(), entry),
        self::record(vec![x], squared),
    ]);
    let values = [55, 30, 3025, 900, 3025].map(Value::I32).to_vec();
    let answered = self::run(&program, &(), &mut []).unwrap();
    assert_eq!(answered, Some(values));
}

#[test]
fn test_backend_traps() {
    // Each trap of the guest stops the run with `Interrupted`, on zero
    // machines and on the unit machine alike.
    let [a, b, c] = [0, 1, 2].map(|index| self::at(index, Type::I32));
    let nan = self::at(3, Type::F64);
    let access = Access {
        address: a,
        offset: 0,
        bytes: Bytes::Four,
        atomic: false,
    };
    let bodies = [
        vec![Instruction::Trap],
        vec![
            self::constant(a, Value::I32(1)),
            self::constant(b, Value::I32(0)),
            self::binary(Binary::DivU, c, a, b),
        ],
        vec![
            self::constant(a, Value::I32(0x8000_0000)),
            self::constant(b, Value::I32(u32::MAX)),
            self::binary(Binary::DivS, c, a, b),
        ],
        vec![
            self::constant(nan, Value::F64(f64::NAN.to_bits())),
            self::convert(Convert::TruncS, a, nan),
        ],
        vec![
            self::constant(a, Value::I32(0)),
            Instruction::Load {
                to: b,
                access,
                signed: false,
            },
        ],
        vec![
            self::constant(b, Value::I32(1)),
            Instruction::MemoryFill {
                to: a,
                value: a,
                length: b,
            },
        ],
    ];
    for body in bodies {
        let program = self::program(vec![self::record(Vec::new(), body)]);
        let stop = self::run(&program, &(), &mut []).unwrap_err();
        assert_eq!(*stop.kind(), ErrorKind::Interrupted);
        let mut machines: [&mut dyn Machine; 1] = [&mut ()];
        let stop = self::run(&program, &(), &mut machines).unwrap_err();
        assert_eq!(*stop.kind(), ErrorKind::Interrupted);
    }
}

#[test]
fn test_backend_memory() {
    // The unit environment spans zero pages and keeps its size, and the
    // complex instructions over zero elements reach zero bytes.
    let [size, pages, grown, address, length, start] =
        [0, 1, 2, 3, 4, 5].map(|index| self::at(index, Type::I32));
    let values = self::alone(vec![
        Instruction::MemorySize { to: size },
        self::constant(pages, Value::I32(1)),
        Instruction::MemoryGrow { to: grown, pages },
        self::constant(address, Value::I32(0)),
        self::constant(length, Value::I32(0)),
        Instruction::MemoryCopy {
            to: address,
            from: address,
            length,
        },
        Instruction::MemoryFill {
            to: address,
            value: address,
            length,
        },
        self::constant(start, Value::I32(7)),
        Instruction::Reduce {
            op: Binary::Add,
            to: start,
            from: address,
            count: length,
        },
        Instruction::Return(vec![size, grown, start]),
    ]);
    let expected = [0, u32::MAX, 7].map(Value::I32).to_vec();
    assert_eq!(values.unwrap(), Some(expected));
}

#[test]
fn test_backend_guard() {
    // The guard hears the questions of each record the run enters, so a
    // stop of a record the run leaves alone keeps the run going.
    let call = Instruction::Call {
        record: 1,
        arguments: Vec::new(),
        results: Vec::new(),
    };
    let alone = vec![Instruction::Return(Vec::new())];
    let records = |entry: Vec<Instruction>| {
        self::program(vec![
            self::record(Vec::new(), entry),
            self::record(Vec::new(), alone.clone()),
        ])
    };
    let others = AdmissionPlugin::from(BTreeSet::from([1]));
    let program = records(alone.clone());
    let answered = self::run(&program, &others, &mut []).unwrap();
    assert_eq!(answered, Some(Vec::new()));
    let program = records(vec![call, Instruction::Return(Vec::new())]);
    let stop = self::run(&program, &((), others), &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::PermissionDenied);
    // A budget stops a record that calls itself at the depth past its cost.
    let again = Instruction::Call {
        record: 0,
        arguments: Vec::new(),
        results: Vec::new(),
    };
    let program = self::program(vec![self::record(Vec::new(), vec![again])]);
    let budget = CostPlugin::from(Some(64));
    let stop = self::run(&program, &budget, &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::PermissionDenied);
}

#[test]
fn test_backend_stops() {
    let [a, b] = [0, 1].map(|index| self::at(index, Type::I32));
    let program = Program {
        entry: Some(1),
        ..self::program(vec![self::record(Vec::new(), Vec::new())])
    };
    let stop = self::run(&program, &(), &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
    // The unit environment holds zero globals and serves zero imports.
    let global = vec![Instruction::GlobalGet { to: a, global: 0 }];
    let jump = vec![Instruction::Jump(Label(7))];
    let negated = vec![self::unary(Unary::Neg, b, a)];
    for body in [global, jump, negated] {
        let stop = self::alone(body).unwrap_err();
        assert_eq!(*stop.kind(), ErrorKind::InvalidData);
    }
    let host = Instruction::Host {
        import: 0,
        arguments: vec![a],
        results: vec![b],
    };
    let stop = self::alone(vec![host]).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Unsupported);
}

#[test]
fn test_backend_machines() {
    // The unit placement puts the entry on the first machine, whose
    // environment the run steps on, and the machine writes zero rows.
    let [a, b] = [0, 1].map(|index| self::at(index, Type::I32));
    let body = vec![
        self::constant(a, Value::I32(6)),
        self::binary(Binary::Mul, b, a, a),
        Instruction::Return(vec![b]),
    ];
    let program = self::program(vec![self::record(Vec::new(), body)]);
    let mut machine = PolyasmMachine::default();
    let mut machines: [&mut dyn Machine; 2] = [&mut machine, &mut ()];
    let answered = self::run(&program, &(), &mut machines).unwrap();
    assert_eq!(answered, Some(vec![Value::I32(36)]));
    assert_eq!(machine, PolyasmMachine::default());
}

/// Answers the register of `index` holding `ty`.
const fn at(index: u32, ty: Type) -> Register {
    Register { index, ty }
}

/// Answers `Binary`.
const fn binary(
    op: Binary,
    to: Register,
    a: Register,
    b: Register,
) -> Instruction {
    Instruction::Binary { op, to, a, b }
}

/// Answers `Compare`.
const fn compare(
    op: Compare,
    to: Register,
    a: Register,
    b: Register,
) -> Instruction {
    Instruction::Compare { op, to, a, b }
}

/// Answers `Const`.
const fn constant(to: Register, value: Value) -> Instruction {
    Instruction::Const { to, value }
}

/// Answers `Convert`.
const fn convert(op: Convert, to: Register, from: Register) -> Instruction {
    Instruction::Convert { op, to, from }
}

/// Answers `Unary`.
const fn unary(op: Unary, to: Register, from: Register) -> Instruction {
    Instruction::Unary { op, to, from }
}

/// Steps the program of the one record `body` on zero machines under the
/// unit guard.
fn alone(body: Vec<Instruction>) -> Result<Option<Vec<Value>>> {
    let program = self::program(vec![self::record(Vec::new(), body)]);
    self::run(&program, &(), &mut [])
}

/// Answers a program entering the first of `records`.
fn program(records: Vec<Record>) -> Program {
    Program {
        entry: Some(0),
        records,
        ..Program::default()
    }
}

/// Answers a record of `body` over `parameters`.
fn record(parameters: Vec<Register>, body: Vec<Instruction>) -> Record {
    Record {
        name: "record".into(),
        parameters,
        results: Vec::new(),
        body,
    }
}

/// Steps `program` on `machines` under `guard` and the unit placement.
fn run(
    program: &Program,
    guard: &dyn Guard,
    machines: &mut [&mut dyn Machine],
) -> Result<Option<Vec<Value>>> {
    InterpretBackend.compile(Compile {
        program,
        guard,
        placement: &(),
        machines,
    })
}
