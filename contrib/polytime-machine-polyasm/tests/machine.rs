use ::polyasm_format::{Bytecode, decode, encode};
use ::polytime_core::{
    ir::{
        Access, Architecture, Atomic, Attributes, Binary, Bytes, Compare,
        Convert, Data, Families, Gemm, Hint, Import, Instruction, Label,
        Matrix, Program, Record, Register, Type, Unary, Value,
    },
    machine::{Capabilities, Emitter, Environment, Machine},
};
use ::polytime_machine_polyasm::PolyasmMachine;
use ::wasm_direct_core::error::ErrorKind;

#[test]
fn test_machine_capabilities() {
    let capabilities = Capabilities {
        spells: Families::all(),
        accelerates: Families::empty(),
        demands: Attributes::empty(),
        architecture: Architecture::Polyasm,
    };
    assert_eq!(PolyasmMachine::default().capabilities(), capabilities);
}

#[test]
fn test_machine_round_trip() {
    let program = self::program();
    let body = &program.records[0].body;
    let mut machine = PolyasmMachine::default();
    machine.open(&program, 0).unwrap();
    body.iter().try_for_each(|row| machine.emit(row)).unwrap();
    let mut code = Vec::new();
    body.iter().for_each(|row| row.write(&mut code));
    assert_eq!(machine.close().unwrap(), code.len());
    assert_eq!(decode(&Vec::<u8>::from(&machine)).unwrap(), program);
}

#[test]
fn test_machine_rows() {
    // The record the machine closes holds the rows it received, and every
    // other record keeps its source.
    let trap = vec![Instruction::Trap];
    let program = self::records(vec![trap.clone(), trap]);
    let rows = [Instruction::Fence, Instruction::Return(Vec::new())];
    let mut machine = PolyasmMachine::default();
    machine.open(&program, 1).unwrap();
    rows.iter().try_for_each(|row| machine.emit(row)).unwrap();
    assert_eq!(machine.close().unwrap(), 3);
    let mut image = program.clone();
    image.records[1].body = rows.to_vec();
    assert_eq!(Vec::<u8>::from(&machine), encode(&image));
}

#[test]
fn test_machine_fresh_names() {
    let narrow = |index| Register {
        index,
        ty: Type::I32,
    };
    let wide = |index| Register {
        index,
        ty: Type::I64,
    };
    let access = Access {
        address: wide(12),
        offset: 0,
        bytes: Bytes::Eight,
        atomic: false,
    };
    let matrix = |stride| Matrix {
        address: wide(4),
        stride: narrow(stride),
    };
    let mut program = self::records(vec![
        Vec::new(),
        vec![
            Instruction::Label(Label(4)),
            Instruction::Load {
                to: narrow(1),
                access,
                signed: false,
            },
        ],
        vec![
            Instruction::Switch {
                index: narrow(0),
                targets: vec![Label(7)],
                default: Label(2),
            },
            Instruction::Gemm(Gemm {
                element: Type::F32,
                rows: narrow(1),
                columns: narrow(2),
                depth: narrow(3),
                a: matrix(5),
                b: matrix(5),
                c: matrix(20),
            }),
        ],
    ]);
    program.records[0].parameters = vec![narrow(9)];
    let mut machine = PolyasmMachine::default();
    for (record, index, label) in [(0, 10, 0), (1, 13, 5), (2, 21, 8)] {
        machine.open(&program, record).unwrap();
        let ty = Type::F64;
        assert_eq!(machine.register(ty), Register { index, ty });
        let (index, ty) = (index + 1, Type::I32);
        assert_eq!(machine.register(ty), Register { index, ty });
        assert_eq!(machine.label(), Label(label));
        assert_eq!(machine.label(), Label(label + 1));
        assert_eq!(machine.close().unwrap(), 0);
    }
}

#[test]
fn test_machine_open_close() {
    let program = self::records(vec![Vec::new()]);
    let mut machine = PolyasmMachine::default();
    assert_eq!(Vec::<u8>::from(&machine), encode(&Program::default()));
    let stop = machine.close().unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
    let stop = machine.open(&program, 1).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
    machine.open(&program, 0).unwrap();
    assert_eq!(machine.close().unwrap(), 0);
    let stop = machine.close().unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
}

#[test]
fn test_machine_environment() {
    let mut machine = PolyasmMachine::default();
    assert!(machine.memory().is_empty());
    assert_eq!(machine.grow(1), None);
    assert!(machine.globals().is_empty());
    let stop = machine.host(0, &[], &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Unsupported);
    let stop = machine.enter(0, &[], &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Unsupported);
}

/// Answers a program of one record per body, each over zero parameters.
fn records(bodies: Vec<Vec<Instruction>>) -> Program {
    let records = bodies.into_iter().map(|body| Record {
        name: "record".into(),
        parameters: Vec::new(),
        results: Vec::new(),
        body,
    });
    Program {
        records: records.collect(),
        ..Program::default()
    }
}

/// Answers a program whose record holds every instruction of PolyASM IR.
fn program() -> Program {
    let [a, b, c, d] = [0, 1, 2, 3].map(|index| Register {
        index,
        ty: Type::I64,
    });
    let [x, y] = [4, 5].map(|index| Register {
        index,
        ty: Type::F64,
    });
    let [start, end] = [Label(0), Label(1)];
    let access = Access {
        address: b,
        offset: 8,
        bytes: Bytes::Eight,
        atomic: true,
    };
    let narrow = Access {
        address: c,
        offset: 0,
        bytes: Bytes::Two,
        atomic: false,
    };
    let matrix = Matrix {
        address: c,
        stride: d,
    };
    let body = vec![
        Instruction::Label(start),
        Instruction::Jump(end),
        Instruction::Branch {
            condition: a,
            to: start,
        },
        Instruction::Switch {
            index: a,
            targets: vec![start, end],
            default: end,
        },
        Instruction::Call {
            record: 0,
            arguments: vec![a, b],
            results: vec![c],
        },
        Instruction::CallIndirect {
            callee: a,
            arguments: Vec::new(),
            results: vec![b],
        },
        Instruction::Host {
            import: 0,
            arguments: vec![x],
            results: Vec::new(),
        },
        Instruction::Return(vec![a, x]),
        Instruction::Trap,
        Instruction::Const {
            to: a,
            value: Value::I64(u64::MAX),
        },
        Instruction::Move { to: b, from: a },
        Instruction::Select {
            to: a,
            condition: b,
            then: c,
            otherwise: d,
        },
        Instruction::Unary {
            op: Unary::Popcnt,
            to: a,
            from: b,
        },
        Instruction::Binary {
            op: Binary::Rotr,
            to: a,
            a: b,
            b: c,
        },
        Instruction::Compare {
            op: Compare::GeU,
            to: a,
            a: b,
            b: c,
        },
        Instruction::Convert {
            op: Convert::Reinterpret,
            to: x,
            from: a,
        },
        Instruction::Load {
            to: a,
            access: narrow,
            signed: true,
        },
        Instruction::Store {
            from: a,
            access: narrow,
        },
        Instruction::Atomic {
            op: Atomic::Swap,
            to: a,
            access,
            value: c,
        },
        Instruction::Exchange {
            to: a,
            access,
            expected: c,
            replacement: d,
        },
        Instruction::Fence,
        Instruction::GlobalGet { to: x, global: 3 },
        Instruction::GlobalSet { global: 3, from: x },
        Instruction::MemorySize { to: a },
        Instruction::MemoryGrow { to: a, pages: b },
        Instruction::MemoryCopy {
            to: a,
            from: b,
            length: c,
        },
        Instruction::MemoryFill {
            to: a,
            value: b,
            length: c,
        },
        Instruction::Exp { to: x, from: y },
        Instruction::Map {
            op: Unary::Sqrt,
            element: Type::F32,
            to: a,
            from: b,
            count: c,
        },
        Instruction::Zip {
            op: Binary::Copysign,
            element: Type::F64,
            to: a,
            a: b,
            b: c,
            count: d,
        },
        Instruction::Reduce {
            op: Binary::Max,
            to: x,
            from: a,
            count: b,
        },
        Instruction::Dot {
            to: x,
            a,
            b,
            count: c,
        },
        Instruction::Axpy {
            alpha: x,
            x: a,
            y: b,
            count: c,
        },
        Instruction::Gemm(Gemm {
            element: Type::F64,
            rows: a,
            columns: b,
            depth: c,
            a: matrix,
            b: matrix,
            c: matrix,
        }),
        Instruction::Softmax {
            element: Type::F32,
            to: a,
            from: b,
            count: c,
        },
    ];
    let record = Record {
        name: "every".into(),
        parameters: vec![a, x],
        results: vec![Type::I64, Type::F64],
        body,
    };
    let import = Import {
        name: "print".into(),
        parameters: vec![Type::I32],
        results: vec![Type::F32],
    };
    Program {
        entry: Some(0),
        records: vec![record],
        imports: vec![import],
        globals: vec![
            Value::I32(7),
            Value::I64(1 << 40),
            Value::F32(1.5_f32.to_bits()),
            Value::F64(0.25_f64.to_bits()),
        ],
        pages: 3,
        data: vec![Data {
            at: 1 << 20,
            bytes: b"polyasm".to_vec(),
        }],
        hints: vec![Hint {
            record: 0,
            call: 0,
            attributes: Attributes::BOUNDED_LOOPS,
            architecture: Architecture::Gpu,
        }],
    }
}
