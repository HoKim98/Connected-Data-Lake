use ::polyasm_format::{Bytecode, decode, encode};
use ::polytime_core::{
    ir::{
        Access, Architecture, Atomic, Attributes, Binary, Bytes, Compare,
        Convert, Data, Extension, Families, Hint, Import, Instruction, Label,
        Program, Record, Register, Type, Unary, Value,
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
        extensions: &[],
    };
    assert_eq!(PolyasmMachine::default().capabilities(), capabilities);
}

#[test]
fn test_machine_round_trip() {
    // The machine accelerates zero extension functions, so it writes the
    // fallback body of an extension function as its rows, and the image
    // keeps the identity of the function.
    let program = self::program();
    let record = &program.records[0];
    let mut machine = PolyasmMachine::default();
    machine.open(&program, 0).unwrap();
    assert!(!machine.accelerates(record.extension.as_ref().unwrap()));
    machine.emit_record(record).unwrap();
    let mut code = Vec::new();
    record.body.iter().for_each(|row| row.write(&mut code));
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
            Instruction::TableInit {
                table: 0,
                segment: 1,
                to: narrow(1),
                from: narrow(2),
                count: narrow(20),
            },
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
        extension: None,
        parameters: Vec::new(),
        results: Vec::new(),
        body,
    });
    Program {
        records: records.collect(),
        ..Program::default()
    }
}

/// Answers a program whose record, an extension function, holds every
/// instruction of PolyASM IR.
fn program() -> Program {
    let [a, b, c, d] = [0, 1, 2, 3].map(|index| Register {
        index,
        ty: Type::I64,
    });
    let x = Register {
        index: 4,
        ty: Type::F64,
    };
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
        Instruction::Notify {
            to: a,
            access,
            count: c,
        },
        Instruction::Wait {
            to: a,
            access,
            expected: c,
            timeout: d,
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
        Instruction::MemoryInit {
            segment: 1,
            to: a,
            from: b,
            length: c,
        },
        Instruction::DataDrop { segment: 1 },
        Instruction::TableGet {
            to: a,
            table: 2,
            index: b,
        },
        Instruction::TableSet {
            table: 2,
            index: b,
            from: a,
        },
        Instruction::TableSize { to: a, table: 2 },
        Instruction::TableGrow {
            to: a,
            table: 2,
            value: b,
            count: c,
        },
        Instruction::TableFill {
            table: 2,
            to: a,
            value: b,
            count: c,
        },
        Instruction::TableCopy {
            table: 2,
            source: 3,
            to: a,
            from: b,
            count: c,
        },
        Instruction::TableInit {
            table: 2,
            segment: 4,
            to: a,
            from: b,
            count: c,
        },
        Instruction::ElemDrop { segment: 4 },
    ];
    let record = Record {
        name: "every".into(),
        extension: Some(Extension {
            namespace: "vector".into(),
            name: "every".into(),
        }),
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
        segments: vec![Vec::new(), b"segment".to_vec()],
        tables: vec![vec![0, u32::MAX]],
        elements: vec![vec![0], vec![u32::MAX, 0]],
        hints: vec![Hint {
            record: 0,
            call: 0,
            attributes: Attributes::BOUNDED_LOOPS,
            architecture: Architecture::Gpu,
        }],
    }
}
