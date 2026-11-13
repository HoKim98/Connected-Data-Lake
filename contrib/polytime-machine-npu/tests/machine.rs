#![allow(clippy::as_conversions)]

use ::polyasm_plugin_math::{__exp_f32, __pow_f32};
use ::polyasm_plugin_matrix::{__gemm_f32, __sum_f32, Shape};
use ::polytime_backend_aot::AotBackend;
use ::polytime_core::{
    backend::{Backend, Compile},
    ir::{
        Access, Architecture, Attributes, Binary, Bytes, Compare, Convert,
        Data, Extension, Families, Instruction, Label, Program, Record,
        Register, Type, Unary, Value,
    },
    machine::{Capabilities, Emitter, Environment, Machine},
};
use ::polytime_machine_npu::RngdMachine;
use ::wasm_direct_core::error::ErrorKind;

/// Answers a register of an index and a type.
fn reg(index: u32, ty: Type) -> Register {
    Register { index, ty }
}

/// Answers a program of one record over `parameters`, answering `results`,
/// with one page of linear memory and the bytes of `data` at zero.
fn program(
    parameters: Vec<Register>,
    results: Vec<Type>,
    body: Vec<Instruction>,
    data: Vec<u8>,
) -> Program {
    Program {
        entry: Some(0),
        records: vec![Record {
            name: "record".into(),
            extension: None,
            parameters,
            results,
            body,
        }],
        pages: 1,
        data: vec![Data { at: 0, bytes: data }],
        ..Program::default()
    }
}

/// Answers the machine that lays and closes every record of `program`.
fn compile(program: &Program) -> RngdMachine {
    let mut machine = RngdMachine::try_from(program).unwrap();
    for record in 0..program.records.len() as u32 {
        machine.open(program, record).unwrap();
        for row in &program.records[record as usize].body {
            machine.emit(row).unwrap();
        }
        machine.close().unwrap();
    }
    machine
}

/// Answers the results of the entry of `program` over `arguments`.
fn enter(program: &Program, arguments: &[Value]) -> Vec<Value> {
    let mut machine = compile(program);
    let count = program.records[0].results.len();
    let mut results = vec![Value::I32(0); count];
    machine.enter(0, arguments, &mut results).unwrap();
    results
}

#[test]
fn test_machine_capabilities() {
    let spells = Families::FLOAT | Families::DIVIDE | Families::MEMORY;
    let demands = Attributes::BOUNDED_MEMORY | Attributes::BOUNDED_LOOPS;
    let capabilities = Capabilities {
        spells,
        accelerates: Families::MEMORY,
        demands,
        architecture: Architecture::Npu,
        extensions: &["math", "matrix"],
    };
    assert_eq!(RngdMachine::default().capabilities(), capabilities);
}

#[test]
fn test_machine_integer() {
    let [a, b] = [reg(0, Type::I64), reg(1, Type::I64)];
    let out: Vec<Register> = (2..9).map(|k| reg(k, Type::I64)).collect();
    let flag = reg(9, Type::I32);
    let body = vec![
        Instruction::Binary {
            op: Binary::Add,
            to: out[0],
            a,
            b,
        },
        Instruction::Binary {
            op: Binary::Sub,
            to: out[1],
            a,
            b,
        },
        Instruction::Binary {
            op: Binary::Mul,
            to: out[2],
            a,
            b,
        },
        Instruction::Binary {
            op: Binary::DivS,
            to: out[3],
            a,
            b,
        },
        Instruction::Binary {
            op: Binary::RemS,
            to: out[4],
            a,
            b,
        },
        Instruction::Binary {
            op: Binary::Shl,
            to: out[5],
            a,
            b,
        },
        Instruction::Binary {
            op: Binary::ShrU,
            to: out[6],
            a,
            b,
        },
        Instruction::Compare {
            op: Compare::GtS,
            to: flag,
            a,
            b,
        },
        Instruction::Return(out.iter().copied().chain([flag]).collect()),
    ];
    let results = Type::I64;
    let types = vec![results; 7].into_iter().chain([Type::I32]).collect();
    let program = self::program(vec![a, b], types, body, Vec::new());
    let answers = self::enter(&program, &[Value::I64(20), Value::I64(6)]);
    assert_eq!(
        answers,
        vec![
            Value::I64(26),
            Value::I64(14),
            Value::I64(120),
            Value::I64(3),
            Value::I64(2),
            Value::I64(20 << 6),
            Value::I64(20 >> 6),
            Value::I32(1),
        ]
    );
}

#[test]
fn test_machine_float() {
    let [x, y] = [reg(0, Type::F32), reg(1, Type::F32)];
    let out: Vec<Register> = (2..9).map(|k| reg(k, Type::F32)).collect();
    let body = vec![
        Instruction::Binary {
            op: Binary::Add,
            to: out[0],
            a: x,
            b: y,
        },
        Instruction::Binary {
            op: Binary::Mul,
            to: out[1],
            a: x,
            b: y,
        },
        Instruction::Binary {
            op: Binary::Div,
            to: out[2],
            a: x,
            b: y,
        },
        Instruction::Unary {
            op: Unary::Sqrt,
            to: out[3],
            from: x,
        },
        Instruction::Binary {
            op: Binary::Min,
            to: out[4],
            a: x,
            b: y,
        },
        Instruction::Binary {
            op: Binary::Max,
            to: out[5],
            a: x,
            b: y,
        },
        Instruction::Unary {
            op: Unary::Neg,
            to: out[6],
            from: x,
        },
        Instruction::Return(out.clone()),
    ];
    let program =
        self::program(vec![x, y], vec![Type::F32; 7], body, Vec::new());
    let arguments =
        [Value::F32(9.0_f32.to_bits()), Value::F32(3.0_f32.to_bits())];
    let answers = self::enter(&program, &arguments);
    let expected = [12.0_f32, 27.0, 3.0, 3.0, 3.0, 9.0, -9.0];
    for (answer, want) in answers.iter().zip(expected) {
        let Value::F32(bits) = answer else {
            panic!("a float answer")
        };
        assert_eq!(f32::from_bits(*bits), want);
    }
}

#[test]
fn test_machine_memory() {
    let [src, dst, len] =
        [reg(0, Type::I32), reg(1, Type::I32), reg(2, Type::I32)];
    let [spot, byte, width] =
        [reg(3, Type::I32), reg(4, Type::I32), reg(5, Type::I32)];
    let body = vec![
        Instruction::Const {
            to: src,
            value: Value::I32(0),
        },
        Instruction::Const {
            to: dst,
            value: Value::I32(256),
        },
        Instruction::Const {
            to: len,
            value: Value::I32(8),
        },
        Instruction::MemoryCopy {
            to: dst,
            from: src,
            length: len,
        },
        Instruction::Const {
            to: spot,
            value: Value::I32(512),
        },
        Instruction::Const {
            to: byte,
            value: Value::I32(0xab),
        },
        Instruction::Const {
            to: width,
            value: Value::I32(4),
        },
        Instruction::MemoryFill {
            to: spot,
            value: byte,
            length: width,
        },
        Instruction::Return(Vec::new()),
    ];
    let data = vec![1, 2, 3, 4, 5, 6, 7, 8];
    let program = self::program(Vec::new(), Vec::new(), body, data);
    let mut machine = self::compile(&program);
    machine.enter(0, &[], &mut []).unwrap();
    assert_eq!(&machine.memory()[256..264], &[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(&machine.memory()[512..516], &[0xab; 4]);
}

#[test]
fn test_machine_load_store() {
    let spot = reg(0, Type::I32);
    let value = reg(1, Type::I64);
    let back = reg(2, Type::I64);
    let access = Access {
        address: spot,
        offset: 0,
        bytes: Bytes::Eight,
        atomic: false,
    };
    let body = vec![
        Instruction::Const {
            to: spot,
            value: Value::I32(128),
        },
        Instruction::Const {
            to: value,
            value: Value::I64(0x1122_3344_5566_7788),
        },
        Instruction::Store {
            from: value,
            access,
        },
        Instruction::Load {
            to: back,
            access,
            signed: false,
        },
        Instruction::Return(vec![back]),
    ];
    let program = self::program(Vec::new(), vec![Type::I64], body, Vec::new());
    let answers = self::enter(&program, &[]);
    assert_eq!(answers, vec![Value::I64(0x1122_3344_5566_7788)]);
}

#[test]
fn test_machine_calls() {
    let outer = reg(0, Type::I64);
    let inner = reg(0, Type::I64);
    let squared = reg(1, Type::I64);
    let result = reg(1, Type::I64);
    let mut program = self::program(
        vec![outer],
        vec![Type::I64],
        vec![
            Instruction::Call {
                record: 1,
                arguments: vec![outer],
                results: vec![result],
            },
            Instruction::Return(vec![result]),
        ],
        Vec::new(),
    );
    program.records.push(Record {
        name: "square".into(),
        extension: None,
        parameters: vec![inner],
        results: vec![Type::I64],
        body: vec![
            Instruction::Binary {
                op: Binary::Mul,
                to: squared,
                a: inner,
                b: inner,
            },
            Instruction::Return(vec![squared]),
        ],
    });
    let answers = self::enter(&program, &[Value::I64(7)]);
    assert_eq!(answers, vec![Value::I64(49)]);
}

#[test]
fn test_machine_loop() {
    let [n, acc, i, one, done] = [
        reg(0, Type::I64),
        reg(1, Type::I64),
        reg(2, Type::I64),
        reg(3, Type::I64),
        reg(4, Type::I32),
    ];
    let [top, end] = [Label(0), Label(1)];
    let body = vec![
        Instruction::Const {
            to: acc,
            value: Value::I64(0),
        },
        Instruction::Const {
            to: i,
            value: Value::I64(0),
        },
        Instruction::Const {
            to: one,
            value: Value::I64(1),
        },
        Instruction::Label(top),
        Instruction::Compare {
            op: Compare::GeS,
            to: done,
            a: i,
            b: n,
        },
        Instruction::Branch {
            condition: done,
            to: end,
        },
        Instruction::Binary {
            op: Binary::Add,
            to: acc,
            a: acc,
            b: i,
        },
        Instruction::Binary {
            op: Binary::Add,
            to: i,
            a: i,
            b: one,
        },
        Instruction::Jump(top),
        Instruction::Label(end),
        Instruction::Return(vec![acc]),
    ];
    let program = self::program(vec![n], vec![Type::I64], body, Vec::new());
    let answers = self::enter(&program, &[Value::I64(5)]);
    assert_eq!(answers, vec![Value::I64(10)]);
}

#[test]
fn test_machine_switch() {
    let [index, out] = [reg(0, Type::I32), reg(1, Type::I32)];
    let [one, two, other] = [Label(0), Label(1), Label(2)];
    let body = vec![
        Instruction::Switch {
            index,
            targets: vec![one, two],
            default: other,
        },
        Instruction::Label(one),
        Instruction::Const {
            to: out,
            value: Value::I32(10),
        },
        Instruction::Return(vec![out]),
        Instruction::Label(two),
        Instruction::Const {
            to: out,
            value: Value::I32(20),
        },
        Instruction::Return(vec![out]),
        Instruction::Label(other),
        Instruction::Const {
            to: out,
            value: Value::I32(99),
        },
        Instruction::Return(vec![out]),
    ];
    let program = self::program(vec![index], vec![Type::I32], body, Vec::new());
    assert_eq!(
        self::enter(&program, &[Value::I32(1)]),
        vec![Value::I32(20)]
    );
    assert_eq!(
        self::enter(&program, &[Value::I32(5)]),
        vec![Value::I32(99)]
    );
}

#[test]
fn test_machine_convert() {
    let [raw, wide, back] =
        [reg(0, Type::F32), reg(1, Type::I32), reg(2, Type::F64)];
    let body = vec![
        Instruction::Const {
            to: raw,
            value: Value::F32((-3.5_f32).to_bits()),
        },
        Instruction::Convert {
            op: Convert::TruncS,
            to: wide,
            from: raw,
        },
        Instruction::Convert {
            op: Convert::Promote,
            to: back,
            from: raw,
        },
        Instruction::Return(vec![wide, back]),
    ];
    let program =
        self::program(Vec::new(), vec![Type::I32, Type::F64], body, Vec::new());
    let answers = self::enter(&program, &[]);
    assert_eq!(answers[0], Value::I32((-3_i32).cast_unsigned()));
    let Value::F64(bits) = answers[1] else {
        panic!("a float answer")
    };
    assert_eq!(f64::from_bits(bits), -3.5);
}

#[test]
fn test_machine_image() {
    let [base, count] = [reg(0, Type::I32), reg(1, Type::I32)];
    let body = vec![Instruction::MemoryFill {
        to: base,
        value: count,
        length: count,
    }];
    let program = self::program(Vec::new(), Vec::new(), body, Vec::new());
    let machine = self::compile(&program);
    let image = Vec::<u8>::from(&machine);
    let commands = u32::from_le_bytes(image[0..4].try_into().unwrap()) as usize;
    let (words, _) = image[8..8 + 4 * commands].as_chunks::<4>();
    let words: Vec<u32> =
        words.iter().map(|&word| u32::from_le_bytes(word)).collect();
    let opcodes: Vec<u32> = words.iter().map(|word| word >> 25).collect();
    // the transfer engine leaves its `DMA_W` and the `WAIT` of its tag
    assert!(opcodes.contains(&22));
    assert_eq!(opcodes.len(), 2);
}

#[test]
fn test_machine_unspelled() {
    let mut machine = RngdMachine::default();
    let program = self::program(
        Vec::new(),
        Vec::new(),
        vec![Instruction::Return(Vec::new())],
        Vec::new(),
    );
    machine.open(&program, 0).unwrap();
    for outside in [
        Instruction::Fence,
        Instruction::Host {
            import: 0,
            arguments: Vec::new(),
            results: Vec::new(),
        },
        Instruction::MemorySize {
            to: reg(0, Type::I32),
        },
    ] {
        let stop = machine.emit(&outside).unwrap_err();
        assert_eq!(*stop.kind(), ErrorKind::Unsupported);
    }
}

#[test]
fn test_machine_open_close() {
    let mut machine = RngdMachine::default();
    let program = self::program(
        Vec::new(),
        Vec::new(),
        vec![Instruction::Return(Vec::new())],
        Vec::new(),
    );
    let stop = machine.close().unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
    let stop = machine.open(&program, 1).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
    machine.open(&program, 0).unwrap();
    assert_eq!(machine.close().unwrap(), 0);
}

#[test]
fn test_machine_traps() {
    let trap = self::program(
        Vec::new(),
        Vec::new(),
        vec![Instruction::Trap],
        Vec::new(),
    );
    let mut machine = self::compile(&trap);
    let stop = machine.enter(0, &[], &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Interrupted);

    let [a, b, out] = [reg(0, Type::I64), reg(1, Type::I64), reg(2, Type::I64)];
    let divide = self::program(
        vec![a, b],
        vec![Type::I64],
        vec![
            Instruction::Binary {
                op: Binary::DivS,
                to: out,
                a,
                b,
            },
            Instruction::Return(vec![out]),
        ],
        Vec::new(),
    );
    let mut machine = self::compile(&divide);
    let mut answer = [Value::I64(0)];
    let stop = machine
        .enter(0, &[Value::I64(1), Value::I64(0)], &mut answer)
        .unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Interrupted);

    let spot = reg(0, Type::I32);
    let value = reg(1, Type::I64);
    let access = Access {
        address: spot,
        offset: 0,
        bytes: Bytes::Eight,
        atomic: false,
    };
    let outside = self::program(
        Vec::new(),
        Vec::new(),
        vec![
            Instruction::Const {
                to: spot,
                value: Value::I32(1_000_000),
            },
            Instruction::Load {
                to: value,
                access,
                signed: false,
            },
            Instruction::Return(Vec::new()),
        ],
        Vec::new(),
    );
    let mut machine = self::compile(&outside);
    let stop = machine.enter(0, &[], &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Interrupted);
}

#[test]
fn test_machine_backend() {
    let [a, b, out] = [reg(0, Type::I64), reg(1, Type::I64), reg(2, Type::I64)];
    let program = self::program(
        vec![a, b],
        vec![Type::I64],
        vec![
            Instruction::Binary {
                op: Binary::Add,
                to: out,
                a,
                b,
            },
            Instruction::Return(vec![out]),
        ],
        Vec::new(),
    );
    let mut machine = RngdMachine::try_from(&program).unwrap();
    let laid = {
        let mut machines: [&mut dyn Machine; 1] = [&mut machine];
        AotBackend
            .compile(Compile {
                program: &program,
                guard: &(),
                placement: &(),
                machines: &mut machines,
            })
            .unwrap()
    };
    assert_eq!(laid.len(), 1);
    let Some((index, bytes)) = laid[0] else {
        panic!("the record lands on the machine")
    };
    assert_eq!(index, 0);
    assert_eq!(bytes, 0);
    let mut answer = [Value::I64(0)];
    machine
        .enter(0, &[Value::I64(4), Value::I64(38)], &mut answer)
        .unwrap();
    assert_eq!(answer, [Value::I64(42)]);
}

#[test]
fn test_machine_extensions() {
    // The card accelerates the math and the matrix sets: the product of two
    // matrices runs on the DPE and every other function on the vector unit,
    // each engine writing what the function of its set writes, and every
    // other extension function runs its fallback body.
    let identity = |namespace: &str, name: &str| Extension {
        namespace: namespace.into(),
        name: name.into(),
    };
    let machine = RngdMachine::default();
    assert!(machine.accelerates(&identity("math", "softmax_f64")));
    assert!(machine.accelerates(&identity("matrix", "dot_i32")));
    assert!(!machine.accelerates(&identity("cipher", "aes_key_assist")));
    let words = |values: &[f32]| -> Vec<u8> {
        values.iter().flat_map(|each| each.to_le_bytes()).collect()
    };
    let (a, b) = ([1.5, 2.0, -3.0, 4.0, 0.25, 6.0], [0.5, -1.0, 2.0, 8.0]);
    let mut data = [2_u32, 2, 2, 3, 2, 3]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect::<Vec<_>>();
    data.resize(64, 0);
    data.extend(words(&a));
    data.extend(words(&b));
    let seven = reg(0, Type::I32);
    let fallback = vec![
        Instruction::Const {
            to: seven,
            value: Value::I32(7),
        },
        Instruction::Return(vec![seven]),
    ];
    let address = |index| reg(index, Type::I32);
    let functions = [
        ("math.exp_f32", vec![reg(0, Type::F32)], vec![Type::F32]),
        ("matrix.gemm_f32", (0..7).map(address).collect(), Vec::new()),
        ("vector.i8x16_add", Vec::new(), vec![Type::I32]),
        (
            "matrix.sum_f32",
            (0..2).map(address).collect(),
            vec![Type::F32],
        ),
    ];
    let records = functions.map(|(function, parameters, results)| {
        let (namespace, name) = function.split_once('.').unwrap();
        Record {
            name: "record".into(),
            extension: Some(identity(namespace, name)),
            parameters,
            results,
            body: fallback.clone(),
        }
    });
    let program = Program {
        entry: Some(0),
        records: records.into(),
        pages: 1,
        data: vec![Data { at: 0, bytes: data }],
        ..Program::default()
    };
    let mut machine = RngdMachine::try_from(&program).unwrap();
    let mut machines: [&mut dyn Machine; 1] = [&mut machine];
    let compile = Compile {
        program: &program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    };
    let laid = AotBackend.compile(compile).unwrap();
    // each engine writes the slices, its register plan, a `LOADSFR`, an
    // `EXEC` and its `WAIT`; the fallback body writes zero rows
    let sizes: Vec<_> = laid.iter().map(|each| each.unwrap().1).collect();
    let sum = 8 + 4 * 6 + 8 * 7;
    assert_eq!(sizes, [8 + 4 * 5 + 8 * 5, 8 + 4 * 11 + 8 * 17, 0, sum]);
    let mut answer = [Value::F32(0)];
    let x = Value::F32(1.25_f32.to_bits());
    machine.enter(0, &[x], &mut answer).unwrap();
    assert_eq!(answer, [Value::F32(__exp_f32(1.25).to_bits())]);
    let arguments = [0, 64, 6, 88, 4, 128, 5].map(Value::I32);
    machine.enter(1, &arguments, &mut []).unwrap();
    let mut c = [0.0; 5];
    let shape = Shape {
        rows: 2,
        columns: 2,
        depth: 2,
        strides: [3, 2, 3],
    };
    __gemm_f32(shape, &a, &b, &mut c);
    assert_eq!(machine.memory()[128..148], words(&c));
    let arguments = [0, 64, 6, 88, 3, 128, 5].map(Value::I32);
    let stop = machine.enter(1, &arguments, &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Interrupted);
    let mut answer = [Value::I32(0)];
    machine.enter(2, &[], &mut answer).unwrap();
    assert_eq!(answer, [Value::I32(7)]);
    let mut answer = [Value::F32(0)];
    machine
        .enter(3, &[64, 6].map(Value::I32), &mut answer)
        .unwrap();
    assert_eq!(answer, [Value::F32(__sum_f32(&a).to_bits())]);
}

#[test]
fn test_machine_power() {
    // The vector unit answers the power of the math set over its two binary32
    // values as the function of the set answers it.
    let record = Record {
        name: "record".into(),
        extension: Some(Extension {
            namespace: "math".into(),
            name: "pow_f32".into(),
        }),
        parameters: vec![reg(0, Type::F32), reg(1, Type::F32)],
        results: vec![Type::F32],
        body: vec![Instruction::Trap],
    };
    let program = Program {
        entry: Some(0),
        records: vec![record],
        pages: 1,
        ..Program::default()
    };
    let mut machine = RngdMachine::try_from(&program).unwrap();
    let mut machines: [&mut dyn Machine; 1] = [&mut machine];
    let compile = Compile {
        program: &program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    };
    AotBackend.compile(compile).unwrap();
    let mut answer = [Value::F32(0)];
    let [x, y] = [1.5_f32, -2.25].map(|it| Value::F32(it.to_bits()));
    machine.enter(0, &[x, y], &mut answer).unwrap();
    assert_eq!(answer, [Value::F32(__pow_f32(1.5, -2.25).to_bits())]);
}
