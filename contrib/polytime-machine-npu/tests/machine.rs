#![allow(clippy::as_conversions)]

use ::polytime_backend_aot::AotBackend;
use ::polytime_core::{
    backend::{Backend, Compile},
    ir::{
        Access, Architecture, Attributes, Binary, Bytes, Compare, Convert,
        Data, Families, Gemm, Instruction, Label, Matrix, Program, Record,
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

/// Answers the data of `values` laid one 32-bit float after another.
fn floats(values: &[f32]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|v| v.to_bits().to_le_bytes())
        .collect()
}

#[test]
fn test_machine_capabilities() {
    let spells = Families::FLOAT
        | Families::DIVIDE
        | Families::MEMORY
        | Families::ELEMENTARY
        | Families::ARRAY
        | Families::MATRIX;
    let accelerates = Families::MEMORY
        | Families::ELEMENTARY
        | Families::ARRAY
        | Families::MATRIX;
    let demands = Attributes::BOUNDED_MEMORY | Attributes::BOUNDED_LOOPS;
    let capabilities = Capabilities {
        spells,
        accelerates,
        demands,
        architecture: Architecture::Npu,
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
fn test_machine_array() {
    let [base, count, acc] =
        [reg(0, Type::I32), reg(1, Type::I32), reg(2, Type::F32)];
    let body = vec![
        Instruction::Const {
            to: base,
            value: Value::I32(0),
        },
        Instruction::Const {
            to: count,
            value: Value::I32(4),
        },
        Instruction::Const {
            to: acc,
            value: Value::F32(0.0_f32.to_bits()),
        },
        Instruction::Reduce {
            op: Binary::Add,
            to: acc,
            from: base,
            count,
        },
        Instruction::Return(vec![acc]),
    ];
    let data = self::floats(&[1.0, 2.0, 3.0, 4.0]);
    let program = self::program(Vec::new(), vec![Type::F32], body, data);
    let answers = self::enter(&program, &[]);
    assert_eq!(answers, vec![Value::F32(10.0_f32.to_bits())]);
}

#[test]
fn test_machine_dot() {
    let [left, right, count, acc] = [
        reg(0, Type::I32),
        reg(1, Type::I32),
        reg(2, Type::I32),
        reg(3, Type::F32),
    ];
    let body = vec![
        Instruction::Const {
            to: left,
            value: Value::I32(0),
        },
        Instruction::Const {
            to: right,
            value: Value::I32(12),
        },
        Instruction::Const {
            to: count,
            value: Value::I32(3),
        },
        Instruction::Const {
            to: acc,
            value: Value::F32(0.0_f32.to_bits()),
        },
        Instruction::Dot {
            to: acc,
            a: left,
            b: right,
            count,
        },
        Instruction::Return(vec![acc]),
    ];
    let mut data = self::floats(&[1.0, 2.0, 3.0]);
    data.extend(self::floats(&[4.0, 5.0, 6.0]));
    let program = self::program(Vec::new(), vec![Type::F32], body, data);
    let answers = self::enter(&program, &[]);
    assert_eq!(answers, vec![Value::F32(32.0_f32.to_bits())]);
}

#[test]
fn test_machine_matrix() {
    let whole = |index| reg(index, Type::I32);
    let [rows, columns, depth] = [whole(0), whole(1), whole(2)];
    let [base_a, base_b, base_c] = [whole(3), whole(4), whole(5)];
    let stride = whole(6);
    let gemm = Gemm {
        element: Type::F32,
        rows,
        columns,
        depth,
        a: Matrix {
            address: base_a,
            stride,
        },
        b: Matrix {
            address: base_b,
            stride,
        },
        c: Matrix {
            address: base_c,
            stride,
        },
    };
    let body = vec![
        Instruction::Const {
            to: rows,
            value: Value::I32(2),
        },
        Instruction::Const {
            to: columns,
            value: Value::I32(2),
        },
        Instruction::Const {
            to: depth,
            value: Value::I32(2),
        },
        Instruction::Const {
            to: base_a,
            value: Value::I32(0),
        },
        Instruction::Const {
            to: base_b,
            value: Value::I32(16),
        },
        Instruction::Const {
            to: base_c,
            value: Value::I32(64),
        },
        Instruction::Const {
            to: stride,
            value: Value::I32(2),
        },
        Instruction::Gemm(gemm),
        Instruction::Return(Vec::new()),
    ];
    let mut data = self::floats(&[1.0, 2.0, 3.0, 4.0]);
    data.extend(self::floats(&[5.0, 6.0, 7.0, 8.0]));
    let program = self::program(Vec::new(), Vec::new(), body, data);
    let mut machine = self::compile(&program);
    machine.enter(0, &[], &mut []).unwrap();
    let product: Vec<f32> = machine.memory()[64..80]
        .chunks_exact(4)
        .map(|word| {
            f32::from_bits(u32::from_le_bytes(word.try_into().unwrap()))
        })
        .collect();
    assert_eq!(product, vec![19.0, 22.0, 43.0, 50.0]);
}

#[test]
fn test_machine_exp_softmax() {
    let [base, count, scalar] =
        [reg(0, Type::I32), reg(1, Type::I32), reg(2, Type::F32)];
    let body = vec![
        Instruction::Const {
            to: base,
            value: Value::I32(0),
        },
        Instruction::Const {
            to: count,
            value: Value::I32(3),
        },
        Instruction::Softmax {
            element: Type::F32,
            to: base,
            from: base,
            count,
        },
        Instruction::Const {
            to: scalar,
            value: Value::F32(1.0_f32.to_bits()),
        },
        Instruction::Exp {
            to: scalar,
            from: scalar,
        },
        Instruction::Return(vec![scalar]),
    ];
    let data = self::floats(&[1.0, 2.0, 3.0]);
    let program = self::program(Vec::new(), vec![Type::F32], body, data);
    let mut machine = self::compile(&program);
    let mut answer = [Value::F32(0)];
    machine.enter(0, &[], &mut answer).unwrap();
    let Value::F32(bits) = answer[0] else {
        panic!("a float answer")
    };
    assert!((f32::from_bits(bits) - 1.0_f32.exp()).abs() < 1e-5);
    let soft: Vec<f32> = machine.memory()[0..12]
        .chunks_exact(4)
        .map(|word| {
            f32::from_bits(u32::from_le_bytes(word.try_into().unwrap()))
        })
        .collect();
    let sum: f32 = soft.iter().sum();
    assert!((sum - 1.0).abs() < 1e-5);
    assert!(soft[0] < soft[1] && soft[1] < soft[2]);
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
    let stride = reg(2, Type::I32);
    let gemm = Gemm {
        element: Type::F32,
        rows: base,
        columns: base,
        depth: base,
        a: Matrix {
            address: base,
            stride,
        },
        b: Matrix {
            address: base,
            stride,
        },
        c: Matrix {
            address: base,
            stride,
        },
    };
    let body = vec![
        Instruction::MemoryFill {
            to: base,
            value: count,
            length: count,
        },
        Instruction::Reduce {
            op: Binary::Add,
            to: base,
            from: base,
            count,
        },
        Instruction::Gemm(gemm),
    ];
    let program = self::program(Vec::new(), Vec::new(), body, Vec::new());
    let machine = self::compile(&program);
    let image = Vec::<u8>::from(&machine);
    let commands = u32::from_le_bytes(image[0..4].try_into().unwrap()) as usize;
    let words: Vec<u32> = image[8..8 + 4 * commands]
        .chunks_exact(4)
        .map(|word| u32::from_le_bytes(word.try_into().unwrap()))
        .collect();
    let opcodes: Vec<u32> = words.iter().map(|word| word >> 25).collect();
    // the transfer engine, the vector unit and the DPE each leave their rows
    assert!(opcodes.contains(&22));
    let execs: Vec<u16> = words
        .iter()
        .filter(|word| *word >> 25 == 16)
        .map(|word| (*word & 0xffff) as u16)
        .collect();
    assert!(execs.contains(&0x2b));
    assert!(execs.contains(&0x27));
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
