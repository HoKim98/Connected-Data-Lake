use ::polyasm_format::{consts::MAGIC, encode};
use ::polytime_core::{
    backend::Compile,
    frontend::Frontend,
    ir::{
        Access, Architecture, Atomic, Attributes, Binary, Bytes, Compare,
        Convert, Data, Gemm, Hint, Import, Instruction, Label, Matrix, Program,
        Record, Register, Type, Unary, Value,
    },
    machine::Machine,
};
use ::polytime_frontend_polyasm::PolyasmFrontend;

#[test]
fn test_frontend_language() {
    assert_eq!(PolyasmFrontend.language(), "polyasm");
}

#[test]
fn test_frontend_translate() {
    for program in [Program::default(), self::program()] {
        let image = encode(&program);
        assert_eq!(PolyasmFrontend.translate(&image).unwrap(), program);
    }
}

#[test]
fn test_frontend_translate_magic() {
    let image = encode(&self::program());
    for source in [&image[MAGIC.len()..], b"WASM", &[]] {
        assert_eq!(self::kind(source), "InvalidData");
    }
}

#[test]
fn test_frontend_translate_cut() {
    let image = encode(&self::program());
    for end in MAGIC.len()..image.len() {
        assert_eq!(self::kind(&image[..end]), "UnexpectedEof");
    }
}

#[test]
fn test_frontend_translate_rows() {
    // The opcode past the last row, a number past 32 bits, a number past 64
    // bits and a name outside UTF-8, each in the place the program spells it.
    let rows: [&[u8]; 4] = [
        &[0, 1, 0, 0, 0, 1, 35],
        &[1, 0x80, 0x80, 0x80, 0x80, 0x10],
        &[
            1, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
        ],
        &[0, 1, 1, 0xff],
    ];
    for row in rows {
        assert_eq!(self::kind(&[&MAGIC[..], row].concat()), "InvalidData");
    }
}

#[test]
fn test_frontend_target() {
    let program = self::program();
    let mut machines: [&mut dyn Machine; 1] = [&mut ()];
    let compile = Compile {
        program: &program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    };
    PolyasmFrontend.target(&(), compile).unwrap();
}

/// Answers the kind of the stop the frontend meets in `source`.
fn kind(source: &[u8]) -> String {
    format!(
        "{:?}",
        PolyasmFrontend.translate(source).unwrap_err().kind()
    )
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
