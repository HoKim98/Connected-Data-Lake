use ::polyasm_format::{consts::MAGIC, encode};
use ::polytime_core::{
    backend::Compile,
    frontend::Frontend,
    ir::{
        Access, Architecture, Atomic, Attributes, Binary, Bytes, Compare,
        Convert, Data, Extension, Hint, Import, Instruction, Label, Program,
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
        &[0, 1, 0, 0, 0, 0, 1, 39],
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
