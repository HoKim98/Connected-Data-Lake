use ::polyasm_format::decode;
use ::polytime_backend_aot::AotBackend;
use ::polytime_core::{
    Result,
    backend::Compile,
    frontend::Frontend,
    ir::{
        Access, Atomic, Binary, Bytes, Compare, Convert, Data, Gemm, Import,
        Instruction, Label, Matrix, Program, Record, Register, Type, Unary,
        Value,
    },
    machine::Machine,
};
use ::polytime_frontend_c::CFrontend;
use ::polytime_machine_polyasm::PolyasmMachine;
use ::wasm_direct_core::error::ErrorKind;

#[test]
fn test_frontend_language() {
    assert_eq!(CFrontend::default().language(), "c");
    assert_eq!(CFrontend::from("c++").language(), "c++");
    assert_eq!(String::from(&CFrontend::default()), "");
}

#[test]
fn test_frontend_translate_c() {
    // Each function becomes a record in unit order and `main` the entry, and
    // a global lays its bytes in linear memory from address 1024 on.
    let program = self::translate(
        "c",
        "int table[4] = {1, 2, 3, 4};
         int add(int a, int b) { return a + b; }
         int main(void) { return add(table[1], 3); }",
    );
    assert_eq!(self::names(&program), ["add", "main"]);
    assert_eq!(program.entry, Some(1));
    assert_eq!(program.records[0].parameters.len(), 2);
    assert_eq!(program.records[0].results, [Type::I32]);
    let bytes = [1_u32, 2, 3, 4].map(u32::to_le_bytes).concat();
    assert_eq!(
        (program.pages, program.data),
        (1, vec![Data { at: 1024, bytes }])
    );
    assert!(self::holds(&program.records[0], |each| matches!(
        each,
        Instruction::Binary {
            op: Binary::Add,
            ..
        }
    )));
    assert!(self::holds(&program.records[1], |each| matches!(
        each,
        Instruction::Load { .. }
    )));
}

#[test]
fn test_frontend_translate_cxx() {
    // A template serves where it is instantiated, and `extern "C"` keeps the
    // name of a function.
    let program = self::translate(
        "c++",
        r#"template <typename T> T square(T x) { return x * x; }
           extern "C" long area(long side) { return square(side); }"#,
    );
    assert_eq!(self::names(&program), ["area"]);
    assert_eq!(program.records[0].results, [Type::I64]);
    assert!(self::holds(&program.records[0], |each| matches!(
        each,
        Instruction::Binary {
            op: Binary::Mul,
            ..
        }
    )));
}

#[test]
fn test_frontend_translate_rows() {
    // A builtin copy spells `MemoryCopy`, and a declaration labeled
    // `polyasm.map` spells `Map` over the operation and the element its
    // leading ordinals name.
    let program = self::translate(
        "c",
        r#"void map(unsigned, unsigned, unsigned long, unsigned long,
                    unsigned long) __asm__("polyasm.map");
           void copy(char *to, char *from, unsigned long n) {
             __builtin_memmove(to, from, n);
           }
           void roots(float *to, float *from, unsigned long n) {
             map(9, 2, (unsigned long)to, (unsigned long)from, n);
           }"#,
    );
    assert!(self::holds(&program.records[0], |each| matches!(
        each,
        Instruction::MemoryCopy { .. }
    )));
    assert!(self::holds(&program.records[1], |each| matches!(
        each,
        Instruction::Map {
            op: Unary::Sqrt,
            element: Type::F32,
            ..
        }
    )));
}

#[test]
fn test_frontend_translate_stops() {
    // An ill-formed unit and a language outside Clang stop as invalid data.
    let cases = [("c", "int main( {"), ("cobol", "int main(void) {}")];
    for (language, source) in cases {
        let frontend = CFrontend::from(language);
        let stop = frontend.translate(source.as_bytes()).unwrap_err();
        assert_eq!(*stop.kind(), ErrorKind::InvalidData);
    }
}

#[test]
fn test_frontend_target_round_trip() {
    // The records keep their ordinals and names through the C code, every
    // call names its record and import, and the entry, imports, globals,
    // pages and data stand as the program holds them.
    let [x, y, a] = [0, 1, 2].map(self::int);
    let [w, v] = [3, 4].map(self::wide);
    let d = self::double(5);
    let main = vec![
        Instruction::Call {
            record: 2,
            arguments: vec![x],
            results: vec![y],
        },
        Instruction::Host {
            import: 1,
            arguments: Vec::new(),
            results: vec![w],
        },
        Instruction::GlobalGet { to: v, global: 0 },
        Instruction::Binary {
            op: Binary::Add,
            to: v,
            a: v,
            b: w,
        },
        Instruction::GlobalSet { global: 0, from: v },
        Instruction::Call {
            record: 1,
            arguments: vec![y],
            results: vec![a, d],
        },
        Instruction::Host {
            import: 0,
            arguments: vec![a],
            results: Vec::new(),
        },
        Instruction::Return(vec![a]),
    ];
    let pair = vec![
        Instruction::Convert {
            op: Convert::FloatS,
            to: d,
            from: x,
        },
        Instruction::Return(vec![x, d]),
    ];
    let twice = vec![
        Instruction::Binary {
            op: Binary::Mul,
            to: y,
            a: x,
            b: x,
        },
        Instruction::Return(vec![y]),
    ];
    let import = |name: &str, parameters, results| Import {
        name: name.into(),
        parameters,
        results,
    };
    let program = Program {
        entry: Some(0),
        records: vec![
            self::record("main", vec![x], vec![Type::I32], main),
            self::record("pair", vec![x], vec![Type::I32, Type::F64], pair),
            self::record("twice", vec![x], vec![Type::I32], twice),
        ],
        imports: vec![
            import("print", vec![Type::I32], Vec::new()),
            import("clock", Vec::new(), vec![Type::I64]),
        ],
        globals: vec![Value::I64(7), Value::F32(1.5_f32.to_bits())],
        pages: 1,
        data: vec![Data {
            at: 16,
            bytes: b"poly".to_vec(),
        }],
        hints: Vec::new(),
    };
    let (_, carried) = self::carry(&program).unwrap();
    assert_eq!(self::names(&carried), ["main", "pair", "twice"]);
    assert_eq!(
        (carried.entry, &carried.imports, &carried.globals),
        (program.entry, &program.imports, &program.globals)
    );
    assert_eq!((carried.pages, &carried.data), (1, &program.data));
    assert_eq!(carried.records[1].results, [Type::I32, Type::F64]);
    let main = &carried.records[0];
    assert!(self::holds(main, |each| matches!(
        each,
        Instruction::Call { record: 2, .. }
    )));
    assert!(self::holds(main, |each| matches!(
        each,
        Instruction::Call { record: 1, results, .. } if results.len() == 2
    )));
    for import in [0, 1] {
        assert!(self::holds(main, |each| matches!(
            each,
            Instruction::Host { import: k, .. } if *k == import
        )));
    }
    assert!(self::holds(main, |each| matches!(
        each,
        Instruction::GlobalGet { global: 0, .. }
    )));
    assert!(self::holds(main, |each| matches!(
        each,
        Instruction::GlobalSet { global: 0, .. }
    )));
}

#[test]
fn test_frontend_target_rows() {
    // Every complex row reaches the machine as the row it stands for, and
    // the C code declares each row under its label.
    let [to, from, count] = [0, 1, 2].map(self::wide);
    let [x, e, sum] = [3, 4, 5].map(self::double);
    let pages = self::int(6);
    let matrix = |address| Matrix {
        address,
        stride: count,
    };
    let gemm = Gemm {
        element: Type::F64,
        rows: count,
        columns: count,
        depth: count,
        a: matrix(to),
        b: matrix(from),
        c: matrix(to),
    };
    let body = vec![
        Instruction::MemoryCopy {
            to,
            from,
            length: count,
        },
        Instruction::Map {
            op: Unary::Sqrt,
            element: Type::F32,
            to,
            from,
            count,
        },
        Instruction::MemoryFill {
            to,
            value: pages,
            length: count,
        },
        Instruction::Zip {
            op: Binary::Mul,
            element: Type::F64,
            to,
            a: from,
            b: to,
            count,
        },
        Instruction::Reduce {
            op: Binary::Add,
            to: sum,
            from,
            count,
        },
        Instruction::Dot {
            to: sum,
            a: to,
            b: from,
            count,
        },
        Instruction::Axpy {
            alpha: x,
            x: from,
            y: to,
            count,
        },
        Instruction::Gemm(gemm),
        Instruction::Softmax {
            element: Type::F64,
            to,
            from,
            count,
        },
        Instruction::MemoryGrow { to: pages, pages },
        Instruction::MemorySize { to: pages },
        Instruction::Exp { to: e, from: x },
        Instruction::Binary {
            op: Binary::Add,
            to: e,
            a: e,
            b: sum,
        },
        Instruction::Return(vec![e]),
    ];
    let parameters = vec![to, from, count, x, pages];
    let record = self::record("rows", parameters, vec![Type::F64], body);
    let program = self::program(vec![record]);
    let (code, carried) = self::carry(&program).unwrap();
    assert!(code.contains("__asm__(\"polyasm.map.void.i32.i32.i64.i64.i64\")"));
    let rows: [fn(&Instruction) -> bool; 12] = [
        |each| matches!(each, Instruction::MemoryCopy { .. }),
        |each| matches!(each, Instruction::MemoryFill { .. }),
        |each| {
            matches!(
                each,
                Instruction::Map {
                    op: Unary::Sqrt,
                    element: Type::F32,
                    ..
                }
            )
        },
        |each| {
            matches!(
                each,
                Instruction::Zip {
                    op: Binary::Mul,
                    element: Type::F64,
                    ..
                }
            )
        },
        |each| {
            matches!(
                each,
                Instruction::Reduce {
                    op: Binary::Add,
                    ..
                }
            )
        },
        |each| matches!(each, Instruction::Dot { .. }),
        |each| matches!(each, Instruction::Axpy { .. }),
        |each| {
            matches!(
                each,
                Instruction::Gemm(Gemm {
                    element: Type::F64,
                    ..
                })
            )
        },
        |each| {
            matches!(
                each,
                Instruction::Softmax {
                    element: Type::F64,
                    ..
                }
            )
        },
        |each| matches!(each, Instruction::MemoryGrow { .. }),
        |each| matches!(each, Instruction::MemorySize { .. }),
        |each| matches!(each, Instruction::Exp { .. }),
    ];
    for row in rows {
        assert!(self::holds(&carried.records[0], row));
    }
}

#[test]
fn test_frontend_target_memory() {
    // Plain accesses reach any address, and atomic accesses, read-modify-
    // writes, exchanges and fences stay atomic.
    let address = self::wide(0);
    let [word, byte, old] = [1, 2, 3].map(self::int);
    let half = self::float(4);
    let at = |offset, bytes, atomic| Access {
        address,
        offset,
        bytes,
        atomic,
    };
    let body = vec![
        Instruction::Load {
            to: word,
            access: at(4, Bytes::Two, false),
            signed: true,
        },
        Instruction::Load {
            to: half,
            access: at(8, Bytes::Four, false),
            signed: false,
        },
        Instruction::Store {
            from: half,
            access: at(12, Bytes::Four, false),
        },
        Instruction::Atomic {
            op: Atomic::Add,
            to: old,
            access: at(0, Bytes::Four, true),
            value: word,
        },
        Instruction::Exchange {
            to: byte,
            access: at(16, Bytes::One, true),
            expected: word,
            replacement: old,
        },
        Instruction::Fence,
        Instruction::Load {
            to: word,
            access: at(20, Bytes::Four, true),
            signed: false,
        },
        Instruction::Store {
            from: byte,
            access: at(28, Bytes::One, true),
        },
        Instruction::Binary {
            op: Binary::Add,
            to: word,
            a: word,
            b: old,
        },
        Instruction::Return(vec![word]),
    ];
    let record = self::record("memory", vec![address], vec![Type::I32], body);
    let (_, carried) = self::carry(&self::program(vec![record])).unwrap();
    let record = &carried.records[0];
    for atomic in [false, true] {
        assert!(self::holds(record, |each| matches!(
            each,
            Instruction::Load { access, .. } if access.atomic == atomic
        )));
        assert!(self::holds(record, |each| matches!(
            each,
            Instruction::Store { access, .. } if access.atomic == atomic
        )));
    }
    assert!(self::holds(record, |each| matches!(
        each,
        Instruction::Atomic {
            op: Atomic::Add,
            ..
        }
    )));
    assert!(self::holds(record, |each| matches!(
        each,
        Instruction::Exchange { .. }
    )));
    assert!(self::holds(record, |each| *each == Instruction::Fence));
}

#[test]
fn test_frontend_target_traps() {
    // A division by zero and a truncation past its type stop at a trap on
    // every machine.
    let [a, b, c] = [0, 1, 2].map(self::int);
    let x = self::float(3);
    let body = vec![
        Instruction::Binary {
            op: Binary::DivS,
            to: c,
            a,
            b,
        },
        Instruction::Convert {
            op: Convert::TruncS,
            to: a,
            from: x,
        },
        Instruction::Binary {
            op: Binary::Add,
            to: c,
            a: c,
            b: a,
        },
        Instruction::Return(vec![c]),
    ];
    let parameters = vec![a, b, x];
    let record = self::record("divide", parameters, vec![Type::I32], body);
    let (_, carried) = self::carry(&self::program(vec![record])).unwrap();
    let record = &carried.records[0];
    assert!(self::holds(record, |each| *each == Instruction::Trap));
    assert!(self::holds(record, |each| matches!(
        each,
        Instruction::Binary {
            op: Binary::DivS,
            ..
        }
    )));
    assert!(self::holds(record, |each| matches!(
        each,
        Instruction::Convert {
            op: Convert::TruncS,
            ..
        }
    )));
}

#[test]
fn test_frontend_target_control() {
    // A switch, a select, a call through a register and a count of leading
    // zeros reach the machine as themselves.
    let [i, x, y, f] = [0, 1, 2, 3].map(self::int);
    let body = vec![
        Instruction::Switch {
            index: i,
            targets: vec![Label(4), Label(5), Label(6)],
            default: Label(7),
        },
        Instruction::Label(Label(4)),
        Instruction::Select {
            to: x,
            condition: y,
            then: x,
            otherwise: f,
        },
        Instruction::Return(vec![x]),
        Instruction::Label(Label(5)),
        Instruction::CallIndirect {
            callee: f,
            arguments: vec![x],
            results: vec![y],
        },
        Instruction::Return(vec![y]),
        Instruction::Label(Label(6)),
        Instruction::Unary {
            op: Unary::Clz,
            to: x,
            from: y,
        },
        Instruction::Branch {
            condition: x,
            to: Label(4),
        },
        Instruction::Label(Label(7)),
        Instruction::Return(vec![f]),
    ];
    let parameters = vec![i, x, y, f];
    let record = self::record("control", parameters, vec![Type::I32], body);
    let (_, carried) = self::carry(&self::program(vec![record])).unwrap();
    let rows: [fn(&Instruction) -> bool; 5] = [
        |each| matches!(each, Instruction::Switch { .. }),
        |each| matches!(each, Instruction::Select { .. }),
        |each| matches!(each, Instruction::CallIndirect { .. }),
        |each| matches!(each, Instruction::Branch { .. }),
        |each| matches!(each, Instruction::Unary { op: Unary::Clz, .. }),
    ];
    for row in rows {
        assert!(self::holds(&carried.records[0], row));
    }
}

#[test]
fn test_frontend_target_floats() {
    // Float operations keep their WebAssembly answers, and a record answers
    // several values of several types.
    let [x, y, z] = [0, 1, 2].map(self::double);
    let i = self::wide(3);
    let flag = self::int(4);
    let body = vec![
        Instruction::Binary {
            op: Binary::Min,
            to: z,
            a: x,
            b: y,
        },
        Instruction::Binary {
            op: Binary::Copysign,
            to: z,
            a: z,
            b: x,
        },
        Instruction::Unary {
            op: Unary::Sqrt,
            to: z,
            from: z,
        },
        Instruction::Unary {
            op: Unary::Nearest,
            to: z,
            from: z,
        },
        Instruction::Convert {
            op: Convert::TruncSatS,
            to: i,
            from: z,
        },
        Instruction::Convert {
            op: Convert::FloatU,
            to: y,
            from: i,
        },
        Instruction::Compare {
            op: Compare::Lt,
            to: flag,
            a: x,
            b: y,
        },
        Instruction::Return(vec![y, flag]),
    ];
    let results = vec![Type::F64, Type::I32];
    let record = self::record("floats", vec![x, y], results.clone(), body);
    let (_, carried) = self::carry(&self::program(vec![record])).unwrap();
    let record = &carried.records[0];
    assert_eq!(record.results, results);
    let rows: [fn(&Instruction) -> bool; 4] = [
        |each| {
            matches!(
                each,
                Instruction::Binary {
                    op: Binary::Copysign,
                    ..
                }
            )
        },
        |each| {
            matches!(
                each,
                Instruction::Unary {
                    op: Unary::Sqrt,
                    ..
                }
            )
        },
        |each| {
            matches!(
                each,
                Instruction::Unary {
                    op: Unary::Nearest,
                    ..
                }
            )
        },
        |each| {
            matches!(
                each,
                Instruction::Convert {
                    op: Convert::FloatU,
                    ..
                }
            )
        },
    ];
    for row in rows {
        assert!(self::holds(record, row));
    }
}

#[test]
fn test_frontend_target_stops() {
    // A landing the record names zero times stops as invalid data, and an
    // operation outside the type of its registers as unsupported.
    let (x, h) = (self::int(0), self::float(1));
    let cases = [
        (Instruction::Jump(Label(9)), ErrorKind::InvalidData),
        (
            Instruction::Unary {
                op: Unary::Neg,
                to: x,
                from: x,
            },
            ErrorKind::Unsupported,
        ),
        (
            Instruction::Compare {
                op: Compare::LtS,
                to: x,
                a: h,
                b: h,
            },
            ErrorKind::Unsupported,
        ),
    ];
    for (row, kind) in cases {
        let record = self::record("stop", vec![x, h], Vec::new(), vec![row]);
        let stop = self::carry(&self::program(vec![record])).unwrap_err();
        assert_eq!(*stop.kind(), kind);
    }
}

/// Answers the program the frontend of `language` reads from `source`.
fn translate(language: &str, source: &str) -> Program {
    CFrontend::from(language)
        .translate(source.as_bytes())
        .unwrap()
}

/// Carries `program` through C onto the PolyASM machine ahead of time, and
/// answers the C code and the image the machine writes.
fn carry(program: &Program) -> Result<(String, Program)> {
    let frontend = CFrontend::default();
    let mut machine = PolyasmMachine::default();
    let mut machines: [&mut dyn Machine; 1] = [&mut machine];
    let compile = Compile {
        program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    };
    frontend.target(&AotBackend, compile)?;
    Ok((String::from(&frontend), decode(&Vec::<u8>::from(&machine))?))
}

/// Answers `true` where an instruction of `record` meets `row`.
fn holds(record: &Record, row: impl Fn(&Instruction) -> bool) -> bool {
    record.body.iter().any(row)
}

/// Answers the names of the records of `program`.
fn names(program: &Program) -> Vec<&str> {
    program
        .records
        .iter()
        .map(|each| each.name.as_str())
        .collect()
}

/// Answers a program of `records`.
fn program(records: Vec<Record>) -> Program {
    Program {
        records,
        ..Program::default()
    }
}

/// Answers a record of `name` over `parameters`.
fn record(
    name: &str,
    parameters: Vec<Register>,
    results: Vec<Type>,
    body: Vec<Instruction>,
) -> Record {
    Record {
        name: name.into(),
        parameters,
        results,
        body,
    }
}

/// Answers the 32-bit integer register `index`.
const fn int(index: u32) -> Register {
    Register {
        index,
        ty: Type::I32,
    }
}

/// Answers the 64-bit integer register `index`.
const fn wide(index: u32) -> Register {
    Register {
        index,
        ty: Type::I64,
    }
}

/// Answers the 32-bit float register `index`.
const fn float(index: u32) -> Register {
    Register {
        index,
        ty: Type::F32,
    }
}

/// Answers the 64-bit float register `index`.
const fn double(index: u32) -> Register {
    Register {
        index,
        ty: Type::F64,
    }
}
