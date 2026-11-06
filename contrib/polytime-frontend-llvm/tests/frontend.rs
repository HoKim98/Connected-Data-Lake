use ::polyasm_format::decode;
use ::polytime_backend_aot::AotBackend;
use ::polytime_core::{
    backend::Compile,
    frontend::Frontend,
    ir::{
        Access, Binary, Bytes, Compare, Convert, Data, Gemm, Import,
        Instruction, Label, Matrix, Program, Record, Register, Type, Unary,
        Value,
    },
    machine::Machine,
};
use ::polytime_frontend_llvm::LlvmFrontend;
use ::polytime_machine_polyasm::PolyasmMachine;
use ::wasm_direct_core::error::ErrorKind;

#[test]
fn test_frontend_language() {
    assert_eq!(LlvmFrontend.language(), "llvm");
}

#[test]
fn test_frontend_translate_arithmetic() {
    // A narrow integer keeps zero upper bits after every operation that
    // carries past its width.
    let program = self::translate(
        "define i32 @add(i32 %a, i32 %b) {
           %c = add i32 %a, %b
           ret i32 %c
         }
         define i8 @product(i8 %a, i8 %b) {
           %c = mul i8 %a, %b
           ret i8 %c
         }",
    );
    let [a, b, c, mask] = [0, 1, 2, 4].map(self::int);
    let add = Instruction::Binary {
        op: Binary::Add,
        to: c,
        a,
        b,
    };
    let product = Instruction::Binary {
        op: Binary::Mul,
        to: c,
        a,
        b,
    };
    let cut = Instruction::Binary {
        op: Binary::And,
        to: c,
        a: c,
        b: mask,
    };
    let records = vec![
        self::record(
            "add",
            vec![a, b],
            vec![Type::I32],
            vec![
                Instruction::Label(Label(3)),
                add,
                Instruction::Return(vec![c]),
            ],
        ),
        self::record(
            "product",
            vec![a, b],
            vec![Type::I32],
            vec![
                Instruction::Label(Label(3)),
                product,
                Instruction::Const {
                    to: mask,
                    value: Value::I32(0xff),
                },
                cut,
                Instruction::Return(vec![c]),
            ],
        ),
    ];
    assert_eq!(
        program,
        Program {
            records,
            ..Program::default()
        }
    );
}

#[test]
fn test_frontend_translate_loop() {
    // Each transfer into a block of phis lands on a stub that copies every
    // incoming value aside first, and then into its phi.
    let program = self::translate(
        "define i32 @sum(i32 %n) {
         entry:
           br label %loop
         loop:
           %i = phi i32 [0, %entry], [%next, %loop]
           %s = phi i32 [0, %entry], [%t, %loop]
           %t = add i32 %s, %i
           %next = add i32 %i, 1
           %done = icmp eq i32 %next, %n
           br i1 %done, label %exit, label %loop
         exit:
           ret i32 %t
         }",
    );
    let r = self::int;
    let mv = |to, from| Instruction::Move {
        to: r(to),
        from: r(from),
    };
    let constant = |to, value| Instruction::Const {
        to: r(to),
        value: Value::I32(value),
    };
    let add = |to, a, b| Instruction::Binary {
        op: Binary::Add,
        to: r(to),
        a: r(a),
        b: r(b),
    };
    let body = vec![
        Instruction::Label(Label(6)),
        Instruction::Jump(Label(7)),
        Instruction::Label(Label(7)),
        constant(8, 0),
        mv(9, 8),
        constant(10, 0),
        mv(11, 10),
        mv(1, 9),
        mv(2, 11),
        Instruction::Jump(Label(12)),
        Instruction::Label(Label(12)),
        add(3, 2, 1),
        constant(13, 1),
        add(4, 1, 13),
        Instruction::Compare {
            op: Compare::Eq,
            to: r(5),
            a: r(4),
            b: r(0),
        },
        Instruction::Branch {
            condition: r(5),
            to: Label(14),
        },
        Instruction::Jump(Label(15)),
        Instruction::Label(Label(15)),
        mv(16, 4),
        mv(17, 3),
        mv(1, 16),
        mv(2, 17),
        Instruction::Jump(Label(12)),
        Instruction::Label(Label(14)),
        Instruction::Return(vec![r(3)]),
    ];
    let sum = self::record("sum", vec![r(0)], vec![Type::I32], body);
    assert_eq!(program.records, [sum]);
}

#[test]
fn test_frontend_translate_memory() {
    // The data lies from address 1024 on, a zero datum takes zero bytes of
    // the image, the stack follows the data, and a frame takes its bytes from
    // the stack pointer at entry and gives them back at each return.
    let program = self::translate(
        "@table = global [2 x i32] [i32 7, i32 9]
         @empty = global [4 x i8] zeroinitializer
         @self = global ptr @table
         define i32 @main() {
           %slot = alloca i32
           store i32 5, ptr %slot
           %v = load i32, ptr %slot
           ret i32 %v
         }",
    );
    let r = self::int;
    let word = |address| Access {
        address: r(address),
        offset: 0,
        bytes: Bytes::Four,
        atomic: false,
    };
    let binary = |op, to, a, b| Instruction::Binary {
        op,
        to: r(to),
        a: r(a),
        b: r(b),
    };
    let constant = |to, value| Instruction::Const {
        to: r(to),
        value: Value::I32(value),
    };
    let body = vec![
        Instruction::GlobalGet {
            to: r(2),
            global: 0,
        },
        constant(3, 16),
        binary(Binary::Sub, 2, 2, 3),
        Instruction::GlobalSet {
            global: 0,
            from: r(2),
        },
        constant(4, 0),
        binary(Binary::Add, 0, 2, 4),
        Instruction::Label(Label(5)),
        constant(6, 5),
        Instruction::Store {
            from: r(6),
            access: word(0),
        },
        Instruction::Load {
            to: r(1),
            access: word(0),
            signed: false,
        },
        constant(7, 16),
        binary(Binary::Add, 8, 2, 7),
        Instruction::GlobalSet {
            global: 0,
            from: r(8),
        },
        Instruction::Return(vec![r(1)]),
    ];
    let main = self::record("main", Vec::new(), vec![Type::I32], body);
    let data = vec![
        Data {
            at: 1024,
            bytes: vec![7, 0, 0, 0, 9, 0, 0, 0],
        },
        Data {
            at: 1036,
            bytes: vec![0, 4, 0, 0],
        },
    ];
    assert_eq!(
        program,
        Program {
            entry: Some(0),
            records: vec![main],
            globals: vec![Value::I32(1040 + (1 << 20))],
            pages: 17,
            data,
            ..Program::default()
        }
    );
}

#[test]
fn test_frontend_translate_calls() {
    // A defined function is a record, a declared one an import, and the
    // address of a function its ordinal plus one.
    let program = self::translate(
        "declare i32 @print(i32)
         define i32 @twice(i32 %x) {
           %y = call i32 @print(i32 %x)
           ret i32 %y
         }
         define i32 @apply(ptr %f) {
           %a = call i32 @twice(i32 1)
           %b = call i32 %f(i32 %a)
           %c = add i32 %b, ptrtoint (ptr @twice to i32)
           ret i32 %c
         }",
    );
    let r = self::int;
    let one = |to| Instruction::Const {
        to: r(to),
        value: Value::I32(1),
    };
    let twice = vec![
        Instruction::Label(Label(2)),
        Instruction::Host {
            import: 0,
            arguments: vec![r(0)],
            results: vec![r(1)],
        },
        Instruction::Return(vec![r(1)]),
    ];
    let apply = vec![
        Instruction::Label(Label(4)),
        one(5),
        Instruction::Call {
            record: 0,
            arguments: vec![r(5)],
            results: vec![r(1)],
        },
        one(6),
        Instruction::Binary {
            op: Binary::Sub,
            to: r(7),
            a: r(0),
            b: r(6),
        },
        Instruction::CallIndirect {
            callee: r(7),
            arguments: vec![r(1)],
            results: vec![r(2)],
        },
        one(8),
        Instruction::Binary {
            op: Binary::Add,
            to: r(3),
            a: r(2),
            b: r(8),
        },
        Instruction::Return(vec![r(3)]),
    ];
    let records = vec![
        self::record("twice", vec![r(0)], vec![Type::I32], twice),
        self::record("apply", vec![r(0)], vec![Type::I32], apply),
    ];
    let print = Import {
        name: "print".into(),
        parameters: vec![Type::I32],
        results: vec![Type::I32],
    };
    assert_eq!(
        program,
        Program {
            records,
            imports: vec![print],
            ..Program::default()
        }
    );
}

#[test]
fn test_frontend_translate_switch() {
    // Dense cases take one table and sparse ones a chain of comparisons.
    let text = |second| {
        format!(
            "define i32 @pick(i32 %x) {{
             entry:
               switch i32 %x, label %other [i32 1, label %one
                                            i32 {second}, label %two]
             one:
               ret i32 10
             two:
               ret i32 20
             other:
               ret i32 0
             }}"
        )
    };
    let r = self::int;
    let constant = |to, value| Instruction::Const {
        to: r(to),
        value: Value::I32(value),
    };
    let tail = [
        Instruction::Label(Label(3)),
        constant(7, 10),
        Instruction::Return(vec![r(7)]),
        Instruction::Label(Label(4)),
        constant(8, 20),
        Instruction::Return(vec![r(8)]),
        Instruction::Label(Label(2)),
        constant(9, 0),
        Instruction::Return(vec![r(9)]),
    ];
    let mut table = vec![
        Instruction::Label(Label(1)),
        constant(5, 1),
        Instruction::Binary {
            op: Binary::Sub,
            to: r(6),
            a: r(0),
            b: r(5),
        },
        Instruction::Switch {
            index: r(6),
            targets: vec![Label(3), Label(4)],
            default: Label(2),
        },
    ];
    table.extend_from_slice(&tail);
    let program = self::translate(&text(2));
    assert_eq!(program.records[0].body, table);
    let mut chain = vec![Instruction::Label(Label(1))];
    for (value, flag, to) in [(1, 6, 3), (1000, 8, 4)] {
        chain.push(constant(flag - 1, value));
        chain.push(Instruction::Compare {
            op: Compare::Eq,
            to: r(flag),
            a: r(0),
            b: r(flag - 1),
        });
        chain.push(Instruction::Branch {
            condition: r(flag),
            to: Label(to),
        });
    }
    chain.push(Instruction::Jump(Label(2)));
    let program = self::translate(&text(1000));
    assert_eq!(program.records[0].body[..chain.len()], chain);
}

#[test]
fn test_frontend_translate_rows() {
    // The intrinsics of LLVM and the declarations named `polyasm.<row>`
    // spell the complex rows of PolyASM IR.
    let program = self::translate(
        "declare void @\"polyasm.map\"(i32, i32, ptr, ptr, i32)
         declare i32 @\"polyasm.memory_size\"()
         define float @rows(ptr %to, ptr %from, i32 %count, float %x) {
           call void @llvm.memmove.p0.p0.i32(ptr %to, ptr %from, i32 %count,
                                              i1 false)
           call void @\"polyasm.map\"(i32 9, i32 2, ptr %to, ptr %from,
                                      i32 %count)
           %e = call float @llvm.exp.f32(float %x)
           %n = call i32 @\"polyasm.memory_size\"()
           ret float %e
         }",
    );
    let [to, from, count, pages] = [0, 1, 2, 5].map(self::int);
    let [x, e] = [3, 4].map(self::float);
    let body = vec![
        Instruction::Label(Label(6)),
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
        Instruction::Exp { to: e, from: x },
        Instruction::MemorySize { to: pages },
        Instruction::Return(vec![e]),
    ];
    let parameters = vec![to, from, count, x];
    let rows = self::record("rows", parameters, vec![Type::F32], body);
    assert_eq!(program.records, [rows]);
}

#[test]
fn test_frontend_translate_stops() {
    // Text outside the grammar of LLVM stops as invalid data, and a construct
    // outside PolyASM IR as unsupported.
    let cases = [
        ("define i32 @f(", ErrorKind::InvalidData),
        (
            "define i128 @f(i128 %a) { ret i128 %a }",
            ErrorKind::Unsupported,
        ),
        (
            "define double @f(double %a) {
               %b = frem double %a, %a
               ret double %b
             }",
            ErrorKind::Unsupported,
        ),
        (
            "define double @f(double %a) {
               %b = call double @llvm.sin.f64(double %a)
               ret double %b
             }",
            ErrorKind::Unsupported,
        ),
        (
            "define void @f(i32 %n) {
               %slot = alloca i8, i32 %n
               ret void
             }",
            ErrorKind::Unsupported,
        ),
        (
            "declare void @\"polyasm.softmax\"(i32, i32, i32, i32)
             define void @f(i32 %a) {
               call void @\"polyasm.softmax\"(i32 9, i32 %a, i32 %a, i32 %a)
               ret void
             }",
            ErrorKind::InvalidData,
        ),
    ];
    for (text, kind) in cases {
        let stop = LlvmFrontend.translate(text.as_bytes()).unwrap_err();
        assert_eq!(*stop.kind(), kind, "{text}");
    }
}

#[test]
fn test_frontend_target_folds() {
    // LLVM folds the constants of a record before the machine writes it.
    let [a, b, c] = [0, 1, 2].map(self::int);
    let constant = |to, value| Instruction::Const {
        to,
        value: Value::I32(value),
    };
    let body = vec![
        constant(a, 2),
        constant(b, 3),
        Instruction::Binary {
            op: Binary::Add,
            to: c,
            a,
            b,
        },
        Instruction::Return(vec![c]),
    ];
    let program = Program {
        records: vec![self::record("five", Vec::new(), vec![Type::I32], body)],
        ..Program::default()
    };
    let five = vec![
        Instruction::Label(Label(0)),
        constant(b, 5),
        Instruction::Return(vec![b]),
    ];
    let carried = self::carry(&program).unwrap();
    assert_eq!(
        carried.records,
        [self::record("five", Vec::new(), vec![Type::I32], five)]
    );
}

#[test]
fn test_frontend_target_keeps() {
    // The imports, globals, data, pages, entry and record names stand as the
    // program holds them, and so do its calls of imports and its globals.
    let [x, y] = [0, 1].map(self::int);
    let [g, h] = [2, 3].map(self::wide);
    let body = vec![
        Instruction::Host {
            import: 0,
            arguments: vec![x],
            results: vec![y],
        },
        Instruction::GlobalGet { to: g, global: 0 },
        Instruction::Binary {
            op: Binary::Add,
            to: h,
            a: g,
            b: g,
        },
        Instruction::GlobalSet { global: 0, from: h },
        Instruction::Return(vec![y]),
    ];
    let tick = Import {
        name: "tick".into(),
        parameters: vec![Type::I32],
        results: vec![Type::I32],
    };
    let program = Program {
        entry: Some(0),
        records: vec![self::record("main", vec![x], vec![Type::I32], body)],
        imports: vec![tick],
        globals: vec![Value::I64(7)],
        pages: 1,
        data: vec![Data {
            at: 16,
            bytes: b"poly".to_vec(),
        }],
    };
    let carried = self::carry(&program).unwrap();
    let body = &carried.records[0].body;
    assert_eq!(carried.records[0].name, "main");
    assert_eq!(carried.records[0].results, [Type::I32]);
    assert_eq!(
        (carried.entry, &carried.imports, &carried.globals),
        (program.entry, &program.imports, &program.globals)
    );
    assert_eq!((carried.pages, &carried.data), (1, &program.data));
    assert!(
        body.iter()
            .any(|each| matches!(each, Instruction::Host { import: 0, .. }))
    );
    assert!(
        body.iter().any(|each| matches!(
            each,
            Instruction::GlobalGet { global: 0, .. }
        ))
    );
    assert!(
        body.iter().any(|each| matches!(
            each,
            Instruction::GlobalSet { global: 0, .. }
        ))
    );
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
    let program = Program {
        records: vec![self::record(
            "divide",
            parameters,
            vec![Type::I32],
            body,
        )],
        ..Program::default()
    };
    let carried = self::carry(&program).unwrap();
    let body = &carried.records[0].body;
    assert!(body.contains(&Instruction::Trap));
    assert!(body.iter().any(|each| matches!(
        each,
        Instruction::Binary {
            op: Binary::DivS,
            ..
        }
    )));
    assert!(body.iter().any(|each| matches!(
        each,
        Instruction::Convert {
            op: Convert::TruncS,
            ..
        }
    )));
}

#[test]
fn test_frontend_target_rows() {
    // Every complex row reaches the machine as the row it stands for.
    let [to, from, count, two] = [0, 1, 2, 5].map(self::int);
    let [x, e] = [3, 4].map(self::float);
    let matrix = |address| Matrix {
        address,
        stride: two,
    };
    let gemm = Gemm {
        element: Type::F64,
        rows: two,
        columns: two,
        depth: two,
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
        Instruction::Const {
            to: two,
            value: Value::I32(2),
        },
        Instruction::Gemm(gemm),
        Instruction::Exp { to: e, from: x },
        Instruction::MemorySize { to: count },
        Instruction::Return(vec![e]),
    ];
    let parameters = vec![to, from, count, x];
    let program = Program {
        records: vec![self::record("rows", parameters, vec![Type::F32], body)],
        ..Program::default()
    };
    let carried = self::carry(&program).unwrap();
    let body = &carried.records[0].body;
    let found = |row: fn(&Instruction) -> bool| body.iter().any(row);
    assert!(found(|each| matches!(each, Instruction::MemoryCopy { .. })));
    assert!(found(|each| matches!(
        each,
        Instruction::Map {
            op: Unary::Sqrt,
            element: Type::F32,
            ..
        }
    )));
    assert!(found(|each| matches!(
        each,
        Instruction::Gemm(Gemm {
            element: Type::F64,
            ..
        })
    )));
    assert!(found(|each| matches!(each, Instruction::Exp { .. })));
    assert!(found(|each| matches!(each, Instruction::MemorySize { .. })));
}

#[test]
fn test_frontend_target_round_trip() {
    // A program the source direction reads carries on to the target.
    let program = self::translate(
        "define i32 @main(i32 %n) {
         entry:
           br label %loop
         loop:
           %i = phi i32 [0, %entry], [%next, %loop]
           %next = add i32 %i, 1
           %done = icmp uge i32 %next, %n
           br i1 %done, label %exit, label %loop
         exit:
           ret i32 %next
         }",
    );
    let carried = self::carry(&program).unwrap();
    assert_eq!(carried.entry, Some(0));
    assert_eq!(carried.records[0].name, "main");
    assert_eq!(carried.records[0].results, [Type::I32]);
}

#[test]
fn test_frontend_target_stops() {
    // A landing the record names zero times stops as invalid data, and an
    // import outside the program as invalid input.
    let x = self::int(0);
    let host = Instruction::Host {
        import: 3,
        arguments: vec![x],
        results: Vec::new(),
    };
    let cases = [
        (Instruction::Jump(Label(9)), ErrorKind::InvalidData),
        (host, ErrorKind::InvalidInput),
    ];
    for (row, kind) in cases {
        let body = vec![row];
        let program = Program {
            records: vec![self::record("stop", vec![x], Vec::new(), body)],
            ..Program::default()
        };
        assert_eq!(*self::carry(&program).unwrap_err().kind(), kind);
    }
}

/// Answers the program of `text`, a module of 32-bit addresses.
fn translate(text: &str) -> Program {
    let text = format!("target datalayout = \"e-p:32:32\"\n{text}");
    LlvmFrontend.translate(text.as_bytes()).unwrap()
}

/// Carries `program` through LLVM onto the PolyASM machine ahead of time,
/// and answers the image the machine writes.
fn carry(program: &Program) -> ::wasm_direct_core::result::Result<Program> {
    let mut machine = PolyasmMachine::default();
    let mut machines: [&mut dyn Machine; 1] = [&mut machine];
    let compile = Compile {
        program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    };
    LlvmFrontend.target(&AotBackend, compile)?;
    decode(&Vec::<u8>::from(&machine))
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
