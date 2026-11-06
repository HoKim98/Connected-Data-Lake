use ::polyasm_format::decode;
use ::polytime_backend_aot::AotBackend;
use ::polytime_core::{
    backend::Compile,
    frontend::Frontend,
    ir::{
        Access, Atomic, Binary, Bytes, Compare, Convert, Gemm, Import,
        Instruction, Label, Matrix, Program, Record, Register, Type, Unary,
        Value,
    },
    machine::Machine,
};
use ::polytime_frontend_cranelift::CraneliftFrontend;
use ::polytime_machine_polyasm::PolyasmMachine;
use ::wasm_direct_core::error::ErrorKind;

#[test]
fn test_frontend_language() {
    assert_eq!(CraneliftFrontend.language(), "cranelift");
}

#[test]
fn test_frontend_translate_arithmetic() {
    // A narrow integer keeps zero upper bits after every operation that
    // carries past its width.
    let program = self::translate(
        "function %add(i32, i32) -> i32 {
         block0(v0: i32, v1: i32):
             v2 = iadd v0, v1
             return v2
         }
         function %product(i8, i8) -> i8 {
         block0(v0: i8, v1: i8):
             v2 = imul v0, v1
             return v2
         }",
    );
    let [a, b, c, mask] = [0, 1, 2, 3].map(self::int);
    let binary = |op, to, a, b| Instruction::Binary { op, to, a, b };
    let records = vec![
        self::record(
            "add",
            vec![a, b],
            vec![Type::I32],
            vec![
                Instruction::Label(Label(0)),
                binary(Binary::Add, c, a, b),
                Instruction::Return(vec![c]),
            ],
        ),
        self::record(
            "product",
            vec![a, b],
            vec![Type::I32],
            vec![
                Instruction::Label(Label(0)),
                binary(Binary::Mul, c, a, b),
                Instruction::Const {
                    to: mask,
                    value: Value::I32(0xff),
                },
                binary(Binary::And, c, c, mask),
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
    // Each edge carrying arguments lands on a stub that copies every
    // argument aside first, and then into the parameters of its block.
    let program = self::translate(
        "function %sum(i32) -> i32 {
         block0(v0: i32):
             v1 = iconst.i32 0
             jump block1(v1, v1)
         block1(v2: i32, v3: i32):
             v4 = iadd v3, v2
             v5 = iconst.i32 1
             v6 = iadd v2, v5
             v7 = icmp eq v6, v0
             brif v7, block2, block1(v6, v4)
         block2:
             return v4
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
        Instruction::Label(Label(0)),
        constant(1, 0),
        Instruction::Jump(Label(8)),
        Instruction::Label(Label(8)),
        mv(9, 1),
        mv(10, 1),
        mv(2, 9),
        mv(3, 10),
        Instruction::Jump(Label(1)),
        Instruction::Label(Label(1)),
        add(4, 3, 2),
        constant(5, 1),
        add(6, 2, 5),
        Instruction::Compare {
            op: Compare::Eq,
            to: r(7),
            a: r(6),
            b: r(0),
        },
        Instruction::Branch {
            condition: r(7),
            to: Label(2),
        },
        Instruction::Jump(Label(11)),
        Instruction::Label(Label(11)),
        mv(12, 6),
        mv(13, 4),
        mv(2, 12),
        mv(3, 13),
        Instruction::Jump(Label(1)),
        Instruction::Label(Label(2)),
        Instruction::Return(vec![r(4)]),
    ];
    let sum = self::record("sum", vec![r(0)], vec![Type::I32], body);
    assert_eq!(program.records, [sum]);
}

#[test]
fn test_frontend_translate_memory() {
    // The function named `main` is the entry, and a frame takes the bytes
    // of its slots from the stack pointer at entry and gives them back at
    // each return, over a stack of 1 MiB from address 1024 on.
    let program = self::translate(
        "function %main() -> i32 {
             ss0 = explicit_slot 4
         block0:
             v0 = stack_addr.i64 ss0
             v1 = iconst.i32 5
             store v1, v0
             v2 = load.i32 v0
             return v2
         }",
    );
    let (r, w) = (self::int, self::wide);
    let word = Access {
        address: w(0),
        offset: 0,
        bytes: Bytes::Four,
        atomic: false,
    };
    let wide = |to, value| Instruction::Const {
        to: w(to),
        value: Value::I64(value),
    };
    let binary = |op, to, a, b| Instruction::Binary {
        op,
        to: w(to),
        a: w(a),
        b: w(b),
    };
    let body = vec![
        Instruction::GlobalGet {
            to: w(3),
            global: 0,
        },
        wide(4, 16),
        binary(Binary::Sub, 3, 3, 4),
        Instruction::GlobalSet {
            global: 0,
            from: w(3),
        },
        Instruction::Label(Label(0)),
        wide(5, 0),
        binary(Binary::Add, 0, 3, 5),
        Instruction::Const {
            to: r(1),
            value: Value::I32(5),
        },
        Instruction::Store {
            from: r(1),
            access: word,
        },
        Instruction::Load {
            to: r(2),
            access: word,
            signed: false,
        },
        wide(6, 16),
        binary(Binary::Add, 7, 3, 6),
        Instruction::GlobalSet {
            global: 0,
            from: w(7),
        },
        Instruction::Return(vec![r(2)]),
    ];
    let main = self::record("main", Vec::new(), vec![Type::I32], body);
    assert_eq!(
        program,
        Program {
            entry: Some(0),
            records: vec![main],
            globals: vec![Value::I64(1024 + (1 << 20))],
            pages: 17,
            ..Program::default()
        }
    );
}

#[test]
fn test_frontend_translate_calls() {
    // A defined function is a record, any other name an import, and the
    // address of a function its ordinal plus one.
    let program = self::translate(
        "function %twice(i32) -> i32 {
             fn0 = %print(i32) -> i32
         block0(v0: i32):
             v1 = call fn0(v0)
             return v1
         }
         function %apply(i64) -> i32 {
             sig0 = (i32) -> i32
             fn0 = %twice(i32) -> i32
         block0(v0: i64):
             v1 = iconst.i32 1
             v2 = call fn0(v1)
             v3 = call_indirect sig0, v0(v2)
             v4 = func_addr.i64 fn0
             v5 = ireduce.i32 v4
             v6 = iadd v3, v5
             return v6
         }",
    );
    let (r, w) = (self::int, self::wide);
    let twice = vec![
        Instruction::Label(Label(0)),
        Instruction::Host {
            import: 0,
            arguments: vec![r(0)],
            results: vec![r(1)],
        },
        Instruction::Return(vec![r(1)]),
    ];
    let one = |to| Instruction::Const {
        to: w(to),
        value: Value::I64(1),
    };
    let apply = vec![
        Instruction::Label(Label(0)),
        Instruction::Const {
            to: r(1),
            value: Value::I32(1),
        },
        Instruction::Call {
            record: 0,
            arguments: vec![r(1)],
            results: vec![r(2)],
        },
        one(7),
        Instruction::Binary {
            op: Binary::Sub,
            to: w(8),
            a: w(0),
            b: w(7),
        },
        Instruction::CallIndirect {
            callee: w(8),
            arguments: vec![r(2)],
            results: vec![r(3)],
        },
        one(4),
        Instruction::Convert {
            op: Convert::Wrap,
            to: r(5),
            from: w(4),
        },
        Instruction::Binary {
            op: Binary::Add,
            to: r(6),
            a: r(3),
            b: r(5),
        },
        Instruction::Return(vec![r(6)]),
    ];
    let records = vec![
        self::record("twice", vec![r(0)], vec![Type::I32], twice),
        self::record("apply", vec![w(0)], vec![Type::I32], apply),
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
    // A table takes the landings of its edges, a stub for the edge that
    // carries arguments.
    let program = self::translate(
        "function %pick(i32) -> i32 {
         block0(v0: i32):
             br_table v0, block3, [block1, block2(v0)]
         block1:
             v1 = iconst.i32 10
             return v1
         block2(v2: i32):
             return v2
         block3:
             v3 = iconst.i32 0
             return v3
         }",
    );
    let r = self::int;
    let constant = |to, value| Instruction::Const {
        to: r(to),
        value: Value::I32(value),
    };
    let body = vec![
        Instruction::Label(Label(0)),
        Instruction::Switch {
            index: r(0),
            targets: vec![Label(1), Label(4)],
            default: Label(3),
        },
        Instruction::Label(Label(4)),
        Instruction::Move {
            to: r(5),
            from: r(0),
        },
        Instruction::Move {
            to: r(2),
            from: r(5),
        },
        Instruction::Jump(Label(2)),
        Instruction::Label(Label(1)),
        constant(1, 10),
        Instruction::Return(vec![r(1)]),
        Instruction::Label(Label(2)),
        Instruction::Return(vec![r(2)]),
        Instruction::Label(Label(3)),
        constant(3, 0),
        Instruction::Return(vec![r(3)]),
    ];
    assert_eq!(program.records[0].body, body);
}

#[test]
fn test_frontend_translate_narrow() {
    // A narrow integer takes its sign before the operations that read it,
    // a shift keeps its amount below the width, and a signed load keeps
    // zero bits above the width of its value.
    let program = self::translate(
        "function %narrow(i8, i8, i64) -> i8 {
         block0(v0: i8, v1: i8, v2: i64):
             v3 = sdiv v0, v1
             v4 = icmp slt v3, v1
             v5 = sload8.i16 v2+4
             v6 = sextend.i32 v5
             v7 = ishl v0, v1
             return v3
         }",
    );
    let r = self::int;
    let unary = |op, to, from| Instruction::Unary {
        op,
        to: r(to),
        from: r(from),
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
        Instruction::Label(Label(0)),
        unary(Unary::Extend8S, 8, 0),
        unary(Unary::Extend8S, 9, 1),
        binary(Binary::DivS, 3, 8, 9),
        constant(10, 0xff),
        binary(Binary::And, 3, 3, 10),
        unary(Unary::Extend8S, 11, 3),
        unary(Unary::Extend8S, 12, 1),
        Instruction::Compare {
            op: Compare::LtS,
            to: r(4),
            a: r(11),
            b: r(12),
        },
        Instruction::Load {
            to: r(5),
            access: Access {
                address: self::wide(2),
                offset: 4,
                bytes: Bytes::One,
                atomic: false,
            },
            signed: true,
        },
        constant(13, 0xffff),
        binary(Binary::And, 5, 5, 13),
        unary(Unary::Extend16S, 14, 5),
        Instruction::Move {
            to: r(6),
            from: r(14),
        },
        constant(15, 7),
        binary(Binary::And, 16, 1, 15),
        binary(Binary::Shl, 7, 0, 16),
        constant(17, 0xff),
        binary(Binary::And, 7, 7, 17),
        Instruction::Return(vec![r(3)]),
    ];
    assert_eq!(program.records[0].body, body);
}

#[test]
fn test_frontend_translate_floats() {
    // A float comparison beyond PolyASM IR spells the unordered pairs, or
    // negates its complement.
    let program = self::translate(
        "function %floats(f64, f64) -> i8 {
         block0(v0: f64, v1: f64):
             v2 = fcmp ult v0, v1
             v3 = fcmp uno v0, v1
             v4 = fcmp one v0, v1
             v5 = band v2, v3
             v6 = bor v5, v4
             return v6
         }",
    );
    let (r, d) = (self::int, self::double);
    let compare = |op, to, a, b| Instruction::Compare {
        op,
        to: r(to),
        a: d(a),
        b: d(b),
    };
    let binary = |op, to, a, b| Instruction::Binary {
        op,
        to: r(to),
        a: r(a),
        b: r(b),
    };
    let one = |to| Instruction::Const {
        to: r(to),
        value: Value::I32(1),
    };
    let mv = |to, from| Instruction::Move {
        to: r(to),
        from: r(from),
    };
    let body = vec![
        Instruction::Label(Label(0)),
        compare(Compare::Ge, 7, 0, 1),
        one(8),
        binary(Binary::Xor, 9, 7, 8),
        mv(2, 9),
        compare(Compare::Ne, 10, 0, 0),
        compare(Compare::Ne, 11, 1, 1),
        binary(Binary::Or, 12, 10, 11),
        mv(3, 12),
        compare(Compare::Ne, 13, 0, 0),
        compare(Compare::Ne, 14, 1, 1),
        binary(Binary::Or, 15, 13, 14),
        compare(Compare::Eq, 16, 0, 1),
        binary(Binary::Or, 17, 15, 16),
        one(18),
        binary(Binary::Xor, 19, 17, 18),
        mv(4, 19),
        binary(Binary::And, 5, 2, 3),
        binary(Binary::Or, 6, 5, 4),
        Instruction::Return(vec![r(6)]),
    ];
    assert_eq!(program.records[0].body, body);
}

#[test]
fn test_frontend_translate_overflow() {
    // The high half of a product and the carry of a sum take the products
    // and sums of 64 bits.
    let program = self::translate(
        "function %high(i32, i32) -> i32, i8 {
         block0(v0: i32, v1: i32):
             v2 = umulhi v0, v1
             v3, v4 = uadd_overflow v0, v1
             return v2, v4
         }",
    );
    let (r, w) = (self::int, self::wide);
    let convert = |op, to, from| Instruction::Convert { op, to, from };
    let binary = |op, to, a, b| Instruction::Binary {
        op,
        to: w(to),
        a: w(a),
        b: w(b),
    };
    let body = vec![
        Instruction::Label(Label(0)),
        convert(Convert::ExtendU, w(5), r(0)),
        convert(Convert::ExtendU, w(6), r(1)),
        binary(Binary::Mul, 7, 5, 6),
        Instruction::Const {
            to: w(8),
            value: Value::I64(32),
        },
        binary(Binary::ShrU, 9, 7, 8),
        convert(Convert::Wrap, r(2), w(9)),
        convert(Convert::ExtendU, w(10), r(0)),
        convert(Convert::ExtendU, w(11), r(1)),
        binary(Binary::Add, 12, 10, 11),
        convert(Convert::Wrap, r(3), w(12)),
        convert(Convert::ExtendU, w(13), r(3)),
        Instruction::Compare {
            op: Compare::Ne,
            to: r(14),
            a: w(12),
            b: w(13),
        },
        Instruction::Move {
            to: r(4),
            from: r(14),
        },
        Instruction::Return(vec![r(2), r(4)]),
    ];
    let parameters = vec![r(0), r(1)];
    let results = vec![Type::I32, Type::I32];
    let high = self::record("high", parameters, results, body);
    assert_eq!(program.records, [high]);
}

#[test]
fn test_frontend_translate_rows() {
    // The library calls of Cranelift and the calls of the names
    // `%polyasm_<row>` spell the rows of PolyASM IR, the ordinals closing
    // the name.
    let program = self::translate(
        "function %rows(i64, i64, i64, f32) -> f32 {
             fn0 = %Memmove(i64, i64, i64)
             fn1 = %polyasm_map_9_2(i64, i64, i64)
             fn2 = %polyasm_exp(f32) -> f32
             fn3 = %polyasm_memory_size() -> i64
             fn4 = %polyasm_reduce_0(f32, i64, i64) -> f32
             fn5 = %polyasm_global_get_0() -> i64
         block0(v0: i64, v1: i64, v2: i64, v3: f32):
             call fn0(v0, v1, v2)
             call fn1(v0, v1, v2)
             v4 = call fn2(v3)
             v5 = call fn3()
             v6 = call fn4(v4, v0, v2)
             v7 = call fn5()
             return v6
         }",
    );
    let (w, f) = (self::wide, self::float);
    let body = vec![
        Instruction::Label(Label(0)),
        Instruction::MemoryCopy {
            to: w(0),
            from: w(1),
            length: w(2),
        },
        Instruction::Map {
            op: Unary::Sqrt,
            element: Type::F32,
            to: w(0),
            from: w(1),
            count: w(2),
        },
        Instruction::Exp {
            to: f(4),
            from: f(3),
        },
        Instruction::MemorySize { to: w(5) },
        Instruction::Move {
            to: f(6),
            from: f(4),
        },
        Instruction::Reduce {
            op: Binary::Add,
            to: f(6),
            from: w(0),
            count: w(2),
        },
        Instruction::GlobalGet {
            to: w(7),
            global: 0,
        },
        Instruction::Return(vec![f(6)]),
    ];
    assert_eq!(program.records[0].body, body);
}

#[test]
fn test_frontend_translate_stops() {
    // A source outside UTF-8 or outside the grammar of Cranelift IR stops
    // as invalid data, and a construct outside PolyASM IR as unsupported.
    let invalid = CraneliftFrontend.translate(&[0xff, 0xfe]).unwrap_err();
    assert_eq!(*invalid.kind(), ErrorKind::InvalidData);
    let cases = [
        ("function %f( {", ErrorKind::InvalidData),
        (
            "function %f(i128) -> i128 {
             block0(v0: i128):
                 return v0
             }",
            ErrorKind::Unsupported,
        ),
        (
            "function %f() {
                 fn0 = %polyasm_spin()
             block0:
                 call fn0()
                 return
             }",
            ErrorKind::Unsupported,
        ),
        (
            "function %f(i64) -> i64 {
                 fn0 = u2:0(i64) -> i64
             block0(v0: i64):
                 v1 = call fn0(v0)
                 return v1
             }",
            ErrorKind::Unsupported,
        ),
    ];
    for (text, kind) in cases {
        let stop = CraneliftFrontend.translate(text.as_bytes()).unwrap_err();
        assert_eq!(*stop.kind(), kind, "{text}");
    }
}

#[test]
fn test_frontend_target_folds() {
    // The mid-end of Cranelift folds the constants of the program before
    // the machine takes it.
    let [x, y, z] = [0, 1, 2].map(self::int);
    let constant = |to, value| Instruction::Const {
        to,
        value: Value::I32(value),
    };
    let body = vec![
        constant(x, 2),
        constant(y, 3),
        Instruction::Binary {
            op: Binary::Add,
            to: z,
            a: x,
            b: y,
        },
        Instruction::Return(vec![z]),
    ];
    let program = self::program(vec![self::record(
        "fold",
        Vec::new(),
        vec![Type::I32],
        body,
    )]);
    let carried = self::carry(&program).unwrap();
    let body = &carried.records[0].body;
    let found = |row: &dyn Fn(&Instruction) -> bool| body.iter().any(row);
    assert!(found(&|each| matches!(
        each,
        Instruction::Const {
            value: Value::I32(5),
            ..
        }
    )));
    assert!(!found(&|each| matches!(each, Instruction::Binary { .. })));
    assert_eq!(carried.records[0].name, "fold");
}

#[test]
fn test_frontend_target_divide() {
    // A branch to a trap and a division reach the machine as a trap and a
    // division.
    let [a, b, c, zero, flag] = [0, 1, 2, 3, 4].map(self::int);
    let body = vec![
        Instruction::Const {
            to: zero,
            value: Value::I32(0),
        },
        Instruction::Compare {
            op: Compare::Eq,
            to: flag,
            a: b,
            b: zero,
        },
        Instruction::Branch {
            condition: flag,
            to: Label(9),
        },
        Instruction::Binary {
            op: Binary::DivS,
            to: c,
            a,
            b,
        },
        Instruction::Return(vec![c]),
        Instruction::Label(Label(9)),
        Instruction::Trap,
    ];
    let program = self::program(vec![self::record(
        "divide",
        vec![a, b],
        vec![Type::I32],
        body,
    )]);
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
}

#[test]
fn test_frontend_target_rows() {
    // Every row beyond Cranelift IR reaches the machine as the row it
    // stands for.
    let (r, w, f) = (self::int, self::wide, self::float);
    let [to, from, count] = [0, 1, 2].map(w);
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
        Instruction::Const {
            to: r(4),
            value: Value::I32(0),
        },
        Instruction::MemoryFill {
            to,
            value: r(4),
            length: count,
        },
        Instruction::Map {
            op: Unary::Sqrt,
            element: Type::F32,
            to,
            from,
            count,
        },
        Instruction::Zip {
            op: Binary::Add,
            element: Type::F32,
            to,
            a: to,
            b: from,
            count,
        },
        Instruction::Const {
            to: f(5),
            value: Value::F32(0),
        },
        Instruction::Reduce {
            op: Binary::Max,
            to: f(5),
            from,
            count,
        },
        Instruction::Dot {
            to: f(5),
            a: to,
            b: from,
            count,
        },
        Instruction::Axpy {
            alpha: f(3),
            x: to,
            y: from,
            count,
        },
        Instruction::Softmax {
            element: Type::F32,
            to,
            from,
            count,
        },
        Instruction::Gemm(gemm),
        Instruction::Exp {
            to: f(6),
            from: f(5),
        },
        Instruction::MemorySize { to: w(7) },
        Instruction::MemoryGrow {
            to: w(8),
            pages: w(7),
        },
        Instruction::GlobalGet {
            to: r(9),
            global: 0,
        },
        Instruction::GlobalSet {
            global: 0,
            from: r(9),
        },
        Instruction::Return(vec![f(6)]),
    ];
    let parameters = vec![to, from, count, f(3)];
    let record = self::record("rows", parameters, vec![Type::F32], body);
    let mut program = self::program(vec![record]);
    program.globals.push(Value::I32(0));
    let carried = self::carry(&program).unwrap();
    let body = &carried.records[0].body;
    let found = |row: &dyn Fn(&Instruction) -> bool| body.iter().any(row);
    assert!(found(&|each| matches!(
        each,
        Instruction::MemoryCopy { .. }
    )));
    assert!(found(&|each| matches!(
        each,
        Instruction::MemoryFill { .. }
    )));
    assert!(found(&|each| matches!(
        each,
        Instruction::Map {
            op: Unary::Sqrt,
            element: Type::F32,
            ..
        }
    )));
    assert!(found(&|each| matches!(
        each,
        Instruction::Zip {
            op: Binary::Add,
            ..
        }
    )));
    assert!(found(&|each| matches!(
        each,
        Instruction::Reduce {
            op: Binary::Max,
            ..
        }
    )));
    assert!(found(&|each| matches!(each, Instruction::Dot { .. })));
    assert!(found(&|each| matches!(each, Instruction::Axpy { .. })));
    assert!(found(&|each| matches!(each, Instruction::Softmax { .. })));
    assert!(found(&|each| matches!(
        each,
        Instruction::Gemm(Gemm {
            element: Type::F64,
            ..
        })
    )));
    assert!(found(&|each| matches!(each, Instruction::Exp { .. })));
    assert!(found(&|each| matches!(
        each,
        Instruction::MemorySize { .. }
    )));
    assert!(found(&|each| matches!(
        each,
        Instruction::MemoryGrow { .. }
    )));
    assert!(found(&|each| matches!(
        each,
        Instruction::GlobalGet { global: 0, .. }
    )));
    assert!(found(&|each| matches!(
        each,
        Instruction::GlobalSet { global: 0, .. }
    )));
}

#[test]
fn test_frontend_target_memory() {
    // Every access reaches the machine with its bytes, its sign and its
    // atomicity.
    let (r, w) = (self::int, self::wide);
    let at = |offset, bytes, atomic| Access {
        address: w(0),
        offset,
        bytes,
        atomic,
    };
    let body = vec![
        Instruction::Load {
            to: r(3),
            access: at(8, Bytes::One, false),
            signed: true,
        },
        Instruction::Load {
            to: w(4),
            access: at(16, Bytes::Four, false),
            signed: false,
        },
        Instruction::Load {
            to: self::double(5),
            access: at(24, Bytes::Eight, false),
            signed: false,
        },
        Instruction::Load {
            to: r(6),
            access: at(0, Bytes::Four, true),
            signed: false,
        },
        Instruction::Store {
            from: r(1),
            access: at(32, Bytes::Two, false),
        },
        Instruction::Store {
            from: w(2),
            access: at(40, Bytes::Eight, true),
        },
        Instruction::Store {
            from: self::double(5),
            access: at(64, Bytes::Eight, false),
        },
        Instruction::Atomic {
            op: Atomic::Add,
            to: r(7),
            access: at(48, Bytes::Four, true),
            value: r(6),
        },
        Instruction::Exchange {
            to: w(8),
            access: at(56, Bytes::Eight, true),
            expected: w(2),
            replacement: w(4),
        },
        Instruction::Fence,
        Instruction::Return(vec![r(3)]),
    ];
    let parameters = vec![w(0), r(1), w(2)];
    let record = self::record("memory", parameters, vec![Type::I32], body);
    let carried = self::carry(&self::program(vec![record])).unwrap();
    let body = &carried.records[0].body;
    let found = |row: &dyn Fn(&Instruction) -> bool| body.iter().any(row);
    let access = |each: &Instruction| match *each {
        Instruction::Load { access, .. }
        | Instruction::Store { access, .. } => {
            Some((access.bytes, access.atomic))
        }
        _ => None,
    };
    assert!(found(&|each| matches!(
        each,
        Instruction::Load {
            signed: true,
            access: Access {
                bytes: Bytes::One,
                offset: 8,
                ..
            },
            ..
        }
    )));
    for bytes in [(Bytes::Four, false), (Bytes::Eight, false)] {
        assert!(body.iter().any(|each| access(each) == Some(bytes)));
    }
    for bytes in [(Bytes::Four, true), (Bytes::Two, false)] {
        assert!(body.iter().any(|each| access(each) == Some(bytes)));
    }
    assert!(
        body.iter()
            .any(|each| access(each) == Some((Bytes::Eight, true)))
    );
    assert!(found(&|each| matches!(
        each,
        Instruction::Atomic {
            op: Atomic::Add,
            ..
        }
    )));
    assert!(found(&|each| matches!(each, Instruction::Exchange { .. })));
    assert!(body.contains(&Instruction::Fence));
}

#[test]
fn test_frontend_target_control() {
    // Tables, calls of records, of registers and of imports, and selects
    // reach the machine, and the records keep their names and the entry.
    let (r, w) = (self::int, self::wide);
    let arrive = |label, row| {
        vec![
            Instruction::Label(Label(label)),
            row,
            Instruction::Jump(Label(8)),
        ]
    };
    let mut body = vec![Instruction::Switch {
        index: r(0),
        targets: vec![Label(5), Label(6)],
        default: Label(7),
    }];
    body.extend(arrive(
        5,
        Instruction::Call {
            record: 1,
            arguments: vec![r(0)],
            results: vec![r(2)],
        },
    ));
    body.extend(arrive(
        6,
        Instruction::CallIndirect {
            callee: w(1),
            arguments: vec![r(0)],
            results: vec![r(2)],
        },
    ));
    body.extend(arrive(
        7,
        Instruction::Host {
            import: 0,
            arguments: vec![r(0)],
            results: vec![r(2)],
        },
    ));
    body.extend([
        Instruction::Label(Label(8)),
        Instruction::Select {
            to: r(3),
            condition: r(0),
            then: r(2),
            otherwise: r(0),
        },
        Instruction::Return(vec![r(3)]),
    ]);
    let callee = vec![Instruction::Return(vec![r(0)])];
    let mut program = self::program(vec![
        self::record("main", vec![r(0), w(1)], vec![Type::I32], body),
        self::record("callee", vec![r(0)], vec![Type::I32], callee),
    ]);
    program.entry = Some(0);
    program.imports.push(Import {
        name: "print".into(),
        parameters: vec![Type::I32],
        results: vec![Type::I32],
    });
    let carried = self::carry(&program).unwrap();
    assert_eq!(carried.entry, Some(0));
    assert_eq!(carried.records[1].name, "callee");
    let body = &carried.records[0].body;
    let found = |row: &dyn Fn(&Instruction) -> bool| body.iter().any(row);
    assert!(found(&|each| matches!(each, Instruction::Switch { .. })));
    assert!(found(&|each| matches!(
        each,
        Instruction::Call { record: 1, .. }
    )));
    assert!(found(&|each| matches!(
        each,
        Instruction::CallIndirect { .. }
    )));
    assert!(found(&|each| matches!(
        each,
        Instruction::Host { import: 0, .. }
    )));
    assert!(found(&|each| matches!(each, Instruction::Select { .. })));
}

#[test]
fn test_frontend_target_round_trip() {
    // A program the source direction reads carries on to the target.
    let program = self::translate(
        "function %main(i32) -> i32 {
         block0(v0: i32):
             v1 = iconst.i32 0
             jump block1(v1)
         block1(v2: i32):
             v3 = iconst.i32 1
             v4 = iadd v2, v3
             v5 = icmp uge v4, v0
             brif v5, block2, block1(v4)
         block2:
             return v4
         }",
    );
    let carried = self::carry(&program).unwrap();
    assert_eq!(carried.entry, Some(0));
    assert_eq!(carried.records[0].name, "main");
    assert_eq!(carried.records[0].results, [Type::I32]);
}

#[test]
fn test_frontend_target_stops() {
    // A landing the record names zero times or twice, and a value of another
    // type, stop as invalid data; an import outside the program and an
    // operation outside its type, as invalid input.
    let (x, wide) = (self::int(0), self::wide(1));
    let host = Instruction::Host {
        import: 3,
        arguments: vec![x],
        results: Vec::new(),
    };
    let sum = Instruction::Binary {
        op: Binary::Add,
        to: wide,
        a: x,
        b: x,
    };
    let root = Instruction::Unary {
        op: Unary::Sqrt,
        to: x,
        from: x,
    };
    let twice =
        vec![Instruction::Label(Label(4)), Instruction::Label(Label(4))];
    let cases = [
        (vec![Instruction::Jump(Label(9))], ErrorKind::InvalidData),
        (twice, ErrorKind::InvalidData),
        (vec![sum], ErrorKind::InvalidData),
        (vec![host], ErrorKind::InvalidInput),
        (vec![root], ErrorKind::InvalidInput),
    ];
    for (body, kind) in cases {
        let record = self::record("stop", vec![x], Vec::new(), body);
        let stop = self::carry(&self::program(vec![record])).unwrap_err();
        assert_eq!(*stop.kind(), kind);
    }
}

/// Answers the program of `text`, one unit of Cranelift IR.
fn translate(text: &str) -> Program {
    CraneliftFrontend.translate(text.as_bytes()).unwrap()
}

/// Carries `program` through Cranelift onto the PolyASM machine ahead of
/// time, and answers the image the machine writes.
fn carry(program: &Program) -> ::wasm_direct_core::result::Result<Program> {
    let mut machine = PolyasmMachine::default();
    let mut machines: [&mut dyn Machine; 1] = [&mut machine];
    let compile = Compile {
        program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    };
    CraneliftFrontend.target(&AotBackend, compile)?;
    decode(&Vec::<u8>::from(&machine))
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
