use ::polyasm_format::decode;
use ::polytime_backend_aot::AotBackend;
use ::polytime_backend_interpret::InterpretBackend;
use ::polytime_core::{
    backend::{Backend, Compile},
    frontend::Frontend,
    ir::{
        Access, Architecture, Attributes, Binary, Bytes, Compare, Convert,
        Data, Extension, Hint, Import, Instruction, Label, Program, Record,
        Register, Type, Value,
    },
    machine::{Capabilities, Emitter, Environment, Machine},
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
    // the image, the stack follows the data, and a frame that volatile
    // accesses reach takes its bytes from the stack pointer at entry and gives
    // them back at each return.
    let program = self::translate(
        "@table = global [2 x i32] [i32 7, i32 9]
         @empty = global [4 x i8] zeroinitializer
         @self = global ptr @table
         define i32 @main() {
           %slot = alloca i32
           store volatile i32 5, ptr %slot
           %v = load volatile i32, ptr %slot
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
fn test_frontend_translate_promote() {
    // A frame that loads and stores alone reach becomes registers, and its
    // record takes zero bytes of the stack.
    let program = self::translate(
        "define i32 @main(i32 %a) {
           %pair = alloca [2 x i32]
           %second = getelementptr i8, ptr %pair, i32 4
           store i32 %a, ptr %pair
           store i32 7, ptr %second
           %b = load i32, ptr %second
           ret i32 %b
         }",
    );
    let (a, seven) = (self::int(0), self::int(2));
    let body = vec![
        Instruction::Label(Label(1)),
        Instruction::Const {
            to: seven,
            value: Value::I32(7),
        },
        Instruction::Return(vec![seven]),
    ];
    let main = self::record("main", vec![a], vec![Type::I32], body);
    assert_eq!(program.records, vec![main]);
}

#[test]
fn test_frontend_translate_offsets() {
    // An access through an `inbounds` step of constant bytes, or through a
    // step of fewer bytes than the address of the first datum, reads the base
    // of the step and the bytes as its offset, a step of such an address
    // keeping its base, and an access through any other step reads the
    // address the step answers.
    let program = self::translate(
        "define i32 @main(ptr %p) {
           %q = getelementptr inbounds i8, ptr %p, i32 8
           %v = load i32, ptr %q
           %r = getelementptr i8, ptr %q, i32 4
           %w = load i32, ptr %r
           %t = getelementptr i8, ptr %p, i32 4096
           %x = load i32, ptr %t
           %s = add i32 %v, %w
           %u = add i32 %s, %x
           ret i32 %u
         }",
    );
    let r = self::int;
    let word = |address, offset| Access {
        address: r(address),
        offset,
        bytes: Bytes::Four,
        atomic: false,
    };
    let binary = |to, a, b| Instruction::Binary {
        op: Binary::Add,
        to: r(to),
        a: r(a),
        b: r(b),
    };
    let constant = |to, value| Instruction::Const {
        to: r(to),
        value: Value::I32(value),
    };
    let load = |to, access| Instruction::Load {
        to: r(to),
        access,
        signed: false,
    };
    let body = vec![
        Instruction::Label(Label(9)),
        constant(10, 8),
        binary(1, 0, 10),
        load(2, word(0, 8)),
        constant(11, 12),
        binary(3, 0, 11),
        load(4, word(0, 12)),
        constant(12, 4096),
        binary(5, 0, 12),
        load(6, word(5, 0)),
        binary(7, 2, 4),
        binary(8, 7, 6),
        Instruction::Return(vec![r(8)]),
    ];
    let main = self::record("main", vec![r(0)], vec![Type::I32], body);
    assert_eq!(program.records, [main]);
}

#[test]
fn test_frontend_translate_split() {
    // A step of an index that adds a constant with zero carries, an `or
    // disjoint` or an `add nsw`, reads the bytes of the constant as the
    // offset of each access through the step.
    let program = self::translate(
        "define i32 @main(ptr %p, i32 %j) {
           %k = or disjoint i32 %j, 1
           %q = getelementptr i32, ptr %p, i32 %k
           %v = load i32, ptr %q
           ret i32 %v
         }",
    );
    let r = self::int;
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
    let access = Access {
        address: r(9),
        offset: 4,
        bytes: Bytes::Four,
        atomic: false,
    };
    let body = vec![
        Instruction::Label(Label(5)),
        constant(6, 1),
        binary(Binary::Or, 2, 1, 6),
        constant(7, 4),
        binary(Binary::Mul, 8, 1, 7),
        binary(Binary::Add, 9, 0, 8),
        constant(10, 4),
        binary(Binary::Add, 3, 9, 10),
        Instruction::Load {
            to: r(4),
            access,
            signed: false,
        },
        Instruction::Return(vec![r(4)]),
    ];
    let main = self::record("main", vec![r(0), r(1)], vec![Type::I32], body);
    assert_eq!(program.records, [main]);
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
fn test_frontend_translate_import_name() {
    // A declaration that carries `wasm-import-name` imports under its value,
    // and one without it under its own name.
    let program = self::translate(
        "declare i32 @_RNv7___spawn(i32) #0
         declare i32 @print(i32)
         define i32 @start(i32 %x) {
           %y = call i32 @_RNv7___spawn(i32 %x)
           %z = call i32 @print(i32 %y)
           ret i32 %z
         }
         attributes #0 = { \"wasm-import-module\"=\"env\"
           \"wasm-import-name\"=\"wasm-direct::runtime::wake\" }",
    );
    let names: Vec<_> = program.imports.iter().map(|each| &each.name).collect();
    assert_eq!(names, ["wasm-direct::runtime::wake", "print"]);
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
    // spell the rows of PolyASM IR, and an intrinsic beyond the instructions
    // of WebAssembly reads as the call of its function of the C library: of
    // the record the module defines, or of an import.
    let program = self::translate(
        "declare i32 @\"polyasm.memory_size\"()
         define float @expf(float %x) {
           ret float %x
         }
         define double @rows(ptr %to, ptr %from, i32 %count, float %x,
                             double %y) {
           call void @llvm.memmove.p0.p0.i32(ptr %to, ptr %from, i32 %count,
                                              i1 false)
           %e = call float @llvm.exp.f32(float %x)
           %f = call double @llvm.exp.f64(double %y)
           %n = call i32 @\"polyasm.memory_size\"()
           ret double %f
         }",
    );
    let [to, from, count, pages] = [0, 1, 2, 7].map(self::int);
    let [x, e] = [3, 5].map(self::float);
    let [y, f] = [4, 6].map(|index| Register {
        index,
        ty: Type::F64,
    });
    let body = vec![
        Instruction::Label(Label(8)),
        Instruction::MemoryCopy {
            to,
            from,
            length: count,
        },
        Instruction::Call {
            record: 0,
            arguments: vec![x],
            results: vec![e],
        },
        Instruction::Host {
            import: 0,
            arguments: vec![y],
            results: vec![f],
        },
        Instruction::MemorySize { to: pages },
        Instruction::Return(vec![f]),
    ];
    let parameters = vec![to, from, count, x, y];
    let rows = self::record("rows", parameters, vec![Type::F64], body);
    let one = self::float(0);
    let body =
        vec![Instruction::Label(Label(1)), Instruction::Return(vec![one])];
    let expf = self::record("expf", vec![one], vec![Type::F32], body);
    assert_eq!(program.records, [expf, rows]);
    let exp = Import {
        name: "exp".into(),
        parameters: vec![Type::F64],
        results: vec![Type::F64],
    };
    assert_eq!(program.imports, [exp]);
}

#[test]
fn test_frontend_translate_extension() {
    // A function whose attributes name an extension function becomes the
    // record of that function, its body the fallback, and the target
    // direction keeps the identity and the call of the record.
    let program = self::translate(
        "define weak i32 @dot(i32 %a) #0 {
           ret i32 %a
         }
         define i32 @main(i32 %a) {
           %b = call i32 @dot(i32 %a)
           ret i32 %b
         }
         attributes #0 = { \"polyasm-namespace\"=\"vector\"
                           \"polyasm-name\"=\"dot\" }",
    );
    let extension = Extension {
        namespace: "vector".into(),
        name: "dot".into(),
    };
    let identities = |program: &Program| -> Vec<Option<Extension>> {
        program
            .records
            .iter()
            .map(|each| each.extension.clone())
            .collect()
    };
    assert_eq!(identities(&program), [Some(extension.clone()), None]);
    let carried = self::carry(&program).unwrap();
    assert_eq!(identities(&carried), [Some(extension), None]);
    let call = |each: &Instruction| matches!(each, Instruction::Call { .. });
    assert!(carried.records[1].body.iter().any(call));
}

#[test]
fn test_frontend_translate_pieces() {
    // An access of 3 bytes moves its 2 low bytes and then its third byte.
    let program = self::translate(
        "define i32 @odd(ptr %p) {
           %v = load i24, ptr %p
           store i24 %v, ptr %p
           %w = zext i24 %v to i32
           ret i32 %w
         }",
    );
    let r = self::int;
    let at = |offset, bytes| Access {
        address: r(0),
        offset,
        bytes,
        atomic: false,
    };
    let binary = |op, to, a, b| Instruction::Binary {
        op,
        to: r(to),
        a: r(a),
        b: r(b),
    };
    let sixteen = |to| Instruction::Const {
        to: r(to),
        value: Value::I32(16),
    };
    let body = vec![
        Instruction::Label(Label(3)),
        Instruction::Load {
            to: r(1),
            access: at(0, Bytes::Two),
            signed: false,
        },
        Instruction::Load {
            to: r(4),
            access: at(2, Bytes::One),
            signed: false,
        },
        sixteen(5),
        binary(Binary::Shl, 6, 4, 5),
        binary(Binary::Or, 1, 1, 6),
        Instruction::Store {
            from: r(1),
            access: at(0, Bytes::Two),
        },
        sixteen(7),
        binary(Binary::ShrU, 8, 1, 7),
        Instruction::Store {
            from: r(8),
            access: at(2, Bytes::One),
        },
        Instruction::Move {
            to: r(2),
            from: r(1),
        },
        Instruction::Return(vec![r(2)]),
    ];
    let odd = self::record("odd", vec![r(0)], vec![Type::I32], body);
    assert_eq!(program.records, [odd]);
}

#[test]
fn test_frontend_translate_extremes() {
    // An atomic maximum loops over exchanges until memory holds the value it
    // read.
    let program = self::translate(
        "define i64 @peak(ptr %p, i64 %v) {
           %o = atomicrmw umax ptr %p, i64 %v seq_cst
           ret i64 %o
         }",
    );
    let [read, larger, other] = [5, 6, 8].map(self::int);
    let [value, old, pick] = [1, 2, 7].map(self::wide);
    let expected = self::wide(read.index);
    let access = Access {
        address: self::int(0),
        offset: 0,
        bytes: Bytes::Eight,
        atomic: true,
    };
    let body = vec![
        Instruction::Label(Label(3)),
        Instruction::Label(Label(4)),
        Instruction::Load {
            to: expected,
            access,
            signed: false,
        },
        Instruction::Compare {
            op: Compare::GtU,
            to: larger,
            a: expected,
            b: value,
        },
        Instruction::Select {
            to: pick,
            condition: larger,
            then: expected,
            otherwise: value,
        },
        Instruction::Exchange {
            to: old,
            access,
            expected,
            replacement: pick,
        },
        Instruction::Compare {
            op: Compare::Ne,
            to: other,
            a: old,
            b: expected,
        },
        Instruction::Branch {
            condition: other,
            to: Label(4),
        },
        Instruction::Return(vec![old]),
    ];
    let parameters = vec![self::int(0), value];
    let peak = self::record("peak", parameters, vec![Type::I64], body);
    assert_eq!(program.records, [peak]);
}

#[test]
fn test_frontend_translate_memory_rows() {
    // The memory intrinsics of WebAssembly spell `MemorySize` and
    // `MemoryGrow` over the one linear memory.
    let program = self::translate(
        "define i32 @grow(i32 %pages) {
           %size = call i32 @llvm.wasm.memory.size.i32(i32 0)
           %grown = call i32 @llvm.wasm.memory.grow.i32(i32 0, i32 %pages)
           ret i32 %grown
         }",
    );
    let [pages, size, grown, first, second] = [0, 1, 2, 4, 5].map(self::int);
    let body = vec![
        Instruction::Label(Label(3)),
        Instruction::Const {
            to: first,
            value: Value::I32(0),
        },
        Instruction::MemorySize { to: size },
        Instruction::Const {
            to: second,
            value: Value::I32(0),
        },
        Instruction::MemoryGrow { to: grown, pages },
        Instruction::Return(vec![grown]),
    ];
    let grow = self::record("grow", vec![pages], vec![Type::I32], body);
    assert_eq!(program.records, [grow]);
}

#[test]
fn test_frontend_translate_barrier() {
    // An empty inline assembly body, the barrier of `black_box`, reads as
    // zero rows, and the value barrier of C as the move of its operand into
    // its result.
    let program = self::translate(
        "define void @kept(ptr %p) {
           call void asm sideeffect \"\", \"r,~{memory}\"(ptr %p)
           ret void
         }",
    );
    let body = vec![Instruction::Label(Label(1)), Instruction::Return(vec![])];
    let kept = self::record("kept", vec![self::int(0)], vec![], body);
    assert_eq!(program.records, [kept]);
    let text = "define i32 @main() {
                  %b = call i32 asm \"\", \"=r,0\"(i32 7)
                  ret i32 %b
                }";
    assert_eq!(self::run(text), [Value::I32(7)]);
}

#[test]
fn test_frontend_translate_stops() {
    // Text outside the grammar of LLVM stops as invalid data, and a construct
    // outside PolyASM IR as unsupported.
    let cases = [
        ("define i32 @f(", ErrorKind::InvalidData),
        (
            "define i128 @f(double %a) {
               %b = fptosi double %a to i128
               ret i128 %b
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
               store i8 0, ptr %slot
               ret void
             }",
            ErrorKind::Unsupported,
        ),
        (
            "define void @f() {
               call void asm sideeffect \"nop\", \"\"()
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
            ErrorKind::Unsupported,
        ),
    ];
    for (text, kind) in cases {
        let stop = LlvmFrontend.translate(text.as_bytes()).unwrap_err();
        assert_eq!(*stop.kind(), kind, "{text}");
    }
}

#[test]
fn test_frontend_translate_wide() {
    // An integer of more than 64 bits spans 64-bit words from the low one on,
    // and every operation over it reads as rows over those words.
    let (a, b) = (
        0x1234_5678_9abc_def0_0fed_cba9_8765_4321_u128,
        0x2_0003_u128,
    );
    let (x, y, z) = (a.cast_signed(), b.cast_signed(), -a.cast_signed());
    let float = -(2.0_f64.powi(100) + 2.0_f64.powi(48));
    let cases = [
        (format!("%r = add i128 {x}, {y}"), a + b),
        (format!("%r = sub i128 {y}, {x}"), b.wrapping_sub(a)),
        (format!("%r = mul i128 {x}, {x}"), a.wrapping_mul(a)),
        (format!("%r = udiv i128 {x}, {y}"), a / b),
        (format!("%r = srem i128 {z}, {y}"), (z % y).cast_unsigned()),
        (format!("%r = shl i128 {x}, 100"), a << 100),
        (format!("%r = ashr i128 {z}, 70"), (z >> 70).cast_unsigned()),
        (
            format!("%c = icmp slt i128 {z}, {y}\n%r = zext i1 %c to i128"),
            1,
        ),
        (
            format!("%t = trunc i128 {z} to i64\n%r = sext i64 %t to i128"),
            { u128::MAX << 64 | (z.cast_unsigned() & u128::from(u64::MAX)) },
        ),
        (
            format!(
                "%f = sitofp i128 {} to double
                 %i = bitcast double %f to i64
                 %r = zext i64 %i to i128",
                -(1_i128 << 100 | 1 << 47 | 1)
            ),
            u128::from(float.to_bits()),
        ),
        (
            "%w = zext i128 -1 to i256
             %m = mul i256 %w, %w
             %h = lshr i256 %m, 128
             %r = trunc i256 %h to i128"
                .into(),
            u128::MAX - 1,
        ),
        (
            format!(
                "%p = call {{i128, i1}} @llvm.smul.with.overflow.i128(
                        i128 {x}, i128 {y})
                 %o = extractvalue {{i128, i1}} %p, 1
                 %r = zext i1 %o to i128"
            ),
            1,
        ),
        (
            format!(
                "%r = call i128 @llvm.ssub.sat.i128(i128 {z}, i128 {})",
                i128::MAX
            ),
            i128::MIN.cast_unsigned(),
        ),
        (format!("%r = call i128 @llvm.abs.i128(i128 {z}, i1 0)"), a),
        (
            format!("%r = call i128 @llvm.bswap.i128(i128 {x})"),
            a.swap_bytes(),
        ),
        (
            format!(
                "%r = call i128 @llvm.cttz.i128(i128 {}, i1 0)",
                1_i128 << 100
            ),
            100,
        ),
        ("%r = call i128 @llvm.cttz.i128(i128 0, i1 0)".into(), 128),
        (
            format!(
                "%r = call i128 @llvm.fshl.i128(i128 {x}, i128 {x}, i128 64)"
            ),
            a.rotate_left(64),
        ),
        (
            format!(
                "%r = call i128 @llvm.fshr.i128(i128 {x}, i128 {y}, i128 100)"
            ),
            a << 28 | b >> 100,
        ),
        (
            format!(
                "%c = call i8 @llvm.scmp.i8.i128(i128 {z}, i128 {y})
                  %r = sext i8 %c to i128"
            ),
            u128::MAX,
        ),
    ];
    for (rows, answer) in cases {
        let text = format!("define i128 @main() {{\n{rows}\nret i128 %r\n}}");
        let halves = [answer, answer >> 64].map(|half| {
            Value::I64(u64::try_from(half & u128::from(u64::MAX)).unwrap())
        });
        assert_eq!(self::run(&text), halves, "{rows}");
    }
}

#[test]
fn test_frontend_translate_vectors() {
    // A vector holds one register per element: each operation over elements
    // reads lane by lane, and inserts, extracts, shuffles and casts to other
    // shapes move the registers of the elements.
    let values = self::run(
        "define {float, float, i128} @main() {
           %a = insertelement <2 x float> poison, float 1.5, i64 0
           %b = shufflevector <2 x float> %a, <2 x float> poison,
                              <2 x i32> zeroinitializer
           %c = fadd <2 x float> %b, <float 1.0, float 2.0>
           %d = extractelement <2 x float> %c, i32 1
           %e = fcmp olt <2 x float> %c, <float 3.0, float 3.0>
           %f = select <2 x i1> %e, <2 x float> %c, <2 x float> zeroinitializer
           %g = extractelement <2 x float> %f, i32 1
           %v = bitcast <4 x i32> <i32 1, i32 2, i32 3, i32 4> to i128
           %s = insertvalue {float, float, i128} poison, float %d, 0
           %t = insertvalue {float, float, i128} %s, float %g, 1
           %u = insertvalue {float, float, i128} %t, i128 %v, 2
           ret {float, float, i128} %u
         }",
    );
    let answer = [
        Value::F32(3.5_f32.to_bits()),
        Value::F32(0),
        Value::I64(2 << 32 | 1),
        Value::I64(4 << 32 | 3),
    ];
    assert_eq!(values, answer);
}

#[test]
fn test_frontend_translate_floats() {
    // `llvm.round`, `frem`, `llvm.is.fpclass`, `llvm.bitreverse`,
    // `llvm.is.constant` and the truncation of WebAssembly read as rows of the
    // base instructions with the answers of their definitions.
    let values = self::run(
        "define {double, double, double, i32, i32, i32, i64} @main() {
           %a = call double @llvm.round.f64(double -2.5)
           %b = frem double 5.3, -2.0
           %c = frem double 1.0e300, 3.0
           %d = call i1 @llvm.is.fpclass.f64(double -0.0, i32 32)
           %e = call i1 @llvm.is.fpclass.f32(float 0x7FF0000000000000,
                                             i32 639)
           %f = call i3 @llvm.bitreverse.i3(i3 1)
           %g = call i64 @llvm.wasm.trunc.signed.i64.f64(double -7.9)
           %h = call i1 @llvm.is.constant.i32(i32 5)
           %p = zext i1 %d to i32
           %q = zext i1 %e to i32
           %w = zext i3 %f to i32
           %x = add i32 %w, %q
           %y = zext i1 %h to i64
           %z = add i64 %g, %y
           %s = insertvalue {double, double, double, i32, i32, i32, i64}
                            poison, double %a, 0
           %t = insertvalue {double, double, double, i32, i32, i32, i64}
                            %s, double %b, 1
           %u = insertvalue {double, double, double, i32, i32, i32, i64}
                            %t, double %c, 2
           %v = insertvalue {double, double, double, i32, i32, i32, i64}
                            %u, i32 %p, 3
           %k = insertvalue {double, double, double, i32, i32, i32, i64}
                            %v, i32 %q, 4
           %l = insertvalue {double, double, double, i32, i32, i32, i64}
                            %k, i32 %x, 5
           %m = insertvalue {double, double, double, i32, i32, i32, i64}
                            %l, i64 %z, 6
           ret {double, double, double, i32, i32, i32, i64} %m
         }",
    );
    let answer = [
        Value::F64((-3.0_f64).to_bits()),
        Value::F64((5.3_f64 % -2.0).to_bits()),
        Value::F64((1.0e300_f64 % 3.0).to_bits()),
        Value::I32(1),
        Value::I32(1),
        Value::I32(5),
        Value::I64((-6_i64).cast_unsigned()),
    ];
    assert_eq!(values, answer);
}

#[test]
fn test_frontend_translate_hints() {
    // The call of the hint declaration names the call of a record that
    // follows it, and the target direction keeps the hint on that call.
    let program = self::translate(
        "declare void @polyasm.hint(i8, i8)
         define i32 @twice(i32 %a) {
           %b = add i32 %a, %a
           ret i32 %b
         }
         define i32 @main(i32 %a) {
           %b = call i32 @twice(i32 %a)
           call void @polyasm.hint(i8 1, i8 2)
           %c = call i32 @twice(i32 %b)
           ret i32 %c
         }",
    );
    let hint = Hint {
        record: 1,
        call: 1,
        attributes: Attributes::BOUNDED_MEMORY,
        architecture: Architecture::Host,
    };
    assert_eq!(program.hints, [hint]);
    assert_eq!(self::carry(&program).unwrap().hints, [hint]);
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
        ..Program::default()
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
    // Every row of `polyasm.<row>` and every bulk move reaches the machine as
    // the row it stands for.
    let [to, from, count, pages] = [0, 1, 2, 3].map(self::int);
    let body = vec![
        Instruction::MemoryCopy {
            to,
            from,
            length: count,
        },
        Instruction::MemoryFill {
            to: from,
            value: to,
            length: count,
        },
        Instruction::MemoryGrow { to: pages, pages },
        Instruction::MemorySize { to: count },
        Instruction::Return(vec![count]),
    ];
    let parameters = vec![to, from, count, pages];
    let program = Program {
        records: vec![self::record("rows", parameters, vec![Type::I32], body)],
        ..Program::default()
    };
    let carried = self::carry(&program).unwrap();
    let body = &carried.records[0].body;
    let found = |row: fn(&Instruction) -> bool| body.iter().any(row);
    assert!(found(|each| matches!(each, Instruction::MemoryCopy { .. })));
    assert!(found(|each| matches!(each, Instruction::MemoryFill { .. })));
    assert!(found(|each| matches!(each, Instruction::MemoryGrow { .. })));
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
fn test_frontend_target_offsets() {
    // The offset of an access carries on to the target beside its address.
    let [p, v] = [0, 1].map(self::int);
    let access = Access {
        address: p,
        offset: 8,
        bytes: Bytes::Four,
        atomic: false,
    };
    let body = vec![
        Instruction::Load {
            to: v,
            access,
            signed: false,
        },
        Instruction::Return(vec![v]),
    ];
    let program = Program {
        records: vec![self::record("main", vec![p], vec![Type::I32], body)],
        pages: 1,
        ..Program::default()
    };
    let carried = self::carry(&program).unwrap();
    let offsets =
        carried.records[0]
            .body
            .iter()
            .filter_map(|each| match each {
                Instruction::Load { access, .. } => Some(access.offset),
                _ => None,
            });
    assert_eq!(offsets.collect::<Vec<_>>(), [8]);
}

#[test]
fn test_frontend_target_charges() {
    // A counter up to a bound the run names, whose turns hold the charges of
    // fuel alone, carries on to the target in scalars: each landing charges
    // the steps of its run and branches to a trap at the head of the record
    // where the fuel falls short.
    let mut program = self::translate(
        "define i32 @main(i32 %n) {
         entry:
           br label %loop
         loop:
           %i = phi i32 [0, %entry], [%next, %loop]
           %next = add i32 %i, 1
           %more = icmp ult i32 %next, %n
           br i1 %more, label %loop, label %exit
         exit:
           ret i32 %next
         }",
    );
    program.globals.push(Value::I64(4096));
    let [fuel, price] = [100, 101].map(self::wide);
    let flag = self::int(102);
    let charge = |steps| {
        vec![
            Instruction::Const {
                to: price,
                value: Value::I64(steps),
            },
            Instruction::GlobalGet {
                to: fuel,
                global: 0,
            },
            Instruction::Compare {
                op: Compare::LtU,
                to: flag,
                a: fuel,
                b: price,
            },
            Instruction::Branch {
                condition: flag,
                to: Label(99),
            },
            Instruction::Binary {
                op: Binary::Sub,
                to: fuel,
                a: fuel,
                b: price,
            },
            Instruction::GlobalSet {
                global: 0,
                from: fuel,
            },
        ]
    };
    let body = &mut program.records[0].body;
    let mut charged = vec![
        Instruction::Jump(Label(98)),
        Instruction::Label(Label(99)),
        Instruction::Trap,
        Instruction::Label(Label(98)),
    ];
    let landing = |each: &Instruction| matches!(each, Instruction::Label(_));
    for run in body.split_inclusive(landing) {
        let steps = run.iter().map(|each| u64::from(!landing(each))).sum();
        if steps > 0 {
            charged.extend(charge(steps));
        }
        charged.extend_from_slice(run);
    }
    *body = charged;
    let carried = self::carry(&program).unwrap();
    assert_eq!(carried.globals, [Value::I64(4096)]);
    assert!(carried.records[0].body.contains(&Instruction::Trap));
}

#[test]
fn test_frontend_target_stops() {
    // A landing the record names zero times stops as invalid data, an
    // import outside the program as invalid input, and a row outside the
    // LLVM spelling as unsupported.
    let x = self::int(0);
    let host = Instruction::Host {
        import: 3,
        arguments: vec![x],
        results: Vec::new(),
    };
    let cases = [
        (Instruction::Jump(Label(9)), ErrorKind::InvalidData),
        (host, ErrorKind::InvalidInput),
        (
            Instruction::TableSize { to: x, table: 0 },
            ErrorKind::Unsupported,
        ),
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

#[test]
fn test_frontend_target_native() {
    // A machine of the processor running the process takes one relocatable
    // object of that processor, which defines the entry `e<k>` of each
    // record, a record that keeps a global among them, and the backend then
    // opens every record on the machine.
    let [a, b, c] = [0, 1, 2].map(self::int);
    let body = vec![
        Instruction::Binary {
            op: Binary::Add,
            to: c,
            a,
            b,
        },
        Instruction::Return(vec![c]),
    ];
    let call = vec![
        Instruction::Call {
            record: 0,
            arguments: vec![a, a],
            results: vec![c],
        },
        Instruction::Return(vec![c]),
    ];
    let keep = vec![
        Instruction::GlobalSet { global: 1, from: a },
        Instruction::GlobalGet { to: c, global: 0 },
        Instruction::Return(vec![c]),
    ];
    let program = Program {
        records: vec![
            self::record("add", vec![a, b], vec![Type::I32], body),
            self::record("twice", vec![a], vec![Type::I32], call),
            self::record("keep", vec![a], vec![Type::I32], keep),
        ],
        globals: vec![Value::I32(0); 2],
        ..Program::default()
    };
    let mut loader = Loader::default();
    let mut machines: [&mut dyn Machine; 1] = [&mut loader];
    let compile = Compile {
        program: &program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    };
    LlvmFrontend.target(&AotBackend, compile).unwrap();
    assert!(loader.object.starts_with(b"\x7fELF"));
    for entry in [&b"\0e0\0"[..], b"\0e1\0", b"\0e2\0"] {
        let named = loader.object.windows(entry.len()).any(|it| it == entry);
        assert!(named, "{entry:?}");
    }
    assert_eq!(loader.opened, 3);
}

#[test]
fn test_frontend_target_native_memory() {
    // A machine of the processor running the process that accelerates the
    // memory set takes one object, over 32-bit and over 64-bit addresses, in
    // which each record of the set stands as vector code, and a record of the
    // set whose parameters depart from the shape of its function stands as
    // its body.
    let names = [
        "copy",
        "copy_within",
        "fill",
        "compare",
        "find",
        "find_last",
        "find_two",
        "find_last_two",
        "find_three",
        "find_last_three",
        "find_substring",
    ];
    for ty in [Type::I32, Type::I64] {
        let mut records: Vec<_> = (names.iter())
            .map(|&name| {
                let function: ::polyasm_plugin_memory::Name =
                    name.parse().unwrap();
                let (count, answers) = function.shape();
                let search =
                    name.starts_with("find") && name != "find_substring";
                let byte = |index| {
                    (name == "fill" && index == 1) || search && index > 1
                };
                let parameters = (0..).take(count).map(|index| Register {
                    index,
                    ty: if byte(index) { Type::I32 } else { ty },
                });
                let word = if name == "compare" { Type::I32 } else { ty };
                let results = vec![word; answers];
                let trap = vec![Instruction::Trap];
                let mut record =
                    self::record(name, parameters.collect(), results, trap);
                record.extension = Some(Extension {
                    namespace: "memory".into(),
                    name: name.into(),
                });
                record
            })
            .collect();
        let (a, b) = (self::int(0), self::int(1));
        let body = vec![Instruction::Return(vec![b])];
        let mut record =
            self::record("compare", vec![a, b], vec![Type::I32], body);
        record.extension = records[3].extension.clone();
        records.push(record);
        let program = Program {
            records,
            ..Program::default()
        };
        let mut loader = Loader {
            memory: true,
            ..Loader::default()
        };
        let mut machines: [&mut dyn Machine; 1] = [&mut loader];
        let compile = Compile {
            program: &program,
            guard: &(),
            placement: &(),
            machines: &mut machines,
        };
        LlvmFrontend.target(&AotBackend, compile).unwrap();
        assert!(loader.object.starts_with(b"\x7fELF"), "{ty:?}");
        for k in 0..12 {
            let entry = format!("\0e{k}\0");
            let entry = entry.as_bytes();
            let named =
                loader.object.windows(entry.len()).any(|it| it == entry);
            assert!(named, "{ty:?} {k}");
        }
    }
}

#[test]
fn test_frontend_target_native_matrix() {
    // A machine of the processor running the process that accelerates the
    // matrix set takes one object, over 32-bit and over 64-bit addresses, in
    // which each product of the set stands as vector code, and the dot
    // product and a product whose parameters depart from the shape of its
    // function enter the engine; each record keeps its entry.
    let names = ["gemm_i32", "gemm_i64", "gemm_f32", "gemm_f64", "dot_f32"];
    for ty in [Type::I32, Type::I64] {
        let records: Vec<_> = (names.iter().chain(&["gemm_f32"]))
            .enumerate()
            .map(|(k, &name)| {
                let count = if k < 4 { 7 } else { 4 };
                let parameters = (0..count).map(|index| Register { index, ty });
                let results = if k == 4 { vec![Type::F32] } else { vec![] };
                let trap = vec![Instruction::Trap];
                let mut record =
                    self::record(name, parameters.collect(), results, trap);
                record.extension = Some(Extension {
                    namespace: "matrix".into(),
                    name: name.into(),
                });
                record
            })
            .collect();
        let program = Program {
            records,
            ..Program::default()
        };
        let mut loader = Loader {
            memory: true,
            ..Loader::default()
        };
        let mut machines: [&mut dyn Machine; 1] = [&mut loader];
        let compile = Compile {
            program: &program,
            guard: &(),
            placement: &(),
            machines: &mut machines,
        };
        LlvmFrontend.target(&AotBackend, compile).unwrap();
        assert!(loader.object.starts_with(b"\x7fELF"), "{ty:?}");
        for k in 0..6 {
            let entry = format!("\0e{k}\0");
            let entry = entry.as_bytes();
            let named =
                loader.object.windows(entry.len()).any(|it| it == entry);
            assert!(named, "{ty:?} {k}");
        }
    }
}

#[test]
fn test_frontend_target_native_math() {
    // A machine of the processor running the process that accelerates the
    // math set takes one object in which the record of a function of the set
    // stands as its body, joining its caller, and each record keeps its
    // entry.
    let (x, y) = (self::float(0), self::float(1));
    let mut exp = self::record(
        "exp",
        vec![x],
        vec![Type::F32],
        vec![Instruction::Return(vec![x])],
    );
    exp.extension = Some(Extension {
        namespace: "math".into(),
        name: "exp_f32".into(),
    });
    let call = vec![
        Instruction::Call {
            record: 0,
            arguments: vec![x],
            results: vec![y],
        },
        Instruction::Return(vec![y]),
    ];
    let main = self::record("main", vec![x], vec![Type::F32], call);
    let program = Program {
        records: vec![exp, main],
        ..Program::default()
    };
    let mut loader = Loader {
        memory: true,
        ..Loader::default()
    };
    let mut machines: [&mut dyn Machine; 1] = [&mut loader];
    let compile = Compile {
        program: &program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    };
    LlvmFrontend.target(&AotBackend, compile).unwrap();
    assert!(loader.object.starts_with(b"\x7fELF"));
    for entry in [&b"\0e0\0"[..], b"\0e1\0"] {
        let named = loader.object.windows(entry.len()).any(|it| it == entry);
        assert!(named, "{entry:?}");
    }
    assert_eq!(loader.opened, 2);
}

#[test]
fn test_frontend_target_native_crc() {
    // A byte loop of a table CRC over a table in the data equal to the table
    // of CRC-32/ISO-HDLC stands as the CRC-32 of the cipher set in the object
    // of a machine of the processor running the process, and over another
    // table as its loop.
    let [c, p, end, b, low, x, scaled, at, t, high, next, step, done] =
        ::std::array::from_fn(|k| self::int(u32::try_from(k).unwrap()));
    let [mask, two, base, eight, one] = [20, 21, 22, 23, 24].map(self::int);
    let constants = [(mask, 255), (two, 2), (base, 1024), (eight, 8), (one, 1)];
    let mut body: Vec<_> = (constants.into_iter())
        .map(|(to, value)| Instruction::Const {
            to,
            value: Value::I32(value),
        })
        .collect();
    let access = |address, bytes| Access {
        address,
        offset: 0,
        bytes,
        atomic: false,
    };
    let binary = |op, to, a, b| Instruction::Binary { op, to, a, b };
    body.extend([
        Instruction::Label(Label(0)),
        Instruction::Load {
            to: b,
            access: access(p, Bytes::One),
            signed: false,
        },
        binary(Binary::And, low, c, mask),
        binary(Binary::Xor, x, low, b),
        binary(Binary::Shl, scaled, x, two),
        binary(Binary::Add, at, scaled, base),
        Instruction::Load {
            to: t,
            access: access(at, Bytes::Four),
            signed: false,
        },
        binary(Binary::ShrU, high, c, eight),
        binary(Binary::Xor, next, t, high),
        binary(Binary::Add, step, p, one),
        Instruction::Compare {
            op: Compare::Eq,
            to: done,
            a: step,
            b: end,
        },
        Instruction::Branch {
            condition: done,
            to: Label(1),
        },
        Instruction::Move { to: c, from: next },
        Instruction::Move { to: p, from: step },
        Instruction::Jump(Label(0)),
        Instruction::Label(Label(1)),
        Instruction::Return(vec![next]),
    ]);
    let table = ::polyasm_plugin_cipher::consts::CRC32;
    let table: Vec<_> = table.into_iter().flat_map(u32::to_le_bytes).collect();
    for (bytes, folds) in
        [(table.clone(), true), ([&[1], &table[1..]].concat(), false)]
    {
        let record =
            self::record("crc", vec![c, p, end], vec![Type::I32], body.clone());
        let program = Program {
            records: vec![record],
            data: vec![Data { at: 1024, bytes }],
            ..Program::default()
        };
        let mut loader = Loader::default();
        let mut machines: [&mut dyn Machine; 1] = [&mut loader];
        let compile = Compile {
            program: &program,
            guard: &(),
            placement: &(),
            machines: &mut machines,
        };
        LlvmFrontend.target(&AotBackend, compile).unwrap();
        let name = b"cipher.crc32.fold";
        let named = loader.object.windows(name.len()).any(|it| it == name);
        assert_eq!(named, folds);
    }
}

#[test]
fn test_frontend_target_native_products() {
    // A loop over a 64-bit index that sums the products of two binary64
    // elements at 32-bit addresses eight bytes an index apart in order, as a
    // compiler of 32-bit addresses writes it, stands in the object of a
    // machine of the processor running the process, which keeps its entry.
    let [a, b, three, w, scaled, x_at, y_at, done] =
        ::std::array::from_fn(|k| self::int(u32::try_from(k).unwrap()));
    let [i, n, one, next, wide_x, wide_y] =
        [8, 9, 10, 11, 12, 13].map(|index| Register {
            index,
            ty: Type::I64,
        });
    let [s, x, y, product, sum] = [14, 15, 16, 17, 18].map(|index| Register {
        index,
        ty: Type::F64,
    });
    let load = |to, address| Instruction::Load {
        to,
        access: Access {
            address,
            offset: 0,
            bytes: Bytes::Eight,
            atomic: false,
        },
        signed: false,
    };
    let binary = |op, to, a, b| Instruction::Binary { op, to, a, b };
    let convert = |op, to, from| Instruction::Convert { op, to, from };
    let body = vec![
        Instruction::Const {
            to: three,
            value: Value::I32(3),
        },
        Instruction::Const {
            to: one,
            value: Value::I64(1),
        },
        Instruction::Label(Label(0)),
        binary(Binary::Add, next, i, one),
        convert(Convert::Wrap, w, i),
        binary(Binary::Shl, scaled, w, three),
        binary(Binary::Add, x_at, a, scaled),
        convert(Convert::ExtendU, wide_x, x_at),
        load(x, wide_x),
        binary(Binary::Add, y_at, b, scaled),
        convert(Convert::ExtendU, wide_y, y_at),
        load(y, wide_y),
        binary(Binary::Mul, product, x, y),
        binary(Binary::Add, sum, s, product),
        Instruction::Compare {
            op: Compare::Eq,
            to: done,
            a: next,
            b: n,
        },
        Instruction::Branch {
            condition: done,
            to: Label(1),
        },
        Instruction::Move { to: s, from: sum },
        Instruction::Move { to: i, from: next },
        Instruction::Jump(Label(0)),
        Instruction::Label(Label(1)),
        Instruction::Return(vec![sum]),
    ];
    let record =
        self::record("products", vec![a, b, i, n, s], vec![Type::F64], body);
    let program = Program {
        records: vec![record],
        ..Program::default()
    };
    let mut loader = Loader::default();
    let mut machines: [&mut dyn Machine; 1] = [&mut loader];
    let compile = Compile {
        program: &program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    };
    LlvmFrontend.target(&AotBackend, compile).unwrap();
    assert!(loader.object.starts_with(b"\x7fELF"));
    let entry = b"\0e0\0";
    assert!(loader.object.windows(entry.len()).any(|it| it == entry));
}

#[test]
fn test_frontend_target_native_gather() {
    // A loop that sums the 32-bit elements its 32-bit indices four bytes apart
    // name, each index checked against a count whose failure calls a record
    // and traps, as a compiler of 32-bit addresses writes it, stands in the
    // object of a machine of the processor running the process, which keeps
    // the entry of each record.
    let [p, end, count, base, s, index] =
        ::std::array::from_fn(|k| self::int(u32::try_from(k).unwrap()));
    let [inside, two, scaled, at, four, next] =
        [6, 7, 8, 9, 10, 11].map(self::int);
    let [value, sum, done, zero] = [12, 13, 14, 15].map(self::int);
    let [wide_p, wide_at] = [16, 17].map(|index| Register {
        index,
        ty: Type::I64,
    });
    let load = |to, address| Instruction::Load {
        to,
        access: Access {
            address,
            offset: 0,
            bytes: Bytes::Four,
            atomic: false,
        },
        signed: false,
    };
    let binary = |op, to, a, b| Instruction::Binary { op, to, a, b };
    let extend = |to, from| Instruction::Convert {
        op: Convert::ExtendU,
        to,
        from,
    };
    let compare = |op, to, a, b| Instruction::Compare { op, to, a, b };
    let body = vec![
        Instruction::Const {
            to: two,
            value: Value::I32(2),
        },
        Instruction::Const {
            to: four,
            value: Value::I32(4),
        },
        Instruction::Label(Label(0)),
        extend(wide_p, p),
        load(index, wide_p),
        compare(Compare::LtU, inside, index, count),
        Instruction::Branch {
            condition: inside,
            to: Label(2),
        },
        Instruction::Const {
            to: zero,
            value: Value::I32(0),
        },
        Instruction::Call {
            record: 1,
            arguments: vec![zero],
            results: vec![],
        },
        Instruction::Trap,
        Instruction::Label(Label(2)),
        binary(Binary::Shl, scaled, index, two),
        binary(Binary::Add, at, base, scaled),
        binary(Binary::Add, next, p, four),
        extend(wide_at, at),
        load(value, wide_at),
        binary(Binary::Add, sum, value, s),
        compare(Compare::Eq, done, next, end),
        Instruction::Branch {
            condition: done,
            to: Label(1),
        },
        Instruction::Move { to: s, from: sum },
        Instruction::Move { to: p, from: next },
        Instruction::Jump(Label(0)),
        Instruction::Label(Label(1)),
        Instruction::Return(vec![sum]),
    ];
    let parameters = vec![p, end, count, base, s];
    let record = self::record("gather", parameters, vec![Type::I32], body);
    let stop = vec![Instruction::Return(vec![])];
    let called = self::record("stop", vec![zero], vec![], stop);
    let program = Program {
        records: vec![record, called],
        ..Program::default()
    };
    let mut loader = Loader::default();
    let mut machines: [&mut dyn Machine; 1] = [&mut loader];
    let compile = Compile {
        program: &program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    };
    LlvmFrontend.target(&AotBackend, compile).unwrap();
    assert!(loader.object.starts_with(b"\x7fELF"));
    for entry in [&b"\0e0\0"[..], b"\0e1\0"] {
        let named = loader.object.windows(entry.len()).any(|it| it == entry);
        assert!(named, "{entry:?}");
    }
}

#[test]
fn test_frontend_target_native_vector() {
    // A machine of the processor running the process that accelerates the
    // vector set takes one object in which the record of a function of the
    // set over the lanes of its vectors stands as one vector operation,
    // joining its caller, and each record keeps its entry.
    let lanes: Vec<_> = (0..8).map(self::int).collect();
    let mut mul = self::record(
        "i32x4_mul",
        lanes.clone(),
        vec![Type::I32; 4],
        vec![Instruction::Return(lanes[..4].to_vec())],
    );
    mul.extension = Some(Extension {
        namespace: "vector".into(),
        name: "i32x4_mul".into(),
    });
    let results: Vec<_> = (8..12).map(self::int).collect();
    let call = vec![
        Instruction::Call {
            record: 0,
            arguments: lanes.clone(),
            results: results.clone(),
        },
        Instruction::Return(results),
    ];
    let main = self::record("main", lanes, vec![Type::I32; 4], call);
    let program = Program {
        records: vec![mul, main],
        ..Program::default()
    };
    let mut loader = Loader {
        memory: true,
        ..Loader::default()
    };
    let mut machines: [&mut dyn Machine; 1] = [&mut loader];
    let compile = Compile {
        program: &program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    };
    LlvmFrontend.target(&AotBackend, compile).unwrap();
    assert!(loader.object.starts_with(b"\x7fELF"));
    for entry in [&b"\0e0\0"[..], b"\0e1\0"] {
        let named = loader.object.windows(entry.len()).any(|it| it == entry);
        assert!(named, "{entry:?}");
    }
    assert_eq!(loader.opened, 2);
}

/// A machine of the processor running the process, which keeps the object it
/// loads and counts the records it opens, and accelerates the memory, the
/// math and the vector sets where `memory` holds.
#[derive(Default)]
struct Loader {
    object: Vec<u8>,
    opened: u32,
    memory: bool,
}

impl Emitter for Loader {
    fn register(&mut self, ty: Type) -> Register {
        Register { index: 0, ty }
    }

    fn label(&mut self) -> Label {
        Label(0)
    }
}

impl Environment for Loader {
    fn memory(&mut self) -> &mut [u8] {
        &mut []
    }
}

impl Machine for Loader {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            architecture: Architecture::Host,
            ..Capabilities::default()
        }
    }

    fn accelerates(&self, extension: &Extension) -> bool {
        let sets = ["memory", "math", "matrix", "vector"];
        self.memory && sets.contains(&&*extension.namespace)
    }

    fn load(
        &mut self,
        _program: &Program,
        objects: &[Vec<u8>],
    ) -> ::wasm_direct_core::result::Result<bool> {
        self.object = objects.concat();
        Ok(true)
    }

    fn open(
        &mut self,
        _program: &Program,
        _record: u32,
    ) -> ::wasm_direct_core::result::Result<()> {
        self.opened += 1;
        Ok(())
    }

    fn emit_record(
        &mut self,
        _record: &Record,
    ) -> ::wasm_direct_core::result::Result<()> {
        Ok(())
    }

    fn close(&mut self) -> ::wasm_direct_core::result::Result<usize> {
        Ok(0)
    }
}

/// Answers the program of `text`, a module of 32-bit addresses.
fn translate(text: &str) -> Program {
    let text = format!("target datalayout = \"e-p:32:32\"\n{text}");
    LlvmFrontend.translate(text.as_bytes()).unwrap()
}

/// Answers the values the entry of `text`, a module of 32-bit addresses,
/// returns through the interpreted backend.
fn run(text: &str) -> Vec<Value> {
    let program = self::translate(text);
    let compile = Compile {
        program: &program,
        guard: &(),
        placement: &(),
        machines: &mut [],
    };
    InterpretBackend.compile(compile).unwrap().unwrap()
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
        extension: None,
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
