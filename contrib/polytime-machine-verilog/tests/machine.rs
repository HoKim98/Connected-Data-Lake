use ::polytime_backend_aot::AotBackend;
use ::polytime_core::{
    Result,
    backend::{Backend, Compile},
    ir::{
        Access, Architecture, Atomic, Attributes, Binary, Bytes, Compare,
        Convert, Data, Families, Gemm, Import, Instruction, Label, Matrix,
        Program, Record, Register, Type, Unary, Value,
    },
    machine::{Capabilities, Emitter, Environment, Machine},
};
use ::polytime_machine_verilog::VerilogMachine;
use ::std::mem::take;
use ::wasm_direct_core::{error::ErrorKind, primitive::SplitPrimitive};

/// An operation on two values and its spelling in Rust over `T`.
type Spelled<T> = (Binary, fn(T, T) -> T);

/// A comparison and its spelling in Rust over the signed and the unsigned
/// readings of two values.
type Compared = (Compare, fn([i64; 2], [u64; 2]) -> bool);

#[test]
fn test_machine_capabilities() {
    // The machine spells the integer base, atomics, division, the size of
    // linear memory and the complex families over integers, demands bounded
    // memory, and holds zero bytes of memory and zero globals by default.
    let spells = Families::ATOMIC
        | Families::DIVIDE
        | Families::GROW
        | Families::MEMORY
        | Families::ARRAY
        | Families::MATRIX;
    let capabilities = Capabilities {
        spells,
        accelerates: Families::empty(),
        demands: Attributes::BOUNDED_MEMORY,
        architecture: Architecture::Fpga,
    };
    let mut machine = VerilogMachine::default();
    assert_eq!(machine.capabilities(), capabilities);
    assert!(machine.memory().is_empty());
    assert!(machine.globals().is_empty());
}

#[test]
fn test_machine_integer_binary() {
    // Every operation follows its WebAssembly meaning over two parameters of
    // each width.
    let narrow: [Spelled<u32>; 15] = [
        (Binary::Add, u32::wrapping_add),
        (Binary::Sub, u32::wrapping_sub),
        (Binary::Mul, u32::wrapping_mul),
        (Binary::DivS, |a, b| {
            a.cast_signed()
                .wrapping_div(b.cast_signed())
                .cast_unsigned()
        }),
        (Binary::DivU, |a, b| a / b),
        (Binary::RemS, |a, b| {
            a.cast_signed()
                .wrapping_rem(b.cast_signed())
                .cast_unsigned()
        }),
        (Binary::RemU, |a, b| a % b),
        (Binary::And, |a, b| a & b),
        (Binary::Or, |a, b| a | b),
        (Binary::Xor, |a, b| a ^ b),
        (Binary::Shl, u32::wrapping_shl),
        (Binary::ShrS, |a, b| {
            a.cast_signed().wrapping_shr(b).cast_unsigned()
        }),
        (Binary::ShrU, u32::wrapping_shr),
        (Binary::Rotl, u32::rotate_left),
        (Binary::Rotr, u32::rotate_right),
    ];
    let program = self::binaries(&narrow.map(|(op, _)| op), Type::I32);
    let mut machine = self::laid(&program);
    let pairs = [
        (0xffff_fff0, 3),
        (7, 0xffff_fffe),
        (0x8000_0000, 33),
        (12_345, 0x7fff_ffff),
    ];
    for (a, b) in pairs {
        let arguments = [Value::I32(a), Value::I32(b)];
        let answers = self::run(&mut machine, 0, &arguments, 15);
        let expected = narrow.map(|(_, f)| Value::I32(f(a, b)));
        assert_eq!(answers.unwrap(), expected, "{a:#x} and {b:#x}");
    }
    let wide: [Spelled<u64>; 15] = [
        (Binary::Add, u64::wrapping_add),
        (Binary::Sub, u64::wrapping_sub),
        (Binary::Mul, u64::wrapping_mul),
        (Binary::DivS, |a, b| {
            a.cast_signed()
                .wrapping_div(b.cast_signed())
                .cast_unsigned()
        }),
        (Binary::DivU, |a, b| a / b),
        (Binary::RemS, |a, b| {
            a.cast_signed()
                .wrapping_rem(b.cast_signed())
                .cast_unsigned()
        }),
        (Binary::RemU, |a, b| a % b),
        (Binary::And, |a, b| a & b),
        (Binary::Or, |a, b| a | b),
        (Binary::Xor, |a, b| a ^ b),
        (Binary::Shl, |a, b| a.wrapping_shl(b.low_half())),
        (Binary::ShrS, |a, b| {
            a.cast_signed().wrapping_shr(b.low_half()).cast_unsigned()
        }),
        (Binary::ShrU, |a, b| a.wrapping_shr(b.low_half())),
        (Binary::Rotl, |a, b| a.rotate_left(b.low_half())),
        (Binary::Rotr, |a, b| a.rotate_right(b.low_half())),
    ];
    let program = self::binaries(&wide.map(|(op, _)| op), Type::I64);
    let mut machine = self::laid(&program);
    let pairs = [
        (0xffff_ffff_ffff_fff0, 3),
        (7, 0xffff_ffff_ffff_fffe),
        (0x8000_0000_0000_0000, 65),
        (0x0123_4567_89ab_cdef, 0x7fff_ffff),
    ];
    for (a, b) in pairs {
        let arguments = [Value::I64(a), Value::I64(b)];
        let answers = self::run(&mut machine, 0, &arguments, 15);
        let expected = wide.map(|(_, f)| Value::I64(f(a, b)));
        assert_eq!(answers.unwrap(), expected, "{a:#x} and {b:#x}");
    }
}

#[test]
fn test_machine_division_stops() {
    // A zero divisor stops each division, the least value divided by -1 stops
    // the signed quotient, and the signed remainder of that pair answers zero.
    let ops = [Binary::DivS, Binary::DivU, Binary::RemS, Binary::RemU];
    for ty in [Type::I32, Type::I64] {
        let least = match ty {
            Type::I32 => i64::from(i32::MIN),
            _ => i64::MIN,
        };
        let (least, minus) = (self::word(ty, least), self::word(ty, -1));
        let (zero, one) = (self::word(ty, 0), self::word(ty, 1));
        let mut machine = self::laid(&self::binaries(&ops, ty));
        let stop = self::run(&mut machine, 0, &[least, zero], 4).unwrap_err();
        assert_eq!(*stop.kind(), ErrorKind::Interrupted);
        let stop = self::run(&mut machine, 0, &[least, minus], 4).unwrap_err();
        assert_eq!(*stop.kind(), ErrorKind::Interrupted);
        for (op, answer) in [(Binary::RemS, zero), (Binary::DivU, zero)] {
            let mut machine = self::laid(&self::binaries(&[op], ty));
            let answers = self::run(&mut machine, 0, &[least, minus], 1);
            assert_eq!(answers.unwrap(), [answer], "{op:?} of {ty:?}");
        }
        let mut machine = self::laid(&self::binaries(&[Binary::RemU], ty));
        let answers = self::run(&mut machine, 0, &[minus, minus], 1);
        assert_eq!(answers.unwrap(), [zero], "{ty:?}");
        let mut machine = self::laid(&self::binaries(&[Binary::DivS], ty));
        let answers = self::run(&mut machine, 0, &[minus, minus], 1);
        assert_eq!(answers.unwrap(), [one], "{ty:?}");
    }
}

#[test]
fn test_machine_integer_unary() {
    // Each count and extension follows its WebAssembly meaning over a
    // parameter of each width.
    let ops = [
        Unary::Clz,
        Unary::Ctz,
        Unary::Popcnt,
        Unary::Eqz,
        Unary::Extend8S,
        Unary::Extend16S,
    ];
    let narrow: [fn(u32) -> u32; 6] = [
        u32::leading_zeros,
        u32::trailing_zeros,
        u32::count_ones,
        |x| u32::from(x == 0),
        |x| i32::from(x.to_le_bytes()[0].cast_signed()).cast_unsigned(),
        |x| {
            let [a, b, ..] = x.to_le_bytes();
            i32::from(i16::from_le_bytes([a, b])).cast_unsigned()
        },
    ];
    let mut machine = self::laid(&self::unaries(&ops, Type::I32));
    for x in [0, 1, 0x80, 0x8000, 0xffff_fff0, 0x8000_0000] {
        let answers = self::run(&mut machine, 0, &[Value::I32(x)], 6);
        let expected = narrow.map(|f| Value::I32(f(x)));
        assert_eq!(answers.unwrap(), expected, "{x:#x}");
    }
    let ops = [ops.as_slice(), &[Unary::Extend32S]].concat();
    let wide: [fn(u64) -> u64; 7] = [
        |x| u64::from(x.leading_zeros()),
        |x| u64::from(x.trailing_zeros()),
        |x| u64::from(x.count_ones()),
        |x| u64::from(x == 0),
        |x| i64::from(x.to_le_bytes()[0].cast_signed()).cast_unsigned(),
        |x| {
            let [a, b, ..] = x.to_le_bytes();
            i64::from(i16::from_le_bytes([a, b])).cast_unsigned()
        },
        |x| i64::from(x.low_half().cast_signed()).cast_unsigned(),
    ];
    let mut machine = self::laid(&self::unaries(&ops, Type::I64));
    for x in [0, 1, 0x8000_0000, 0xffff_ffff_ffff_fff0, 1 << 63] {
        let answers = self::run(&mut machine, 0, &[Value::I64(x)], 7);
        // `Eqz` answers into a 32-bit register
        let mut expected = wide.map(|f| Value::I64(f(x)));
        expected[3] = Value::I32(u32::from(x == 0));
        assert_eq!(answers.unwrap(), expected, "{x:#x}");
    }
}

#[test]
fn test_machine_integer_compare() {
    // Every comparison follows its WebAssembly meaning over each width, the
    // signed ones reading the top bit of the width as the sign.
    let ops: [Compared; 10] = [
        (Compare::Eq, |_, [a, b]| a == b),
        (Compare::Ne, |_, [a, b]| a != b),
        (Compare::LtS, |[a, b], _| a < b),
        (Compare::LtU, |_, [a, b]| a < b),
        (Compare::GtS, |[a, b], _| a > b),
        (Compare::GtU, |_, [a, b]| a > b),
        (Compare::LeS, |[a, b], _| a <= b),
        (Compare::LeU, |_, [a, b]| a <= b),
        (Compare::GeS, |[a, b], _| a >= b),
        (Compare::GeU, |_, [a, b]| a >= b),
    ];
    let pairs = [(1, 2), (-1, 1), (5, 5), (i64::MIN, i64::MAX), (-3, -7)];
    for ty in [Type::I32, Type::I64] {
        let (a, b) = (self::register(0, ty), self::register(1, ty));
        let program = self::writes(vec![a, b], &[Type::I32; 10], |k, to| {
            Instruction::Compare {
                op: ops[k].0,
                to,
                a,
                b,
            }
        });
        let mut machine = self::laid(&program);
        for (x, y) in pairs {
            // a 32-bit pair takes the least and the most of its width
            let [x, y] = [x, y].map(|each| match ty {
                Type::I32 => each.clamp(i32::MIN.into(), i32::MAX.into()),
                _ => each,
            });
            let (left, right) = (self::word(ty, x), self::word(ty, y));
            let unsigned = [left, right].map(self::bits);
            let answers = self::run(&mut machine, 0, &[left, right], 10);
            let expected =
                ops.map(|(_, f)| Value::I32(f([x, y], unsigned).into()));
            assert_eq!(answers.unwrap(), expected, "{x} and {y} of {ty:?}");
        }
    }
}

#[test]
fn test_machine_moves() {
    // Constants, moves, selections and the conversions between integers
    // follow their WebAssembly meaning, and a reinterpretation and a float
    // constant move their bits.
    let (wide, narrow) =
        (self::register(0, Type::I64), self::register(1, Type::I32));
    let flag = self::register(2, Type::I32);
    let types = [
        Type::I32,
        Type::I64,
        Type::I64,
        Type::F64,
        Type::F32,
        Type::F32,
        Type::I64,
    ];
    let program = self::writes(vec![wide, narrow, flag], &types, |k, to| {
        let earlier = |index: u32| {
            let k = usize::try_from(index).unwrap() - 3;
            self::register(index, types[k])
        };
        match k {
            0 => Instruction::Convert {
                op: Convert::Wrap,
                to,
                from: wide,
            },
            1 => Instruction::Convert {
                op: Convert::ExtendS,
                to,
                from: narrow,
            },
            2 => Instruction::Convert {
                op: Convert::ExtendU,
                to,
                from: narrow,
            },
            3 => Instruction::Convert {
                op: Convert::Reinterpret,
                to,
                from: wide,
            },
            4 => Instruction::Const {
                to,
                value: Value::F32(0x3f80_0000),
            },
            5 => Instruction::Move {
                to,
                from: earlier(7),
            },
            _ => Instruction::Select {
                to,
                condition: flag,
                then: earlier(4),
                otherwise: earlier(5),
            },
        }
    });
    let mut machine = self::laid(&program);
    let (bits, half) = (0x1234_5678_9abc_def0, 0x8000_0001);
    for (condition, selected) in [(1, 0xffff_ffff_8000_0001), (0, half)] {
        let arguments = [
            Value::I64(bits),
            Value::I32(half.low_half()),
            Value::I32(condition),
        ];
        let answers = self::run(&mut machine, 0, &arguments, 7);
        let expected = [
            Value::I32(0x9abc_def0),
            Value::I64(0xffff_ffff_8000_0001),
            Value::I64(half),
            Value::F64(bits),
            Value::F32(0x3f80_0000),
            Value::F32(0x3f80_0000),
            Value::I64(selected),
        ];
        assert_eq!(answers.unwrap(), expected, "{condition}");
    }
}

#[test]
fn test_machine_loads_and_stores() {
    // Each load reads its bytes from the lowest, widening with the sign or
    // with zero bits, and each store writes the low bytes of its register.
    let base = self::register(0, Type::I32);
    let loads = [
        (Type::I32, 8, Bytes::One, false),
        (Type::I32, 8, Bytes::One, true),
        (Type::I32, 9, Bytes::Two, true),
        (Type::I32, 9, Bytes::Two, false),
        (Type::I64, 8, Bytes::Four, true),
        (Type::I64, 8, Bytes::Eight, false),
        (Type::I32, 12, Bytes::Four, false),
        (Type::I64, 12, Bytes::Four, true),
    ];
    let types = loads.map(|(ty, ..)| ty);
    let mut program = self::writes(vec![base], &types, |k, to| {
        let (_, offset, bytes, signed) = loads[k];
        Instruction::Load {
            to,
            access: self::access(base, offset, bytes),
            signed,
        }
    });
    let (wide, narrow) =
        (self::register(20, Type::I64), self::register(21, Type::I32));
    let stores = [
        Instruction::Const {
            to: wide,
            value: Value::I64(0x1122_3344_5566_7788),
        },
        Instruction::Const {
            to: narrow,
            value: Value::I32(0xabcd_ef01),
        },
        Instruction::Store {
            from: wide,
            access: self::access(base, 32, Bytes::Eight),
        },
        Instruction::Store {
            from: narrow,
            access: self::access(base, 40, Bytes::Two),
        },
        Instruction::Store {
            from: narrow,
            access: self::access(base, 42, Bytes::One),
        },
    ];
    let loads = take(&mut program.records[0].body);
    program.records[0].body = stores.into_iter().chain(loads).collect();
    program.pages = 1;
    let bytes = vec![0x80, 0x7f, 0xff, 0x01, 0x23, 0x45, 0x67, 0x89];
    program.data = vec![Data { at: 8, bytes }];
    let mut machine = self::laid(&program);
    let answers = self::run(&mut machine, 0, &[Value::I32(0)], 8);
    let expected = [
        Value::I32(0x80),
        Value::I32(0xffff_ff80),
        Value::I32(0xffff_ff7f),
        Value::I32(0xff7f),
        Value::I64(0x01ff_7f80),
        Value::I64(0x8967_4523_01ff_7f80),
        Value::I32(0x8967_4523),
        Value::I64(0xffff_ffff_8967_4523),
    ];
    assert_eq!(answers.unwrap(), expected);
    let written = [
        0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x01, 0xef, 0x01,
    ];
    assert_eq!(machine.memory()[32..43], written);
    assert_eq!(machine.memory().len(), 65536);
    // An access past linear memory stops the run.
    let stop = self::run(&mut machine, 0, &[Value::I32(65530)], 8).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Interrupted);
}

#[test]
fn test_machine_atomics() {
    // Each atomic operation writes the value it read and its answer into
    // memory, an exchange writes where memory holds the expected value, and
    // an atomic access off its alignment stops the run.
    let (base, value) =
        (self::register(0, Type::I32), self::register(1, Type::I32));
    let atomic = |offset| Access {
        atomic: true,
        ..self::access(base, offset, Bytes::Four)
    };
    let steps = [
        (Some(Atomic::Add), 5),
        (Some(Atomic::Sub), 3),
        (Some(Atomic::And), 6),
        (Some(Atomic::Or), 9),
        (Some(Atomic::Xor), 1),
        (Some(Atomic::Swap), 100),
        (None, 100),
        (None, 5),
    ];
    let mut body = Vec::new();
    let mut values = Vec::new();
    for ((op, operand), index) in steps.into_iter().zip(10..) {
        let to = self::register(index, Type::I32);
        body.push(Instruction::Const {
            to: value,
            value: Value::I32(operand),
        });
        body.push(match op {
            Some(op) => Instruction::Atomic {
                op,
                to,
                access: atomic(16),
                value,
            },
            None => Instruction::Exchange {
                to,
                access: atomic(16),
                expected: value,
                replacement: self::register(40, Type::I32),
            },
        });
        values.push(to);
    }
    body.insert(
        0,
        Instruction::Const {
            to: self::register(40, Type::I32),
            value: Value::I32(7),
        },
    );
    let (wide, seven) =
        (self::register(20, Type::I64), self::register(41, Type::I64));
    body.push(Instruction::Const {
        to: seven,
        value: Value::I64(7),
    });
    body.push(Instruction::Atomic {
        op: Atomic::Add,
        to: wide,
        access: Access {
            bytes: Bytes::Eight,
            ..atomic(24)
        },
        value: seven,
    });
    body.push(Instruction::Load {
        to: self::register(21, Type::I32),
        access: atomic(17),
        signed: false,
    });
    values.push(wide);
    let mut program = self::transition(vec![base], body, values);
    (program.pages, program.data) = (
        1,
        vec![Data {
            at: 16,
            bytes: vec![10],
        }],
    );
    let mut machine = self::laid(&program);
    let stop = self::run(&mut machine, 0, &[Value::I32(0)], 9).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Interrupted);
    assert_eq!(machine.memory()[16..20], [7, 0, 0, 0]);
    assert_eq!(machine.memory()[24..32], [7, 0, 0, 0, 0, 0, 0, 0]);
    // Short of the unaligned load the run answers the value each step read.
    let body = &mut program.records[0].body;
    body.remove(body.len() - 2);
    let mut machine = self::laid(&program);
    let answers = self::run(&mut machine, 0, &[Value::I32(0)], 9);
    let mut expected = [10, 15, 12, 4, 13, 12, 100, 7].map(Value::I32).to_vec();
    expected.push(Value::I64(0));
    assert_eq!(answers.unwrap(), expected);
}

#[test]
fn test_machine_memory_size() {
    // Linear memory keeps its size: `MemoryGrow` answers the size for zero
    // pages and all ones for every other count.
    let pages = self::register(0, Type::I32);
    let types = [Type::I32, Type::I32, Type::I64];
    let mut program = self::writes(vec![pages], &types, |k, to| match k {
        0 => Instruction::MemorySize { to },
        _ => Instruction::MemoryGrow { to, pages },
    });
    program.pages = 2;
    let mut machine = self::laid(&program);
    for (count, answer) in [(0, 2), (3, u64::MAX)] {
        let answers = self::run(&mut machine, 0, &[Value::I32(count)], 3);
        let expected = [
            Value::I32(2),
            self::word(Type::I32, answer.cast_signed()),
            Value::I64(answer),
        ];
        assert_eq!(answers.unwrap(), expected, "{count}");
    }
    assert_eq!(machine.memory().len(), 2 * 65536);
}

#[test]
fn test_machine_calls() {
    // A call passes its arguments into the next frame and takes the values
    // of the return, a record calls itself down to the 64th frame, and the
    // call past it stops the run.
    let n = self::register(0, Type::I64);
    let (product, first, second) = (
        self::register(1, Type::I64),
        self::register(2, Type::I64),
        self::register(3, Type::I64),
    );
    let entry = self::record(
        vec![n],
        vec![Type::I64; 3],
        vec![
            Instruction::Call {
                record: 1,
                arguments: vec![n],
                results: vec![product],
            },
            Instruction::Call {
                record: 2,
                arguments: vec![n, product],
                results: vec![first, second],
            },
            Instruction::Return(vec![product, first, second]),
        ],
    );
    let (one, flag, less, inner) = (
        self::register(1, Type::I64),
        self::register(2, Type::I32),
        self::register(3, Type::I64),
        self::register(4, Type::I64),
    );
    let factorial = self::record(
        vec![n],
        vec![Type::I64],
        vec![
            Instruction::Const {
                to: one,
                value: Value::I64(1),
            },
            Instruction::Compare {
                op: Compare::LeS,
                to: flag,
                a: n,
                b: one,
            },
            Instruction::Branch {
                condition: flag,
                to: Label(0),
            },
            Instruction::Binary {
                op: Binary::Sub,
                to: less,
                a: n,
                b: one,
            },
            Instruction::Call {
                record: 1,
                arguments: vec![less],
                results: vec![inner],
            },
            Instruction::Binary {
                op: Binary::Mul,
                to: inner,
                a: inner,
                b: n,
            },
            Instruction::Return(vec![inner]),
            Instruction::Label(Label(0)),
            Instruction::Return(vec![one]),
        ],
    );
    let (a, b) = (self::register(5, Type::I64), self::register(9, Type::I64));
    let swap = self::record(
        vec![a, b],
        vec![Type::I64; 2],
        vec![Instruction::Return(vec![b, a])],
    );
    let program = self::program(vec![entry, factorial, swap]);
    let mut machine = self::laid(&program);
    for count in [1, 20, 63] {
        let product = (1..=count).fold(1, u64::wrapping_mul);
        let answers = self::run(&mut machine, 0, &[Value::I64(count)], 3);
        let expected = [product, product, count].map(Value::I64);
        assert_eq!(answers.unwrap(), expected, "{count}");
    }
    let stop = self::run(&mut machine, 0, &[Value::I64(64)], 3).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Interrupted);
    // Every closed record is entered on its own.
    let answers =
        self::run(&mut machine, 2, &[Value::I64(4), Value::I64(5)], 2);
    assert_eq!(answers.unwrap(), [Value::I64(5), Value::I64(4)]);
}

#[test]
fn test_machine_transfers_and_globals() {
    // A loop turns over its branch until the count runs out, a switch takes
    // the target its index selects and the default past the end, a body
    // answers zeros past its end, and the globals carry over from one entry
    // to the next.
    let (n, sum, done, one) = (
        self::register(0, Type::I32),
        self::register(1, Type::I32),
        self::register(2, Type::I32),
        self::register(3, Type::I32),
    );
    let (count, step) =
        (self::register(4, Type::I64), self::register(5, Type::I64));
    let looping = self::record(
        vec![n],
        vec![Type::I32, Type::I64],
        vec![
            Instruction::Const {
                to: sum,
                value: Value::I32(0),
            },
            Instruction::Const {
                to: one,
                value: Value::I32(1),
            },
            Instruction::Label(Label(3)),
            Instruction::Unary {
                op: Unary::Eqz,
                to: done,
                from: n,
            },
            Instruction::Branch {
                condition: done,
                to: Label(9),
            },
            Instruction::Binary {
                op: Binary::Add,
                to: sum,
                a: sum,
                b: n,
            },
            Instruction::Binary {
                op: Binary::Sub,
                to: n,
                a: n,
                b: one,
            },
            Instruction::Jump(Label(3)),
            Instruction::Label(Label(9)),
            Instruction::GlobalGet {
                to: count,
                global: 1,
            },
            Instruction::Const {
                to: step,
                value: Value::I64(1),
            },
            Instruction::Binary {
                op: Binary::Add,
                to: count,
                a: count,
                b: step,
            },
            Instruction::GlobalSet {
                global: 1,
                from: count,
            },
            Instruction::Return(vec![sum, count]),
        ],
    );
    let index = self::register(0, Type::I32);
    let mut cases = vec![Instruction::Switch {
        index,
        targets: vec![Label(0), Label(1), Label(2)],
        default: Label(3),
    }];
    for (label, answer) in (0..4).zip([10, 11, 12, 99]) {
        let to = self::register(1, Type::I32);
        cases.push(Instruction::Label(Label(label)));
        cases.push(Instruction::Const {
            to,
            value: Value::I32(answer),
        });
        cases.push(Instruction::Return(vec![to]));
    }
    let switch = self::record(vec![index], vec![Type::I32], cases);
    let empty = self::record(Vec::new(), vec![Type::I64; 2], Vec::new());
    let mut program = self::program(vec![looping, switch, empty]);
    program.globals = vec![Value::I32(5), Value::I64(100)];
    let mut machine = self::laid(&program);
    for (n, entries) in [(10, 101), (0, 102), (100, 103)] {
        let answers = self::run(&mut machine, 0, &[Value::I32(n)], 2);
        let expected = [Value::I32(n * (n + 1) / 2), Value::I64(entries)];
        assert_eq!(answers.unwrap(), expected, "{n}");
    }
    assert_eq!(machine.globals(), [Value::I32(5), Value::I64(103)]);
    for (index, answer) in [(0, 10), (1, 11), (2, 12), (3, 99), (70, 99)] {
        let answers = self::run(&mut machine, 1, &[Value::I32(index)], 1);
        assert_eq!(answers.unwrap(), [Value::I32(answer)], "{index}");
    }
    let answers = self::run(&mut machine, 2, &[], 2);
    assert_eq!(answers.unwrap(), [Value::I64(0); 2]);
}

#[test]
fn test_machine_complex() {
    // Every complex instruction over integers runs the arms of its default
    // body: zips, maps, folds, dot products, axpy, matrix products, fills and
    // copies over overlapping ranges both ways.
    let addresses = [0, 16, 32, 48, 64, 80, 112, 114, 128, 130];
    let [a, b, sums, counts, products, fill, ahead, behind, low, high] =
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]
            .map(|index| self::register(index, Type::I32));
    let places =
        (0..)
            .zip(addresses)
            .map(|(index, address)| Instruction::Const {
                to: self::register(index, Type::I32),
                value: Value::I32(address),
            });
    let mut body: Vec<Instruction> = places.collect();
    let [four, two, total, dot, byte] =
        [10, 11, 12, 13, 14].map(|index| self::register(index, Type::I32));
    for (to, value) in [(four, 4), (two, 2), (total, 0), (dot, 0), (byte, 0xab)]
    {
        body.push(Instruction::Const {
            to,
            value: Value::I32(value),
        });
    }
    let matrix = |address| Matrix {
        address,
        stride: two,
    };
    body.extend([
        Instruction::Zip {
            op: Binary::Add,
            element: Type::I32,
            to: sums,
            a,
            b,
            count: four,
        },
        Instruction::Map {
            op: Unary::Clz,
            element: Type::I32,
            to: counts,
            from: a,
            count: four,
        },
        Instruction::Reduce {
            op: Binary::Add,
            to: total,
            from: a,
            count: four,
        },
        Instruction::Dot {
            to: dot,
            a,
            b,
            count: four,
        },
        Instruction::Axpy {
            alpha: two,
            x: a,
            y: b,
            count: four,
        },
        Instruction::Gemm(Gemm {
            element: Type::I32,
            rows: two,
            columns: two,
            depth: two,
            a: matrix(a),
            b: matrix(b),
            c: matrix(products),
        }),
        Instruction::MemoryFill {
            to: fill,
            value: byte,
            length: four,
        },
        Instruction::MemoryCopy {
            to: behind,
            from: ahead,
            length: four,
        },
        Instruction::MemoryCopy {
            to: low,
            from: high,
            length: four,
        },
    ]);
    let mut program = self::transition(Vec::new(), body, vec![total, dot]);
    let words =
        |values: [u32; 4]| values.into_iter().flat_map(u32::to_le_bytes);
    program.pages = 1;
    program.data = vec![
        Data {
            at: 0,
            bytes: words([1, 2, 3, 4]).chain(words([5, 6, 7, 8])).collect(),
        },
        Data {
            at: 112,
            bytes: (1..=8).collect(),
        },
        Data {
            at: 128,
            bytes: (1..=8).collect(),
        },
    ];
    let mut machine = self::laid(&program);
    let answers = self::run(&mut machine, 0, &[], 2);
    assert_eq!(answers.unwrap(), [Value::I32(10), Value::I32(70)]);
    let memory = machine.memory();
    let read = |at: usize| -> Vec<u8> { memory[at..at + 16].to_vec() };
    assert_eq!(read(16), words([7, 10, 13, 16]).collect::<Vec<_>>());
    assert_eq!(read(32), words([6, 8, 10, 12]).collect::<Vec<_>>());
    assert_eq!(read(48), words([31, 30, 30, 29]).collect::<Vec<_>>());
    assert_eq!(read(64), words([33, 42, 73, 94]).collect::<Vec<_>>());
    assert_eq!(memory[80..85], [0xab, 0xab, 0xab, 0xab, 0]);
    assert_eq!(memory[112..120], [1, 2, 1, 2, 3, 4, 7, 8]);
    assert_eq!(memory[128..136], [3, 4, 5, 6, 5, 6, 7, 8]);
}

#[test]
fn test_machine_design() {
    // The design is the module `polytime` with one arm for each clock, and
    // the close of a record answers the bytes of its arms.
    let (x, sum) = (self::register(0, Type::I32), self::register(1, Type::I32));
    let program = self::transition(
        vec![x],
        vec![Instruction::Binary {
            op: Binary::Add,
            to: sum,
            a: x,
            b: x,
        }],
        vec![sum],
    );
    let mut machine = VerilogMachine::default();
    let laid = self::compile(&program, &mut machine).unwrap();
    let design = String::from_utf8(Vec::<u8>::from(&machine)).unwrap();
    let expected = "module polytime (
  input wire clk,
  input wire rst_n,
  input wire [63:0] record,
  input wire [63:0] arguments,
  output wire done,
  output wire trapped,
  output wire [63:0] results
);
  reg [63:0] pc;
  reg [63:0] d;
  reg [63:0] x [0:63][0:1];
  reg [63:0] back [0:63];
  reg [63:0] answer [0:0];
  reg [63:0] g [0:0];
  reg [7:0] memory [0:0];
  integer i;
  function [63:0] clz(input [63:0] v);
    integer k;
    begin
      clz = 64'd64;
      for (k = 0; k < 64; k = k + 1) if (v[k]) clz = 63 - k;
    end
  endfunction
  function [63:0] ctz(input [63:0] v);
    integer k;
    begin
      ctz = 64'd64;
      for (k = 63; k >= 0; k = k - 1) if (v[k]) ctz = k;
    end
  endfunction
  function [63:0] popcnt(input [63:0] v);
    integer k;
    begin
      popcnt = 64'd0;
      for (k = 0; k < 64; k = k + 1) popcnt = popcnt + v[k];
    end
  endfunction
  assign done = pc == 64'd0;
  assign trapped = pc == 64'd1;
  assign results = {answer[0]};
  localparam [63:0] R0 = 64'd2;
  initial begin
    for (i = 0; i <= 0; i = i + 1) memory[i] = 8'd0;
  end
  always @(posedge clk) begin
    if (!rst_n) begin
      d <= 64'd0;
      back[0] <= 64'd0;
      case (record)
        64'd0: begin
          x[0][0] <= arguments[31:0];
          pc <= R0;
        end
        default: pc <= 64'd1;
      endcase
    end else begin
      case (pc)
        64'd2: begin
          x[d][1] <= ((x[d][0] + x[d][0]) & 64'd4294967295);
          pc <= (pc + 64'd1);
        end
        64'd3: begin
          answer[0] <= x[d][1];
          d <= (d - 64'd1);
          pc <= back[d];
        end
        64'd4: begin
          answer[0] <= 64'd0;
          d <= (d - 64'd1);
          pc <= back[d];
        end
        default: ;
      endcase
    end
  end
endmodule
";
    assert_eq!(design, expected);
    // Each of the three arms stands after its `case` item and before a line
    // end in the design.
    let arms = design.split("      case (pc)\n").nth(1).unwrap();
    let arms = arms.split("        default: ;").next().unwrap();
    let bytes = arms.len() - 3 * "        64'd2: \n".len();
    assert_eq!(laid, [Some((0, bytes))]);
}

#[test]
fn test_machine_records_outside() {
    // A call into a record the machine leaves out of the design traps, and
    // entering such a record answers `Unsupported`.
    let entry = self::record(
        Vec::new(),
        Vec::new(),
        vec![
            Instruction::Call {
                record: 1,
                arguments: Vec::new(),
                results: Vec::new(),
            },
            Instruction::Return(Vec::new()),
        ],
    );
    let other = self::record(Vec::new(), Vec::new(), Vec::new());
    let program = self::program(vec![entry, other]);
    let mut machine = VerilogMachine::default();
    machine.open(&program, 0).unwrap();
    for each in &program.records[0].body {
        machine.emit(each).unwrap();
    }
    machine.close().unwrap();
    let stop = self::run(&mut machine, 0, &[], 0).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Interrupted);
    let stop = self::run(&mut machine, 1, &[], 0).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Unsupported);
    let design = String::from_utf8(Vec::<u8>::from(&machine)).unwrap();
    assert!(design.contains("  localparam [63:0] R1 = 64'd1;\n"));
}

#[test]
fn test_machine_stops() {
    // Float arithmetic, imports and calls through a register lie outside the
    // design, and a global, a label or a record outside the program stops the
    // compilation.
    let (f, i, j) = (
        self::register(0, Type::F32),
        self::register(1, Type::I32),
        self::register(2, Type::I64),
    );
    let unsupported = [
        Instruction::Binary {
            op: Binary::Add,
            to: f,
            a: f,
            b: f,
        },
        Instruction::Binary {
            op: Binary::Min,
            to: i,
            a: i,
            b: i,
        },
        Instruction::Unary {
            op: Unary::Neg,
            to: i,
            from: i,
        },
        Instruction::Unary {
            op: Unary::Extend32S,
            to: i,
            from: i,
        },
        Instruction::Compare {
            op: Compare::Lt,
            to: i,
            a: f,
            b: f,
        },
        Instruction::Convert {
            op: Convert::TruncS,
            to: i,
            from: f,
        },
        Instruction::Exp { to: f, from: f },
        Instruction::Host {
            import: 0,
            arguments: Vec::new(),
            results: Vec::new(),
        },
        Instruction::CallIndirect {
            callee: i,
            arguments: Vec::new(),
            results: Vec::new(),
        },
    ];
    let stops = [
        (
            Instruction::GlobalGet { to: j, global: 1 },
            ErrorKind::InvalidData,
        ),
        (Instruction::Jump(Label(5)), ErrorKind::InvalidData),
        (
            Instruction::Call {
                record: 3,
                arguments: Vec::new(),
                results: Vec::new(),
            },
            ErrorKind::InvalidInput,
        ),
    ];
    let unsupported = unsupported.map(|each| (each, ErrorKind::Unsupported));
    for (instruction, kind) in unsupported.into_iter().chain(stops) {
        let mut program =
            self::transition(Vec::new(), vec![instruction.clone()], Vec::new());
        program.globals = vec![Value::I64(0)];
        program.imports = vec![Import {
            name: "import".into(),
            parameters: Vec::new(),
            results: Vec::new(),
        }];
        let mut machine = VerilogMachine::default();
        let stop = self::compile(&program, &mut machine).unwrap_err();
        assert_eq!(*stop.kind(), kind, "{instruction:?}");
    }
    let program = self::transition(Vec::new(), Vec::new(), Vec::new());
    let mut machine = VerilogMachine::default();
    let stop = machine.close().unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
    let stop = machine.open(&program, 1).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
    let stop = self::run(&mut machine, 0, &[], 0).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Unsupported);
}

#[test]
fn test_machine_fresh_names() {
    // The fresh registers and labels of a record stand above every name the
    // record holds.
    let program = self::transition(
        vec![self::register(6, Type::I32)],
        vec![Instruction::Label(Label(8))],
        Vec::new(),
    );
    let mut machine = VerilogMachine::default();
    machine.open(&program, 0).unwrap();
    assert_eq!(machine.register(Type::I64), self::register(7, Type::I64));
    assert_eq!(machine.label(), Label(9));
    machine.close().unwrap();
}

#[test]
fn test_machine_laid_state() {
    // A machine laid from a program holds its linear memory with the data
    // and its globals, and data past linear memory stops the laying.
    let mut program = self::transition(Vec::new(), Vec::new(), Vec::new());
    program.pages = 1;
    program.globals = vec![Value::I32(3), Value::F64(4)];
    program.data = vec![Data {
        at: 65534,
        bytes: vec![1, 2],
    }];
    let mut machine = VerilogMachine::try_from(&program).unwrap();
    assert_eq!(machine.memory().len(), 65536);
    assert_eq!(machine.memory()[65533..], [0, 1, 2]);
    assert_eq!(machine.globals(), program.globals);
    program.data[0].at = 65535;
    let stop = VerilogMachine::try_from(&program).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
}

/// Answers the access of `bytes` bytes at `address` plus `offset`.
fn access(address: Register, offset: u64, bytes: Bytes) -> Access {
    Access {
        address,
        offset,
        bytes,
        atomic: false,
    }
}

/// Answers the program whose entry writes each of `ops` over its two
/// parameters of `ty` and returns the answers.
fn binaries(ops: &[Binary], ty: Type) -> Program {
    let (a, b) = (self::register(0, ty), self::register(1, ty));
    self::writes(vec![a, b], &vec![ty; ops.len()], |k, to| {
        Instruction::Binary {
            op: ops[k],
            to,
            a,
            b,
        }
    })
}

/// Answers the bits of `value`.
fn bits(value: Value) -> u64 {
    match value {
        Value::I32(bits) | Value::F32(bits) => u64::from(bits),
        Value::I64(bits) | Value::F64(bits) => bits,
    }
}

/// Compiles `program` ahead of time on `machine` under the unit guard and the
/// unit placement.
fn compile(
    program: &Program,
    machine: &mut VerilogMachine,
) -> Result<Vec<Option<(usize, usize)>>> {
    let mut machines: [&mut dyn Machine; 1] = [machine];
    AotBackend.compile(Compile {
        program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    })
}

/// Compiles `program` ahead of time on a fresh machine and answers it.
fn laid(program: &Program) -> VerilogMachine {
    let mut machine = VerilogMachine::default();
    self::compile(program, &mut machine).unwrap();
    machine
}

/// Answers the program of `records`, the first record the entry.
fn program(records: Vec<Record>) -> Program {
    Program {
        entry: Some(0),
        records,
        ..Program::default()
    }
}

/// Answers the record of `parameters` and `results` over `body`.
fn record(
    parameters: Vec<Register>,
    results: Vec<Type>,
    body: Vec<Instruction>,
) -> Record {
    Record {
        name: "record".into(),
        parameters,
        results,
        body,
    }
}

/// Answers the register of `index` holding `ty`.
fn register(index: u32, ty: Type) -> Register {
    Register { index, ty }
}

/// Enters `record` of `machine` with `arguments`, and answers the `count`
/// values it returns.
fn run(
    machine: &mut VerilogMachine,
    record: u32,
    arguments: &[Value],
    count: usize,
) -> Result<Vec<Value>> {
    let mut results = vec![Value::I64(0); count];
    machine
        .enter(record, arguments, &mut results)
        .map(|()| results)
}

/// Answers the program whose entry takes `parameters`, runs `body` and
/// returns `values`.
fn transition(
    parameters: Vec<Register>,
    mut body: Vec<Instruction>,
    values: Vec<Register>,
) -> Program {
    let results = values.iter().map(|each| each.ty).collect();
    body.push(Instruction::Return(values));
    self::program(vec![self::record(parameters, results, body)])
}

/// Answers the program whose entry writes each of `ops` over its one
/// parameter of `ty`, `Eqz` into a 32-bit register.
fn unaries(ops: &[Unary], ty: Type) -> Program {
    let from = self::register(0, ty);
    let types: Vec<Type> = ops
        .iter()
        .map(|&op| if op == Unary::Eqz { Type::I32 } else { ty })
        .collect();
    self::writes(vec![from], &types, |k, to| Instruction::Unary {
        op: ops[k],
        to,
        from,
    })
}

/// Answers the value of `ty` holding the low bits of `x`.
fn word(ty: Type, x: i64) -> Value {
    match ty {
        Type::I32 => Value::I32(x.cast_unsigned().low_half()),
        _ => Value::I64(x.cast_unsigned()),
    }
}

/// Answers the program whose entry takes `parameters`, writes one register
/// of each type of `types` in turn through `write`, and returns them.
fn writes(
    parameters: Vec<Register>,
    types: &[Type],
    write: impl Fn(usize, Register) -> Instruction,
) -> Program {
    let first = u32::try_from(parameters.len()).unwrap();
    let values: Vec<Register> = (first..)
        .zip(types)
        .map(|(index, &ty)| self::register(index, ty))
        .collect();
    let body = (0..).zip(&values).map(|(k, &to)| write(k, to)).collect();
    self::transition(parameters, body, values)
}
