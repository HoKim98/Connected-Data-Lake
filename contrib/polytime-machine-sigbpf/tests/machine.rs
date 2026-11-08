use ::polytime_backend_aot::AotBackend;
use ::polytime_backend_jit::JitBackend;
use ::polytime_core::{
    Result,
    backend::{Backend, Compile},
    ir::{
        Access, Architecture, Attributes, Binary, Bytes, Compare, Convert,
        Families, Instruction, Label, Program, Record, Register, Type, Unary,
        Value,
    },
    machine::{Capabilities, Environment, Machine},
};
use ::polytime_machine_polyasm::PolyasmMachine;
use ::polytime_machine_sigbpf::SigbpfMachine;
use ::wasm_direct_core::{error::ErrorKind, primitive::SplitPrimitive};

/// A comparison and its spelling in Rust over 32-bit values.
type Compared = (Compare, fn(u32, u32) -> bool);

/// An operation on two values and its spelling in Rust over `T`.
type Spelled<T> = (Binary, fn(T, T) -> T);

#[test]
fn test_machine_capabilities() {
    // The machine spells the integer base and division, demands loops that
    // end, and holds zero bytes of memory.
    let capabilities = Capabilities {
        spells: Families::DIVIDE,
        accelerates: Families::empty(),
        demands: Attributes::BOUNDED_LOOPS,
        architecture: Architecture::Ebpf,
    };
    let mut machine = SigbpfMachine::default();
    assert_eq!(machine.capabilities(), capabilities);
    assert!(machine.memory().is_empty());
    assert!(machine.globals().is_empty());
}

#[test]
fn test_machine_integer_binary() {
    // Over constants every operation spans the whole word, products and
    // quotients among them.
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
    let ops = narrow.map(|(op, _)| op);
    let pairs = [
        (0xffff_fff0, 3),
        (7, 0xffff_fffe),
        (0x8000_0000, 33),
        (12_345, 0x7fff_ffff),
    ];
    for (a, b) in pairs {
        let answers = self::binaries(&ops, [Value::I32(a), Value::I32(b)]);
        let expected = narrow.map(|(_, f)| Value::I32(f(a, b)));
        assert_eq!(answers, expected, "{a:#x} and {b:#x}");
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
    let ops = wide.map(|(op, _)| op);
    let pairs = [
        (0xffff_ffff_ffff_fff0, 3),
        (7, 0xffff_ffff_ffff_fffe),
        (0x8000_0000_0000_0000, 65),
        (0x0123_4567_89ab_cdef, 0x7fff_ffff),
    ];
    for (a, b) in pairs {
        let answers = self::binaries(&ops, [Value::I64(a), Value::I64(b)]);
        let expected = wide.map(|(_, f)| Value::I64(f(a, b)));
        assert_eq!(answers, expected, "{a:#x} and {b:#x}");
    }
}

#[test]
fn test_machine_circuit_binary() {
    // Over two parameters every sum, bitwise operation, shift and rotation
    // spans the whole word, products and quotients take the low six bits of
    // each word, the signed ones less 32, and a zero divisor stops the run.
    let whole: [Spelled<u32>; 10] = [
        (Binary::Add, u32::wrapping_add),
        (Binary::Sub, u32::wrapping_sub),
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
    let low: [Spelled<u32>; 5] = [
        (Binary::Mul, u32::wrapping_mul),
        (Binary::DivU, |a, b| a / b),
        (Binary::RemU, |a, b| a % b),
        (Binary::DivS, |a, b| {
            a.cast_signed()
                .wrapping_div(b.cast_signed())
                .cast_unsigned()
        }),
        (Binary::RemS, |a, b| {
            a.cast_signed()
                .wrapping_rem(b.cast_signed())
                .cast_unsigned()
        }),
    ];
    let [x, y, mask, half, mx, my, sx, sy] =
        [0, 1, 2, 3, 4, 5, 6, 7].map(|index| self::register(index, Type::I32));
    let mut body = vec![
        self::constant(mask, Value::I32(63)),
        self::constant(half, Value::I32(32)),
        self::binary(Binary::And, mx, x, mask),
        self::binary(Binary::And, my, y, mask),
        self::binary(Binary::Sub, sx, mx, half),
        self::binary(Binary::Sub, sy, my, half),
    ];
    let whole_ops = whole.iter().map(|&(op, _)| (op, x, y));
    let low_ops =
        (0..).zip(&low).map(
            |(k, &(op, _))| {
                if k < 3 { (op, mx, my) } else { (op, sx, sy) }
            },
        );
    let mut values = Vec::new();
    for ((op, a, b), index) in whole_ops.chain(low_ops).zip(8..) {
        let to = self::register(index, Type::I32);
        body.push(self::binary(op, to, a, b));
        values.push(to);
    }
    let program = self::transition(vec![x, y], body, values);
    let mut machine = self::laid(&program);
    let pairs: [(u32, u32); 4] = [
        (0xffff_fff0, 3),
        (7, 0xffff_fffe),
        (0x8000_0000, 33),
        (12_345, 0x7fff_ffff),
    ];
    for (a, b) in pairs {
        let (ma, mb) = (a & 63, b & 63);
        let (sa, sb) = (ma.wrapping_sub(32), mb.wrapping_sub(32));
        let lows = (0..)
            .zip(&low)
            .map(|(k, (_, f))| if k < 3 { f(ma, mb) } else { f(sa, sb) });
        let expected = whole.iter().map(|(_, f)| f(a, b)).chain(lows);
        let expected: Vec<Value> = expected.map(Value::I32).collect();
        let arguments = [Value::I32(a), Value::I32(b)];
        let answers = self::run(&mut machine, 15, &arguments);
        assert_eq!(answers.unwrap(), expected, "{a:#x} and {b:#x}");
    }
    // The divisor 0 stops the unsigned quotient, and 32 the signed one.
    for b in [64, 32] {
        let arguments = [Value::I32(5), Value::I32(b)];
        let stop = self::run(&mut machine, 15, &arguments).unwrap_err();
        assert_eq!(*stop.kind(), ErrorKind::Interrupted);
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
        let expected = narrow.map(|f| u64::from(f(x)));
        let answers = self::run(&mut machine, ops.len(), &[Value::I32(x)]);
        let answers: Vec<u64> =
            answers.unwrap().into_iter().map(self::bits).collect();
        assert_eq!(answers, expected, "{x:#x}");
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
        let expected = wide.map(|f| f(x));
        let answers = self::run(&mut machine, ops.len(), &[Value::I64(x)]);
        let answers: Vec<u64> =
            answers.unwrap().into_iter().map(self::bits).collect();
        assert_eq!(answers, expected, "{x:#x}");
    }
}

#[test]
fn test_machine_integer_compare() {
    // Every comparison of two parameters answers 0 or 1 over each width.
    let compares: [Compared; 10] = [
        (Compare::Eq, |a, b| a == b),
        (Compare::Ne, |a, b| a != b),
        (Compare::LtS, |a, b| a.cast_signed() < b.cast_signed()),
        (Compare::LtU, |a, b| a < b),
        (Compare::GtS, |a, b| a.cast_signed() > b.cast_signed()),
        (Compare::GtU, |a, b| a > b),
        (Compare::LeS, |a, b| a.cast_signed() <= b.cast_signed()),
        (Compare::LeU, |a, b| a <= b),
        (Compare::GeS, |a, b| a.cast_signed() >= b.cast_signed()),
        (Compare::GeU, |a, b| a >= b),
    ];
    let ops = compares.map(|(op, _)| op);
    let mut narrow = self::laid(&self::compares(&ops, Type::I32));
    let mut wide = self::laid(&self::compares(&ops, Type::I64));
    for (a, b) in [(3, 0xffff_fff0), (5, 5), (0x8000_0000, 1)] {
        let expected = compares.map(|(_, f)| Value::I32(u32::from(f(a, b))));
        let arguments = [Value::I32(a), Value::I32(b)];
        let answers = self::run(&mut narrow, ops.len(), &arguments);
        assert_eq!(answers.unwrap(), expected, "{a:#x} and {b:#x}");
        let (a, b) = (u64::from(a) << 32, u64::from(b) << 32);
        let arguments = [Value::I64(a), Value::I64(b)];
        let answers = self::run(&mut wide, ops.len(), &arguments);
        assert_eq!(answers.unwrap(), expected, "{a:#x} and {b:#x}");
    }
}

#[test]
fn test_machine_convert() {
    // Each answer takes the width of its register, and a float passes as its
    // bits through constants, moves, selections and reinterpretations.
    let wide = self::register(0, Type::I64);
    let narrow = self::register(1, Type::I32);
    let float = self::register(2, Type::F32);
    let rows = [
        (Convert::Wrap, self::register(3, Type::I32), wide),
        (Convert::ExtendS, self::register(4, Type::I64), narrow),
        (Convert::ExtendU, self::register(5, Type::I64), narrow),
        (Convert::Reinterpret, self::register(6, Type::I32), float),
        (Convert::Reinterpret, self::register(7, Type::F32), narrow),
    ];
    let mut body: Vec<Instruction> = rows
        .iter()
        .map(|&(op, to, from)| Instruction::Convert { op, to, from })
        .collect();
    let [double, moved, picked] = [8, 9, 10].map(|index| {
        self::register(index, if index == 8 { Type::F64 } else { Type::F32 })
    });
    body.extend([
        self::constant(double, Value::F64(2.5_f64.to_bits())),
        Instruction::Move {
            to: moved,
            from: float,
        },
        Instruction::Select {
            to: picked,
            condition: narrow,
            then: float,
            otherwise: moved,
        },
    ]);
    let values = rows.iter().map(|&(_, to, _)| to);
    let values = values.chain([double, moved, picked]).collect();
    let program = self::transition(vec![wide, narrow, float], body, values);
    let half = 1.5_f32.to_bits();
    let arguments = [
        Value::I64(0x1234_5678_9abc_def0),
        Value::I32(0x8000_0001),
        Value::F32(half),
    ];
    let expected = [
        Value::I32(0x9abc_def0),
        Value::I64(0xffff_ffff_8000_0001),
        Value::I64(0x8000_0001),
        Value::I32(half),
        Value::F32(0x8000_0001),
        Value::F64(2.5_f64.to_bits()),
        Value::F32(half),
        Value::F32(half),
    ];
    assert_eq!(self::answers(&program, &arguments), expected);
}

#[test]
fn test_machine_control() {
    // Branches, selections and switches take every run at once, and each
    // input follows its own path through the circuit.
    let r = |index| self::register(index, Type::I32);
    let (x, flag, out, seven, picked, index, three, switched) =
        (r(0), r(1), r(2), r(3), r(4), r(5), r(6), r(7));
    let mut body = vec![
        Instruction::Unary {
            op: Unary::Eqz,
            to: flag,
            from: x,
        },
        Instruction::Branch {
            condition: flag,
            to: Label(0),
        },
        self::constant(out, Value::I32(10)),
        Instruction::Jump(Label(1)),
        Instruction::Label(Label(0)),
        self::constant(out, Value::I32(20)),
        Instruction::Label(Label(1)),
        self::constant(seven, Value::I32(7)),
        Instruction::Select {
            to: picked,
            condition: x,
            then: out,
            otherwise: seven,
        },
        self::constant(three, Value::I32(3)),
        self::binary(Binary::And, index, x, three),
        Instruction::Switch {
            index,
            targets: vec![Label(2), Label(3), Label(4)],
            default: Label(5),
        },
    ];
    for (label, value) in [(2, 100), (3, 101), (4, 102), (5, 200)] {
        body.extend([
            Instruction::Label(Label(label)),
            self::constant(switched, Value::I32(value)),
            Instruction::Jump(Label(6)),
        ]);
    }
    body.push(Instruction::Label(Label(6)));
    let program = self::transition(vec![x], body, vec![out, picked, switched]);
    let mut machine = self::laid(&program);
    for a in [0_u32, 1, 2, 3, 6, 0xffff_ffff] {
        let out = if a == 0 { 20 } else { 10 };
        let picked = if a == 0 { 7 } else { out };
        let switched = [100, 101, 102, 200][usize::try_from(a & 3).unwrap()];
        let expected = [out, picked, switched].map(Value::I32);
        let answers = self::run(&mut machine, 3, &[Value::I32(a)]);
        assert_eq!(answers.unwrap(), expected, "{a:#x}");
    }
    // A transfer to a label the record leaves unmarked stops the walk with
    // `InvalidData`.
    let body = vec![Instruction::Jump(Label(9))];
    let (_, answers) = self::enter(&self::returning(body, Vec::new()), &[]);
    assert_eq!(*answers.unwrap_err().kind(), ErrorKind::InvalidData);
}

#[test]
fn test_machine_loops() {
    // A loop turns as often as its inputs ask: the sum of every count below
    // the low four bits of the parameter, and the count of the set bits of
    // its low byte, one turn clearing the lowest set bit.
    let r = |index| self::register(index, Type::I32);
    let (x, mask, n, sum, i, one, done) =
        (r(0), r(1), r(2), r(3), r(4), r(5), r(6));
    let (byte, v, w, count, empty) = (r(7), r(8), r(9), r(10), r(11));
    let body = vec![
        self::constant(mask, Value::I32(15)),
        self::binary(Binary::And, n, x, mask),
        self::constant(one, Value::I32(1)),
        Instruction::Label(Label(0)),
        Instruction::Compare {
            op: Compare::GeU,
            to: done,
            a: i,
            b: n,
        },
        Instruction::Branch {
            condition: done,
            to: Label(1),
        },
        self::binary(Binary::Add, sum, sum, i),
        self::binary(Binary::Add, i, i, one),
        Instruction::Jump(Label(0)),
        Instruction::Label(Label(1)),
        self::constant(byte, Value::I32(0xff)),
        self::binary(Binary::And, v, x, byte),
        Instruction::Label(Label(2)),
        Instruction::Unary {
            op: Unary::Eqz,
            to: empty,
            from: v,
        },
        Instruction::Branch {
            condition: empty,
            to: Label(3),
        },
        self::binary(Binary::Sub, w, v, one),
        self::binary(Binary::And, v, v, w),
        self::binary(Binary::Add, count, count, one),
        Instruction::Jump(Label(2)),
        Instruction::Label(Label(3)),
    ];
    let program = self::transition(vec![x], body, vec![sum, count]);
    let mut machine = self::laid(&program);
    for a in [0_u32, 1, 5, 15, 16, 0xff, 0x1234_5678, u32::MAX] {
        let n = a & 15;
        let expected = [n * n.saturating_sub(1) / 2, (a & 0xff).count_ones()];
        let answers = self::run(&mut machine, 2, &[Value::I32(a)]);
        assert_eq!(answers.unwrap(), expected.map(Value::I32), "{a:#x}");
    }
}

#[test]
fn test_machine_calls() {
    // A call walks its callee over the words of its arguments, each callee in
    // the frame below its caller, and a call past the eighth frame stops the
    // run.
    let r = |index| self::register(index, Type::I32);
    let entry = vec![
        Instruction::Call {
            record: 1,
            arguments: vec![r(0), r(0)],
            results: vec![r(1)],
        },
        self::constant(r(2), Value::I32(7)),
        self::binary(Binary::And, r(3), r(0), r(2)),
        Instruction::Call {
            record: 2,
            arguments: vec![r(3)],
            results: vec![r(4)],
        },
        Instruction::Return(vec![r(1), r(4)]),
    ];
    let sum = vec![
        self::constant(r(2), Value::I32(3)),
        self::binary(Binary::Mul, r(3), r(0), r(2)),
        self::binary(Binary::Add, r(3), r(3), r(1)),
        Instruction::Return(vec![r(3)]),
    ];
    // The depth of `n` is zero for zero and one past the depth of `n - 1`.
    let depth = vec![
        Instruction::Unary {
            op: Unary::Eqz,
            to: r(1),
            from: r(0),
        },
        Instruction::Branch {
            condition: r(1),
            to: Label(0),
        },
        self::constant(r(2), Value::I32(1)),
        self::binary(Binary::Sub, r(3), r(0), r(2)),
        Instruction::Call {
            record: 2,
            arguments: vec![r(3)],
            results: vec![r(4)],
        },
        self::binary(Binary::Add, r(4), r(4), r(2)),
        Instruction::Return(vec![r(4)]),
        Instruction::Label(Label(0)),
        Instruction::Return(vec![r(5)]),
    ];
    let program = self::program(vec![
        self::record(vec![r(0)], vec![Type::I32; 2], entry),
        self::record(vec![r(0), r(1)], vec![Type::I32], sum),
        self::record(vec![r(0)], vec![Type::I32], depth),
    ]);
    let mut machine = self::laid(&program);
    for a in [0_u32, 6, 13, 0x8000_0005] {
        let expected = [a.wrapping_mul(4), a & 7].map(Value::I32);
        let answers = self::run(&mut machine, 2, &[Value::I32(a)]);
        assert_eq!(answers.unwrap(), expected, "{a:#x}");
    }
    let stop = self::run(&mut machine, 2, &[Value::I32(7)]).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Interrupted);
}

#[test]
fn test_machine_traps() {
    // Each body stops at its trap: a zero divisor, the quotient of the least
    // value by -1 and the trap row.
    let cases = [
        self::divide(Binary::DivS, Value::I32(5), Value::I32(0)),
        self::divide(Binary::DivU, Value::I64(5), Value::I64(0)),
        self::divide(Binary::RemS, Value::I32(5), Value::I32(0)),
        self::divide(Binary::RemU, Value::I64(5), Value::I64(0)),
        self::divide(Binary::DivS, Value::I32(1 << 31), Value::I32(u32::MAX)),
        self::divide(Binary::DivS, Value::I64(1 << 63), Value::I64(u64::MAX)),
        vec![Instruction::Trap],
    ];
    for body in cases {
        let (_, answers) = self::enter(&self::returning(body, Vec::new()), &[]);
        assert_eq!(*answers.unwrap_err().kind(), ErrorKind::Interrupted);
    }
    // The remainder of the least value by -1 answers zero and runs on.
    let pairs = [
        (Value::I32(1 << 31), Value::I32(u32::MAX)),
        (Value::I64(1 << 63), Value::I64(u64::MAX)),
    ];
    for (a, b) in pairs {
        let to = self::register(2, a.ty());
        let body = self::divide(Binary::RemS, a, b);
        let answers = self::answers(&self::returning(body, vec![to]), &[]);
        assert_eq!(self::bits(answers[0]), 0);
    }
    // A trap inside a callee stops its caller for the inputs that reach it
    // alone.
    let wide = |index| self::register(index, Type::I64);
    let caller = vec![
        Instruction::Call {
            record: 1,
            arguments: vec![wide(0)],
            results: vec![wide(1)],
        },
        Instruction::Return(vec![wide(1)]),
    ];
    let flag = self::register(1, Type::I32);
    let callee = vec![
        Instruction::Unary {
            op: Unary::Eqz,
            to: flag,
            from: wide(0),
        },
        Instruction::Branch {
            condition: flag,
            to: Label(0),
        },
        Instruction::Trap,
        Instruction::Label(Label(0)),
        self::constant(wide(2), Value::I64(7)),
        Instruction::Return(vec![wide(2)]),
    ];
    let program = self::program(vec![
        self::record(vec![wide(0)], vec![Type::I64], caller),
        self::record(vec![wide(0)], vec![Type::I64], callee),
    ]);
    let mut machine = self::laid(&program);
    let stop = self::run(&mut machine, 1, &[Value::I64(1)]).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Interrupted);
    let answers = self::run(&mut machine, 1, &[Value::I64(0)]);
    assert_eq!(answers.unwrap(), [Value::I64(7)]);
}

#[test]
fn test_machine_image() {
    // The image of the identity of one 32-bit word holds zero gates: each
    // output bit reads its input wire, and the stop bit reads wire 0.
    let r = |index| self::register(index, Type::I32);
    let identity = self::transition(vec![r(0)], Vec::new(), vec![r(0)]);
    let image = Vec::<u8>::try_from(&self::laid(&identity)).unwrap();
    let outputs: Vec<u64> = (2..34).chain([0]).collect();
    assert_eq!(self::words(&image), [vec![32, 0, 33], outputs].concat());
    // The gates of a sum and a comparison, read in their order, answer what
    // the run of the circuit answers.
    let body = vec![
        self::binary(Binary::Add, r(2), r(0), r(1)),
        Instruction::Compare {
            op: Compare::LtU,
            to: r(3),
            a: r(0),
            b: r(1),
        },
    ];
    let program = self::transition(vec![r(0), r(1)], body, vec![r(2), r(3)]);
    let mut machine = self::laid(&program);
    let words = self::words(&Vec::<u8>::try_from(&machine).unwrap());
    assert_eq!(words[..3], [64, words[1], 65]);
    for (a, b) in [(3_u32, 5_u32), (0xffff_fff0, 0x20), (9, 9)] {
        let inputs =
            [a, b].map(|word| (0..32).map(move |j| (word >> j) & 1 == 1));
        let inputs: Vec<bool> = inputs.into_iter().flatten().collect();
        let bits = self::gates(&words, &inputs);
        let value = |bits: &[bool]| {
            let bits = bits.iter().rev();
            Value::I32(bits.fold(0, |held, &bit| (held << 1) | u32::from(bit)))
        };
        let answers = vec![value(&bits[..32]), value(&bits[32..64])];
        assert!(!bits[64]);
        let arguments = [Value::I32(a), Value::I32(b)];
        assert_eq!(self::run(&mut machine, 2, &arguments).unwrap(), answers);
        let expected = [a.wrapping_add(b), u32::from(a < b)].map(Value::I32);
        assert_eq!(answers, expected, "{a:#x} and {b:#x}");
    }
}

#[test]
fn test_machine_budget() {
    // A loop that turns forever passes the budget of rows, and the run stops
    // with `InvalidInput`.
    let body = vec![Instruction::Label(Label(0)), Instruction::Jump(Label(0))];
    let (_, answers) = self::enter(&self::returning(body, Vec::new()), &[]);
    assert_eq!(*answers.unwrap_err().kind(), ErrorKind::InvalidInput);
}

#[test]
fn test_machine_unsupported() {
    // Memory, globals, imports and calls through a register lie outside the
    // circuit, and the compilation stops at them.
    let narrow = self::register(0, Type::I32);
    let access = Access {
        address: narrow,
        offset: 0,
        bytes: Bytes::Four,
        atomic: false,
    };
    let rows = [
        Instruction::Load {
            to: narrow,
            access,
            signed: false,
        },
        Instruction::Store {
            from: narrow,
            access,
        },
        Instruction::GlobalGet {
            to: narrow,
            global: 0,
        },
        Instruction::Host {
            import: 0,
            arguments: Vec::new(),
            results: Vec::new(),
        },
        Instruction::CallIndirect {
            callee: narrow,
            arguments: Vec::new(),
            results: Vec::new(),
        },
        Instruction::MemorySize { to: narrow },
        Instruction::Fence,
        Instruction::MemoryFill {
            to: narrow,
            value: narrow,
            length: narrow,
        },
    ];
    for row in rows {
        let program = self::returning(vec![row], Vec::new());
        let stop = self::compile(&program, &mut SigbpfMachine::default());
        assert_eq!(*stop.unwrap_err().kind(), ErrorKind::Unsupported);
    }
    // A float operation lies outside the circuit as well, and laying the
    // circuit stops at it.
    let float = self::register(1, Type::F32);
    let rows = [
        self::binary(Binary::Add, float, float, float),
        Instruction::Exp {
            to: float,
            from: float,
        },
        Instruction::Compare {
            op: Compare::Lt,
            to: narrow,
            a: float,
            b: float,
        },
        Instruction::Convert {
            op: Convert::TruncS,
            to: narrow,
            from: float,
        },
    ];
    for row in rows {
        let (_, answers) =
            self::enter(&self::returning(vec![row], Vec::new()), &[]);
        assert_eq!(*answers.unwrap_err().kind(), ErrorKind::Unsupported);
    }
}

#[test]
fn test_machine_outside() {
    // A run enters the records the machine closes alone: an empty machine, a
    // call into a record the just-in-time form leaves unlaid, a program of
    // zero entries and an argument count apart from the parameters stop it.
    let mut empty = SigbpfMachine::default();
    let stop = empty.enter(0, &[], &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Unsupported);
    let r = |index| self::register(index, Type::I32);
    let caller = vec![
        Instruction::Call {
            record: 1,
            arguments: vec![r(0)],
            results: vec![r(1)],
        },
        Instruction::Return(vec![r(1)]),
    ];
    let callee = vec![Instruction::Return(vec![r(0)])];
    let mut program = self::program(vec![
        self::record(vec![r(0)], vec![Type::I32], caller),
        self::record(vec![r(0)], vec![Type::I32], callee),
    ]);
    let mut machine = SigbpfMachine::default();
    self::jit(&program, &mut machine).unwrap();
    let stop = self::run(&mut machine, 1, &[Value::I32(1)]).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Unsupported);
    let stop = self::run(&mut self::laid(&program), 1, &[]).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
    program.entry = None;
    let stop = Vec::<u8>::try_from(&self::laid(&program)).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
}

#[test]
fn test_machine_jit() {
    // The just-in-time form lays the entry alone, and its circuit runs.
    let r = |index| self::register(index, Type::I32);
    let body = vec![self::binary(Binary::Add, r(1), r(0), r(0))];
    let program = self::transition(vec![r(0)], body, vec![r(1)]);
    let mut machine = SigbpfMachine::default();
    let artifact = self::jit(&program, &mut machine).unwrap();
    assert!(matches!(artifact, Some((0, bytes)) if bytes > 0));
    let answers = self::run(&mut machine, 1, &[Value::I32(21)]);
    assert_eq!(answers.unwrap(), [Value::I32(42)]);
}

#[test]
fn test_machine_emitter() {
    // The machine hands each method to the PolyASM Machine: fresh names start
    // above the names of the record, and the rows span the same bytes.
    let parameter = self::register(9, Type::I64);
    let record = self::record(vec![parameter], vec![Type::I64], Vec::new());
    let program = self::program(vec![record]);
    let mut sigbpf = SigbpfMachine::default();
    let mut polyasm = PolyasmMachine::default();
    let machines: [&mut dyn Machine; 2] = [&mut sigbpf, &mut polyasm];
    let mut spans = Vec::new();
    for machine in machines {
        machine.open(&program, 0).unwrap();
        let to = machine.register(Type::I64);
        assert_eq!(to, self::register(10, Type::I64));
        assert_eq!(machine.label(), Label(0));
        machine.emit_const(to, Value::I64(5)).unwrap();
        machine.emit_binary(Binary::Add, to, to, parameter).unwrap();
        machine.emit_return(&[to]).unwrap();
        spans.push(machine.close().unwrap());
    }
    assert_eq!(spans[0], spans[1]);
    let mut results = [Value::I64(0)];
    sigbpf.enter(0, &[Value::I64(4)], &mut results).unwrap();
    assert_eq!(results, [Value::I64(9)]);
}

#[test]
fn test_machine_open_close() {
    let program =
        self::program(vec![self::record(Vec::new(), Vec::new(), Vec::new())]);
    let mut machine = SigbpfMachine::default();
    let stop = machine.close().unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
    let stop = machine.open(&program, 1).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
    machine.open(&program, 0).unwrap();
    assert_eq!(machine.close().unwrap(), 0);
    machine.enter(0, &[], &mut []).unwrap();
}

/// Answers the values the entry of `program` returns from `arguments`.
fn answers(program: &Program, arguments: &[Value]) -> Vec<Value> {
    let (_, answers) = self::enter(program, arguments);
    answers.unwrap()
}

/// Answers `op` over `a` and `b` into `to`.
fn binary(op: Binary, to: Register, a: Register, b: Register) -> Instruction {
    Instruction::Binary { op, to, a, b }
}

/// Answers the values that `ops` over the constants `a` and `b` answer.
fn binaries(ops: &[Binary], [a, b]: [Value; 2]) -> Vec<Value> {
    let [x, y] = [0, 1].map(|index| self::register(index, a.ty()));
    let mut body = vec![self::constant(x, a), self::constant(y, b)];
    let mut values = Vec::new();
    for (index, &op) in (2..).zip(ops) {
        let to = self::register(index, a.ty());
        body.push(self::binary(op, to, x, y));
        values.push(to);
    }
    self::answers(&self::returning(body, values), &[])
}

/// Answers the bits of `value`.
fn bits(value: Value) -> u64 {
    match value {
        Value::I32(bits) | Value::F32(bits) => u64::from(bits),
        Value::I64(bits) | Value::F64(bits) => bits,
    }
}

/// Answers the program whose entry writes the comparisons `ops` of its two
/// parameters of `ty`.
fn compares(ops: &[Compare], ty: Type) -> Program {
    let [x, y] = [0, 1].map(|index| self::register(index, ty));
    let (mut body, mut values) = (Vec::new(), Vec::new());
    for (index, &op) in (2..).zip(ops) {
        let to = self::register(index, Type::I32);
        body.push(Instruction::Compare { op, to, a: x, b: y });
        values.push(to);
    }
    self::transition(vec![x, y], body, values)
}

/// Compiles `program` ahead of time on `machine` under the unit guard and the
/// unit placement, and answers the artifact.
fn compile(
    program: &Program,
    machine: &mut dyn Machine,
) -> Result<Vec<Option<(usize, usize)>>> {
    let mut machines: [&mut dyn Machine; 1] = [machine];
    AotBackend.compile(Compile {
        program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    })
}

/// Answers the constant `value` into `to`.
fn constant(to: Register, value: Value) -> Instruction {
    Instruction::Const { to, value }
}

/// Answers the body that writes `op` over `a` and `b` into register 2.
fn divide(op: Binary, a: Value, b: Value) -> Vec<Instruction> {
    let [x, y, z] = [0, 1, 2].map(|index| self::register(index, a.ty()));
    vec![
        self::constant(x, a),
        self::constant(y, b),
        self::binary(op, z, x, y),
    ]
}

/// Compiles `program` ahead of time on a fresh machine, enters its entry
/// with `arguments`, and answers the machine and the values it returns.
fn enter(
    program: &Program,
    arguments: &[Value],
) -> (SigbpfMachine, Result<Vec<Value>>) {
    let mut machine = self::laid(program);
    let entry = program.entry.unwrap();
    let record = &program.records[usize::try_from(entry).unwrap()];
    let mut results = vec![Value::I64(0); record.results.len()];
    let entered = machine.enter(entry, arguments, &mut results);
    (machine, entered.map(|()| results))
}

/// Answers the output bits the gates of the image `words` answer over the
/// input bits `inputs`, each gate read in its order.
fn gates(words: &[u64], inputs: &[bool]) -> Vec<bool> {
    let index = |word: u64| usize::try_from(word).unwrap();
    let [_, _, count] = [0, 1, 2].map(|k| index(words[k]));
    let (outputs, gates) = words[3..].split_at(count);
    let mut wires = [[false, true].as_slice(), inputs].concat();
    for gate in gates.chunks(3) {
        let [select, clear, set] = [0, 1, 2].map(|k| index(gate[k]));
        wires.push(if wires[select] {
            wires[set]
        } else {
            wires[clear]
        });
    }
    outputs.iter().map(|&wire| wires[index(wire)]).collect()
}

/// Compiles `program` just in time on `machine` under the unit guard and the
/// unit placement, and answers the place of its entry.
fn jit(
    program: &Program,
    machine: &mut dyn Machine,
) -> Result<Option<(usize, usize)>> {
    let mut machines: [&mut dyn Machine; 1] = [machine];
    JitBackend.compile(Compile {
        program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    })
}

/// Compiles `program` ahead of time on a fresh machine and answers it.
fn laid(program: &Program) -> SigbpfMachine {
    let mut machine = SigbpfMachine::default();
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

/// Answers the program whose entry runs `body` and returns `values`.
fn returning(body: Vec<Instruction>, values: Vec<Register>) -> Program {
    self::transition(Vec::new(), body, values)
}

/// Enters record 0 of `machine` with `arguments`, and answers the `count`
/// values it returns.
fn run(
    machine: &mut SigbpfMachine,
    count: usize,
    arguments: &[Value],
) -> Result<Vec<Value>> {
    let mut results = vec![Value::I64(0); count];
    machine.enter(0, arguments, &mut results).map(|()| results)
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

/// Answers the program whose entry writes `ops` over its one parameter of
/// `ty`, `Eqz` into a 32-bit register.
fn unaries(ops: &[Unary], ty: Type) -> Program {
    let from = self::register(0, ty);
    let (mut body, mut values) = (Vec::new(), Vec::new());
    for (index, &op) in (1..).zip(ops) {
        let to = self::register(
            index,
            if op == Unary::Eqz { Type::I32 } else { ty },
        );
        body.push(Instruction::Unary { op, to, from });
        values.push(to);
    }
    self::transition(vec![from], body, values)
}

/// Answers the little-endian words of eight bytes of `image`.
fn words(image: &[u8]) -> Vec<u64> {
    let (words, _) = image.as_chunks::<8>();
    words.iter().map(|word| u64::from_le_bytes(*word)).collect()
}
