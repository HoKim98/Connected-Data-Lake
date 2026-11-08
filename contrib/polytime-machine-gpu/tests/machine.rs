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
use ::polytime_machine_gpu::GpuMachine;
use ::wasm_direct_core::{
    error::ErrorKind,
    primitive::{ShortPrimitive, SplitPrimitive},
};

/// An operation on two values and its spelling in Rust over `T`.
type Spelled<T> = (Binary, fn(T, T) -> T);

/// A comparison and its spelling in Rust over the signed and the unsigned
/// readings of two values.
type Compared = (Compare, fn([i64; 2], [u64; 2]) -> bool);

#[test]
fn test_machine_capabilities() {
    // The machine spells every family apart from imports, accelerates bulk
    // memory, arrays and matrices across the lanes of a block, demands
    // bounded memory and bounded loops, and holds zero bytes of memory and
    // zero globals by default.
    let capabilities = Capabilities {
        spells: Families::all().difference(Families::HOST),
        accelerates: Families::MEMORY | Families::ARRAY | Families::MATRIX,
        demands: Attributes::BOUNDED_MEMORY | Attributes::BOUNDED_LOOPS,
        architecture: Architecture::Gpu,
    };
    let mut machine = GpuMachine::default();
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
fn test_machine_float() {
    // Every float operation and comparison follows its WebAssembly meaning at
    // each width, and a NaN on either side of a minimum or a maximum answers
    // a NaN.
    let narrow: [Spelled<f32>; 7] = [
        (Binary::Add, |a, b| a + b),
        (Binary::Sub, |a, b| a - b),
        (Binary::Mul, |a, b| a * b),
        (Binary::Div, |a, b| a / b),
        (Binary::Min, f32::min),
        (Binary::Max, f32::max),
        (Binary::Copysign, f32::copysign),
    ];
    let wide: [Spelled<f64>; 7] = [
        (Binary::Add, |a, b| a + b),
        (Binary::Sub, |a, b| a - b),
        (Binary::Mul, |a, b| a * b),
        (Binary::Div, |a, b| a / b),
        (Binary::Min, f64::min),
        (Binary::Max, f64::max),
        (Binary::Copysign, f64::copysign),
    ];
    let ops = narrow.map(|(op, _)| op);
    let mut single = self::laid(&self::binaries(&ops, Type::F32));
    let mut double = self::laid(&self::binaries(&ops, Type::F64));
    for (a, b) in [(1.5_f32, -2.25_f32), (-0.75, 3.0), (100.0, 0.125)] {
        let arguments = [self::single(a), self::single(b)];
        let answers = self::run(&mut single, 0, &arguments, 7);
        let expected = narrow.map(|(_, f)| self::single(f(a, b)));
        assert_eq!(answers.unwrap(), expected, "{a} and {b}");
        let (a, b) = (f64::from(a), f64::from(b));
        let arguments = [self::double(a), self::double(b)];
        let answers = self::run(&mut double, 0, &arguments, 7);
        let expected = wide.map(|(_, f)| self::double(f(a, b)));
        assert_eq!(answers.unwrap(), expected, "{a} and {b}");
    }
    let arguments = [self::single(f32::NAN), self::single(1.0)];
    let answers = self::run(&mut single, 0, &arguments, 7).unwrap();
    let nan = |each: &Value| matches!(*each, Value::F32(bits) if f32::from_bits(bits).is_nan());
    assert!(answers[4..6].iter().all(nan), "{answers:?}");
    let ops = [
        Unary::Abs,
        Unary::Neg,
        Unary::Sqrt,
        Unary::Ceil,
        Unary::Floor,
        Unary::Trunc,
        Unary::Nearest,
    ];
    let narrow: [fn(f32) -> f32; 7] = [
        f32::abs,
        |x| -x,
        f32::sqrt,
        f32::ceil,
        f32::floor,
        f32::trunc,
        f32::round_ties_even,
    ];
    let wide: [fn(f64) -> f64; 7] = [
        f64::abs,
        |x| -x,
        f64::sqrt,
        f64::ceil,
        f64::floor,
        f64::trunc,
        f64::round_ties_even,
    ];
    let mut single = self::laid(&self::unaries(&ops, Type::F32));
    let mut double = self::laid(&self::unaries(&ops, Type::F64));
    for x in [2.5_f32, 3.5, 0.75, 1234.5, -2.5, -0.5] {
        let answers = self::run(&mut single, 0, &[self::single(x)], 7).unwrap();
        let expected = narrow.map(|f| self::single(f(x)));
        let wider = f64::from(x);
        let both = self::run(&mut double, 0, &[self::double(wider)], 7);
        let wider = wide.map(|f| self::double(f(wider)));
        let rows = answers.into_iter().zip(expected);
        let rows = rows.chain(both.unwrap().into_iter().zip(wider));
        // the root of a negative value answers a NaN of either sign
        for (k, (answer, expected)) in rows.enumerate() {
            if x > 0.0 || k % 7 != 2 {
                assert_eq!(answer, expected, "{:?} of {x}", ops[k % 7]);
            }
        }
    }
    let floats: [(Compare, fn(f32, f32) -> bool); 6] = [
        (Compare::Eq, |a, b| a == b),
        (Compare::Ne, |a, b| a != b),
        (Compare::Lt, |a, b| a < b),
        (Compare::Gt, |a, b| a > b),
        (Compare::Le, |a, b| a <= b),
        (Compare::Ge, |a, b| a >= b),
    ];
    for ty in [Type::F32, Type::F64] {
        let (a, b) = (self::register(0, ty), self::register(1, ty));
        let program = self::writes(vec![a, b], &[Type::I32; 6], |k, to| {
            Instruction::Compare {
                op: floats[k].0,
                to,
                a,
                b,
            }
        });
        let mut machine = self::laid(&program);
        for (x, y) in [(1.5, 2.5), (2.5, 2.5), (3.0, -1.0), (f32::NAN, 1.0)] {
            let arguments = match ty {
                Type::F32 => [self::single(x), self::single(y)],
                _ => [self::double(x.into()), self::double(y.into())],
            };
            let answers = self::run(&mut machine, 0, &arguments, 6);
            let expected = floats.map(|(_, f)| Value::I32(f(x, y).into()));
            assert_eq!(answers.unwrap(), expected, "{x} and {y} of {ty:?}");
        }
    }
}

#[test]
fn test_machine_convert() {
    // Every conversion answers its WebAssembly operation, the saturating
    // ones at the limits of their types.
    let inputs = [
        Value::I64(0x1234_5678_9abc_def0),
        Value::I32(0x8000_0001),
        Value::I32((-7_i32).cast_unsigned()),
        Value::I64((-7_i64).cast_unsigned()),
        Value::I64(u64::MAX),
        self::single(3.5),
        self::single(-3.5),
        self::double(-2.75),
        self::double(3.0e9),
        self::double(1e300),
    ];
    let narrow = Value::I32;
    let wide = |x: i64| Value::I64(x.cast_unsigned());
    let rows = [
        (Convert::Wrap, 0, narrow(0x9abc_def0)),
        (Convert::ExtendS, 1, Value::I64(0xffff_ffff_8000_0001)),
        (Convert::ExtendU, 1, Value::I64(0x8000_0001)),
        (Convert::TruncS, 5, narrow(3)),
        (Convert::TruncU, 5, narrow(3)),
        (Convert::TruncS, 7, narrow((-2_i32).cast_unsigned())),
        (Convert::TruncU, 8, narrow(3_000_000_000)),
        (Convert::TruncS, 6, wide(-3)),
        (Convert::TruncU, 5, wide(3)),
        (Convert::TruncS, 7, wide(-2)),
        (Convert::TruncU, 8, wide(3_000_000_000)),
        (Convert::TruncSatS, 5, narrow(3)),
        (Convert::TruncSatU, 6, narrow(0)),
        (Convert::TruncSatS, 8, narrow(0x7fff_ffff)),
        (Convert::TruncSatU, 8, narrow(3_000_000_000)),
        (Convert::TruncSatS, 6, wide(-3)),
        (Convert::TruncSatU, 6, wide(0)),
        (Convert::TruncSatS, 9, wide(i64::MAX)),
        (Convert::TruncSatU, 7, wide(0)),
        (Convert::FloatS, 2, self::single(-7.0)),
        (Convert::FloatU, 2, self::single(4_294_967_296.0)),
        (Convert::FloatS, 3, self::single(-7.0)),
        (
            Convert::FloatU,
            4,
            self::single(18_446_744_073_709_551_616.0),
        ),
        (Convert::FloatS, 2, self::double(-7.0)),
        (Convert::FloatU, 2, self::double(4_294_967_289.0)),
        (Convert::FloatS, 3, self::double(-7.0)),
        (
            Convert::FloatU,
            4,
            self::double(18_446_744_073_709_551_616.0),
        ),
        (Convert::Demote, 7, self::single(-2.75)),
        (Convert::Promote, 5, self::double(3.5)),
        (Convert::Reinterpret, 5, narrow(3.5_f32.to_bits())),
        (
            Convert::Reinterpret,
            7,
            wide((-2.75_f64).to_bits().cast_signed()),
        ),
        (Convert::Reinterpret, 1, Value::F32(0x8000_0001)),
        (Convert::Reinterpret, 0, Value::F64(0x1234_5678_9abc_def0)),
    ];
    let mut body = Vec::new();
    for (index, value) in (0..).zip(inputs) {
        body.push(self::constant(self::register(index, value.ty()), value));
    }
    let mut values = Vec::new();
    for (index, (op, from, expected)) in (10..).zip(rows) {
        let to = self::register(index, expected.ty());
        let from = self::register(from, inputs[from.to_usize()].ty());
        body.push(Instruction::Convert { op, to, from });
        values.push(to);
    }
    let expected = rows.map(|(.., expected)| expected);
    assert_eq!(self::answers(body, values), expected);
}

#[test]
fn test_machine_truncation_stops() {
    // A trapping truncation stops at a NaN and outside the range of its
    // integer, and answers the whole part inside it.
    let cases = [
        (Convert::TruncS, Type::I32, self::single(f32::NAN), None),
        (Convert::TruncS, Type::I32, self::double(3.0e9), None),
        (
            Convert::TruncS,
            Type::I32,
            self::double(-2_147_483_649.0),
            None,
        ),
        (
            Convert::TruncS,
            Type::I32,
            self::double(-2_147_483_648.9),
            Some(Value::I32(0x8000_0000)),
        ),
        (Convert::TruncU, Type::I32, self::single(-1.0), None),
        (
            Convert::TruncU,
            Type::I32,
            self::single(-0.5),
            Some(Value::I32(0)),
        ),
        (Convert::TruncU, Type::I64, self::double(1.9e19), None),
        (
            Convert::TruncS,
            Type::I64,
            self::single(-9.223_372e18),
            Some(Value::I64(1 << 63)),
        ),
    ];
    for (op, ty, value, answer) in cases {
        let (from, to) = (self::register(0, value.ty()), self::register(1, ty));
        let body = vec![Instruction::Convert { op, to, from }];
        let mut machine =
            self::laid(&self::transition(vec![from], body, vec![to]));
        let answers = self::run(&mut machine, 0, &[value], 1);
        match answer {
            Some(answer) => assert_eq!(answers.unwrap(), [answer], "{value:?}"),
            None => {
                let stop = answers.unwrap_err();
                assert_eq!(*stop.kind(), ErrorKind::Interrupted, "{value:?}");
            }
        }
    }
}

#[test]
fn test_machine_loads_and_stores() {
    // Every width loads and stores at its offset, a narrow load widens with
    // its sign or with zero bits, and an access off its alignment moves its
    // bytes one at a time.
    let word = 0xfedc_ba98_7654_3210;
    let (a, b) = (self::register(0, Type::I32), self::register(1, Type::I32));
    let (wide, single, double) = (
        self::register(2, Type::I64),
        self::register(3, Type::F32),
        self::register(4, Type::F64),
    );
    let mut body = vec![
        self::constant(a, Value::I32(64)),
        self::constant(b, Value::I32(201)),
        self::constant(wide, Value::I64(word)),
        self::constant(single, self::single(1.5)),
        self::constant(double, self::double(-2.75)),
        self::store(wide, self::access(a, 0, Bytes::Eight)),
        self::store(wide, self::access(b, 0, Bytes::Eight)),
        self::store(single, self::access(a, 66, Bytes::Four)),
        self::store(double, self::access(a, 80, Bytes::Eight)),
    ];
    let loads = [
        (Type::I64, self::access(a, 0, Bytes::Eight), false),
        (Type::I32, self::access(a, 4, Bytes::Four), false),
        (Type::I32, self::access(a, 7, Bytes::One), true),
        (Type::I32, self::access(a, 6, Bytes::Two), false),
        (Type::I64, self::access(a, 4, Bytes::Four), true),
        (Type::I64, self::access(b, 0, Bytes::Eight), false),
        (Type::I32, self::access(b, 6, Bytes::Two), true),
        (Type::I32, self::access(b, 1, Bytes::Four), false),
        (Type::F32, self::access(a, 66, Bytes::Four), false),
        (Type::F64, self::access(a, 80, Bytes::Eight), false),
    ];
    let values: Vec<Register> = (5..)
        .zip(loads)
        .map(|(index, (ty, ..))| self::register(index, ty))
        .collect();
    for (&to, (_, access, signed)) in values.iter().zip(loads) {
        body.push(Instruction::Load { to, access, signed });
    }
    let mut program = self::transition(Vec::new(), body, values);
    program.pages = 1;
    let mut machine = self::laid(&program);
    let answers = self::run(&mut machine, 0, &[], 10).unwrap();
    let expected = [
        Value::I64(word),
        Value::I32(0xfedc_ba98),
        Value::I32(0xffff_fffe),
        Value::I32(0xfedc),
        Value::I64(0xffff_ffff_fedc_ba98),
        Value::I64(word),
        Value::I32(0xffff_fedc),
        Value::I32(0x9876_5432),
        self::single(1.5),
        self::double(-2.75),
    ];
    assert_eq!(answers, expected);
    let memory = machine.memory();
    assert_eq!(memory[64..72], word.to_le_bytes());
    assert_eq!(memory[201..209], word.to_le_bytes());
    assert_eq!(memory[130..134], 1.5_f32.to_le_bytes());
    assert_eq!(memory[144..152], (-2.75_f64).to_le_bytes());
}

#[test]
fn test_machine_atomics() {
    // Each update answers the value it read and writes its result, an
    // exchange writes where memory holds the expected value over the bytes
    // of the access, and an atomic access off its alignment stops the guest.
    let address = self::register(0, Type::I32);
    let at = |offset, bytes| Access {
        address,
        offset,
        bytes,
        atomic: true,
    };
    let word = |index| self::register(index, Type::I32);
    let update = |op, to, offset, bytes, value| Instruction::Atomic {
        op,
        to: word(to),
        access: at(offset, bytes),
        value: word(value),
    };
    let exchange =
        |to, offset, bytes, expected, replacement| Instruction::Exchange {
            to: word(to),
            access: at(offset, bytes),
            expected: word(expected),
            replacement: word(replacement),
        };
    let numbers = [10, 5, 3, 10, 1, 99, 7, 0x1ff, 0x12];
    let mut body = vec![self::constant(address, Value::I32(64))];
    for (index, number) in (1..).zip(numbers) {
        body.push(self::constant(word(index), Value::I32(number)));
    }
    let (wide, old, read) = (
        self::register(30, Type::I64),
        self::register(31, Type::I64),
        self::register(32, Type::I64),
    );
    body.extend([
        self::store(word(1), at(0, Bytes::Four)),
        update(Atomic::Add, 10, 0, Bytes::Four, 2),
        update(Atomic::Sub, 11, 0, Bytes::Four, 3),
        update(Atomic::And, 12, 0, Bytes::Four, 4),
        update(Atomic::Or, 13, 0, Bytes::Four, 3),
        update(Atomic::Xor, 14, 0, Bytes::Four, 5),
        update(Atomic::Swap, 15, 0, Bytes::Four, 6),
        exchange(16, 0, Bytes::Four, 6, 7),
        exchange(17, 0, Bytes::Four, 2, 5),
        Instruction::Fence,
        Instruction::Load {
            to: word(18),
            access: at(0, Bytes::Four),
            signed: false,
        },
        update(Atomic::Add, 19, 8, Bytes::One, 8),
        exchange(20, 8, Bytes::One, 8, 9),
        Instruction::Load {
            to: word(21),
            access: at(8, Bytes::One),
            signed: false,
        },
        self::constant(wide, Value::I64(1 << 40)),
        Instruction::Atomic {
            op: Atomic::Add,
            to: old,
            access: at(16, Bytes::Eight),
            value: wide,
        },
        Instruction::Load {
            to: read,
            access: at(16, Bytes::Eight),
            signed: false,
        },
    ]);
    let mut values: Vec<Register> = (10..22).map(word).collect();
    values.extend([old, read]);
    let mut program = self::transition(Vec::new(), body, values);
    program.pages = 1;
    let mut machine = self::laid(&program);
    let answers = self::run(&mut machine, 0, &[], 14).unwrap();
    let narrow = [10, 15, 12, 8, 11, 10, 99, 7, 7, 0, 0xff, 0x12];
    let mut expected: Vec<Value> = narrow.into_iter().map(Value::I32).collect();
    expected.extend([Value::I64(0), Value::I64(1 << 40)]);
    assert_eq!(answers, expected);
    let memory = machine.memory();
    assert_eq!(memory[64..68], 7_u32.to_le_bytes());
    assert_eq!(memory[72], 0x12);
    assert_eq!(memory[80..88], (1_u64 << 40).to_le_bytes());
    let body = vec![
        self::constant(address, Value::I32(66)),
        Instruction::Load {
            to: word(1),
            access: at(0, Bytes::Four),
            signed: false,
        },
    ];
    let mut program = self::transition(Vec::new(), body, Vec::new());
    program.pages = 1;
    let stop = self::run(&mut self::laid(&program), 0, &[], 0).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Interrupted);
}

#[test]
fn test_machine_memory_size() {
    // The size answers the pages of linear memory, a growth by zero pages
    // answers the size, and every other growth answers all ones while linear
    // memory keeps its size.
    let (zero, two) =
        (self::register(0, Type::I32), self::register(1, Type::I32));
    let (wide, size) =
        (self::register(2, Type::I64), self::register(3, Type::I32));
    let (kept, grown, ones) = (
        self::register(4, Type::I32),
        self::register(5, Type::I32),
        self::register(6, Type::I64),
    );
    let body = vec![
        self::constant(zero, Value::I32(0)),
        self::constant(two, Value::I32(2)),
        self::constant(wide, Value::I64(3)),
        Instruction::MemorySize { to: size },
        Instruction::MemoryGrow {
            to: kept,
            pages: zero,
        },
        Instruction::MemoryGrow {
            to: grown,
            pages: two,
        },
        Instruction::MemoryGrow {
            to: ones,
            pages: wide,
        },
    ];
    let mut program =
        self::transition(Vec::new(), body, vec![size, kept, grown, ones]);
    program.pages = 1;
    let mut machine = self::laid(&program);
    let answers = self::run(&mut machine, 0, &[], 4).unwrap();
    let expected = [
        Value::I32(1),
        Value::I32(1),
        Value::I32(u32::MAX),
        Value::I64(u64::MAX),
    ];
    assert_eq!(answers, expected);
    assert_eq!(machine.memory().len(), 65536);
}

#[test]
fn test_machine_calls() {
    // A call passes its arguments and takes the answers of the record it
    // calls, a call through a register reaches the record of the ordinal it
    // holds with the same signature and traps for every other ordinal, a
    // record calls itself, and a call into a record outside the machine
    // traps.
    let word = |index| self::register(index, Type::I32);
    let entry = self::record(
        vec![word(0), word(1)],
        vec![Type::I32; 2],
        vec![
            self::constant(word(2), Value::I32(3)),
            Instruction::Call {
                record: 1,
                arguments: vec![word(0), word(2)],
                results: vec![word(3)],
            },
            Instruction::CallIndirect {
                callee: word(1),
                arguments: vec![word(3)],
                results: vec![word(4)],
            },
            Instruction::Return(vec![word(3), word(4)]),
        ],
    );
    let product = self::record(
        vec![word(0), word(1)],
        vec![Type::I32],
        vec![
            self::binary(Binary::Mul, word(2), word(0), word(1)),
            Instruction::Return(vec![word(2)]),
        ],
    );
    let hundred = self::record(
        vec![word(0)],
        vec![Type::I32],
        vec![
            self::constant(word(1), Value::I32(100)),
            self::binary(Binary::Add, word(2), word(0), word(1)),
            Instruction::Return(vec![word(2)]),
        ],
    );
    let factorial = self::record(
        vec![word(0)],
        vec![Type::I32],
        vec![
            Instruction::Unary {
                op: Unary::Eqz,
                to: word(1),
                from: word(0),
            },
            Instruction::Branch {
                condition: word(1),
                to: Label(0),
            },
            self::constant(word(2), Value::I32(1)),
            self::binary(Binary::Sub, word(3), word(0), word(2)),
            Instruction::Call {
                record: 3,
                arguments: vec![word(3)],
                results: vec![word(4)],
            },
            self::binary(Binary::Mul, word(4), word(4), word(0)),
            Instruction::Return(vec![word(4)]),
            Instruction::Label(Label(0)),
            self::constant(word(5), Value::I32(1)),
            Instruction::Return(vec![word(5)]),
        ],
    );
    let program = self::program(vec![entry, product, hundred, factorial]);
    let mut machine = self::laid(&program);
    let arguments = [Value::I32(5), Value::I32(2)];
    let answers = self::run(&mut machine, 0, &arguments, 2);
    assert_eq!(answers.unwrap(), [Value::I32(15), Value::I32(115)]);
    for callee in [7, 1] {
        let arguments = [Value::I32(5), Value::I32(callee)];
        let stop = self::run(&mut machine, 0, &arguments, 2).unwrap_err();
        assert_eq!(*stop.kind(), ErrorKind::Interrupted, "{callee}");
    }
    let answers =
        self::run(&mut machine, 1, &[Value::I32(6), Value::I32(7)], 1);
    assert_eq!(answers.unwrap(), [Value::I32(42)]);
    let answers = self::run(&mut machine, 3, &[Value::I32(5)], 1);
    assert_eq!(answers.unwrap(), [Value::I32(120)]);
    // the entry alone, opened and closed through the Machine role
    let mut machine = GpuMachine::default();
    machine.open(&program, 0).unwrap();
    for instruction in &program.records[0].body {
        machine.emit(instruction).unwrap();
    }
    assert!(machine.close().unwrap() > 0);
    let stop = self::run(&mut machine, 0, &arguments, 2).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Interrupted);
    let stop = self::run(&mut machine, 1, &[Value::I32(6), Value::I32(7)], 1);
    assert_eq!(*stop.unwrap_err().kind(), ErrorKind::Unsupported);
}

#[test]
fn test_machine_transfers_and_globals() {
    // A switch transfers to the target its index selects and to the default
    // past their end at each width, a loop runs to its bound, a select picks
    // by its condition, and the globals read and write in place.
    for ty in [Type::I32, Type::I64] {
        let (index, answer) =
            (self::register(0, ty), self::register(1, Type::I32));
        let labels = [Label(0), Label(1), Label(2), Label(3)];
        let mut body = vec![Instruction::Switch {
            index,
            targets: labels[..3].to_vec(),
            default: labels[3],
        }];
        for (k, label) in (10..).zip(labels) {
            body.extend([
                Instruction::Label(label),
                self::constant(answer, Value::I32(k)),
                Instruction::Jump(Label(4)),
            ]);
        }
        body.push(Instruction::Label(Label(4)));
        let mut machine =
            self::laid(&self::transition(vec![index], body, vec![answer]));
        let cases = [
            (0, [10, 10]),
            (2, [12, 12]),
            (3, [13, 13]),
            ((1 << 32) + 1, [11, 13]),
        ];
        for (x, [narrow, wide]) in cases {
            let expected = if ty == Type::I32 { narrow } else { wide };
            let answers = self::run(&mut machine, 0, &[self::word(ty, x)], 1);
            assert_eq!(
                answers.unwrap(),
                [Value::I32(expected)],
                "{x} of {ty:?}"
            );
        }
    }
    let (bound, condition) =
        (self::register(0, Type::I32), self::register(1, Type::I32));
    let (sum, one, done) = (
        self::register(2, Type::I32),
        self::register(3, Type::I32),
        self::register(4, Type::I32),
    );
    let (seven, nine, picked) = (
        self::register(5, Type::I64),
        self::register(6, Type::I64),
        self::register(7, Type::I64),
    );
    let body = vec![
        self::constant(sum, Value::I32(0)),
        self::constant(one, Value::I32(1)),
        Instruction::Label(Label(0)),
        Instruction::Unary {
            op: Unary::Eqz,
            to: done,
            from: bound,
        },
        Instruction::Branch {
            condition: done,
            to: Label(1),
        },
        self::binary(Binary::Add, sum, sum, bound),
        self::binary(Binary::Sub, bound, bound, one),
        Instruction::Jump(Label(0)),
        Instruction::Label(Label(1)),
        self::constant(seven, Value::I64(7)),
        self::constant(nine, Value::I64(9)),
        Instruction::Select {
            to: picked,
            condition,
            then: seven,
            otherwise: nine,
        },
    ];
    let program =
        self::transition(vec![bound, condition], body, vec![sum, picked]);
    let mut machine = self::laid(&program);
    for (condition, picked) in [(1, 7), (0, 9), (0x100, 7)] {
        let arguments = [Value::I32(10), Value::I32(condition)];
        let answers = self::run(&mut machine, 0, &arguments, 2);
        assert_eq!(answers.unwrap(), [Value::I32(55), Value::I64(picked)]);
    }
    let types = [Type::I32, Type::I64, Type::F32, Type::F64];
    let reads: Vec<Register> = (0..)
        .zip(types)
        .map(|(k, ty)| self::register(k, ty))
        .collect();
    let mut body: Vec<Instruction> = (0..)
        .zip(&reads)
        .map(|(global, &to)| Instruction::GlobalGet { to, global })
        .collect();
    let (thirty, minus, again) = (
        self::register(4, Type::I32),
        self::register(5, Type::F64),
        self::register(6, Type::I32),
    );
    body.extend([
        self::constant(thirty, Value::I32(30)),
        Instruction::GlobalSet {
            global: 0,
            from: thirty,
        },
        self::constant(minus, self::double(-1.0)),
        Instruction::GlobalSet {
            global: 3,
            from: minus,
        },
        Instruction::GlobalGet {
            to: again,
            global: 0,
        },
    ]);
    let values = [reads.as_slice(), &[again]].concat();
    let mut program = self::transition(Vec::new(), body, values);
    program.globals = vec![
        Value::I32(3),
        Value::I64(4),
        self::single(1.5),
        self::double(2.5),
    ];
    let mut machine = self::laid(&program);
    let answers = self::run(&mut machine, 0, &[], 5).unwrap();
    let mut expected = program.globals.clone();
    expected.push(Value::I32(30));
    assert_eq!(answers, expected);
    let globals = [
        Value::I32(30),
        Value::I64(4),
        self::single(1.5),
        self::double(-1.0),
    ];
    assert_eq!(machine.globals(), globals);
    let body = vec![Instruction::GlobalGet {
        to: self::register(0, Type::I32),
        global: 4,
    }];
    program.records = self::transition(Vec::new(), body, Vec::new()).records;
    let stop = self::compile(&program, &mut GpuMachine::default()).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidData);
}

#[test]
fn test_machine_sites() {
    // Each bulk copy and fill, map, zip, axpy and matrix product writes what
    // its default body writes: the lanes share the turns of ranges that lie
    // apart or start together, thread 0 takes overlapping ranges in order,
    // and an element off its alignment moves its bytes one at a time.
    let singles = |xs: &[f32]| -> Vec<u8> {
        xs.iter().flat_map(|x| x.to_le_bytes()).collect()
    };
    let doubles = |xs: &[f64]| -> Vec<u8> {
        xs.iter().flat_map(|x| x.to_le_bytes()).collect()
    };
    let words = |xs: &[u32]| -> Vec<u8> {
        xs.iter().flat_map(|x| x.to_le_bytes()).collect()
    };
    let longs = |xs: &[i64]| -> Vec<u8> {
        xs.iter().flat_map(|x| x.to_le_bytes()).collect()
    };
    let data = [
        (100, (0..10).collect()),
        (200, (0..10).collect()),
        (256, singles(&[1.5, -2.0, 3.25, 0.5])),
        (1100, singles(&[4.0, 9.0, 16.0, 2.25])),
        (301, words(&[1, 0x8000, u32::MAX])),
        (400, doubles(&[1.0, 2.5, -3.0, 4.25])),
        (432, doubles(&[0.5, 0.5, 1.0, -0.25])),
        (512, singles(&[1.0, 2.0, 3.0, 4.0])),
        (544, singles(&[10.0, 20.0, 30.0, 40.0])),
        (600, singles(&[1.0, 2.0, 3.0, 4.0, 5.0, 6.0])),
        (640, singles(&[7.0, 8.0, 9.0, 10.0, 11.0, 12.0])),
        (800, singles(&[1.0, 2.0, 3.0, 4.0])),
        (832, singles(&[5.0, 6.0, 7.0, 8.0])),
        (900, words(&[1, 2, 0, 3, 4, 0])),
        (940, words(&[5, 6, 7, 8])),
        (1000, longs(&[3, -4])),
        (1016, longs(&[5, 6])),
    ];
    let mut n = Numbers::default();
    let mut ops = vec![
        Instruction::MemoryFill {
            to: n.at(0),
            value: n.at(0x1ab),
            length: n.at(16),
        },
        Instruction::MemoryCopy {
            to: n.at(32),
            from: n.at(0),
            length: n.at(16),
        },
        Instruction::MemoryCopy {
            to: n.at(103),
            from: n.at(100),
            length: n.at(7),
        },
        Instruction::MemoryCopy {
            to: n.at(200),
            from: n.at(203),
            length: n.at(7),
        },
        Instruction::Map {
            op: Unary::Neg,
            element: Type::F32,
            to: n.at(272),
            from: n.at(256),
            count: n.at(4),
        },
        Instruction::Map {
            op: Unary::Sqrt,
            element: Type::F32,
            to: n.at(1100),
            from: n.at(1100),
            count: n.at(4),
        },
        Instruction::Map {
            op: Unary::Clz,
            element: Type::I32,
            to: n.at(321),
            from: n.at(301),
            count: n.at(3),
        },
        Instruction::Zip {
            op: Binary::Add,
            element: Type::F64,
            to: n.at(464),
            a: n.at(400),
            b: n.at(432),
            count: n.at(4),
        },
        Instruction::Axpy {
            alpha: n.value(self::single(2.0)),
            x: n.at(512),
            y: n.at(544),
            count: n.at(4),
        },
        n.gemm(Type::F32, [2, 2, 3], [[600, 3], [640, 2], [680, 2]]),
        n.gemm(Type::F32, [2, 2, 2], [[800, 2], [832, 2], [800, 2]]),
        n.gemm(Type::I32, [2, 2, 2], [[900, 3], [940, 2], [960, 2]]),
        Instruction::Zip {
            op: Binary::Mul,
            element: Type::I64,
            to: n.value(Value::I64(1032)),
            a: n.value(Value::I64(1000)),
            b: n.value(Value::I64(1016)),
            count: n.value(Value::I64(2)),
        },
    ];
    let (sum, dot) = (n.at(0), n.value(self::single(0.0)));
    ops.extend([
        Instruction::Reduce {
            op: Binary::Add,
            to: sum,
            from: n.at(301),
            count: n.at(3),
        },
        Instruction::Dot {
            to: dot,
            a: n.at(512),
            b: n.at(512),
            count: n.at(4),
        },
    ]);
    let constants = n.constants;
    let body = [constants, ops].concat();
    let mut program = self::transition(Vec::new(), body, vec![sum, dot]);
    program.pages = 1;
    program.data = data
        .into_iter()
        .map(|(at, bytes)| Data { at, bytes })
        .collect();
    let mut machine = self::laid(&program);
    let answers = self::run(&mut machine, 0, &[], 2).unwrap();
    assert_eq!(answers, [Value::I32(0x8000), self::single(30.0)]);
    let memory = machine.memory();
    assert_eq!(memory[0..16], [0xab; 16]);
    assert_eq!(memory[32..48], [0xab; 16]);
    assert_eq!(memory[100..110], [0, 1, 2, 0, 1, 2, 3, 4, 5, 6]);
    assert_eq!(memory[200..210], [3, 4, 5, 6, 7, 8, 9, 7, 8, 9]);
    assert_eq!(memory[272..288], singles(&[-1.5, 2.0, -3.25, -0.5]));
    assert_eq!(memory[1100..1116], singles(&[2.0, 3.0, 4.0, 1.5]));
    assert_eq!(memory[321..333], words(&[31, 16, 0]));
    assert_eq!(memory[464..496], doubles(&[1.5, 3.0, -2.0, 4.0]));
    assert_eq!(memory[544..560], singles(&[12.0, 24.0, 36.0, 48.0]));
    assert_eq!(memory[680..696], singles(&[58.0, 64.0, 139.0, 154.0]));
    // the product over its own left matrix takes its cells in order
    assert_eq!(memory[800..816], singles(&[19.0, 130.0, 43.0, 290.0]));
    assert_eq!(memory[960..976], words(&[19, 22, 43, 50]));
    assert_eq!(memory[1032..1048], longs(&[15, -24]));
    let module = String::from_utf8(Vec::from(&machine)).unwrap();
    assert!(
        module.contains(".func polytime_s13 (.param .b32 p0, .param .b32 p1)")
    );
    assert!(!module.contains("polytime_s14"));
}

#[test]
fn test_machine_division_site_stops() {
    // A zip that divides integers takes its turns in order and stops at the
    // first zero divisor, the turns before it written.
    let at = |index| self::register(index, Type::I32);
    let numbers = [0, 16, 32, 4];
    let mut body: Vec<Instruction> = (0..)
        .zip(numbers)
        .map(|(index, n)| self::constant(at(index), Value::I32(n)))
        .collect();
    body.push(Instruction::Zip {
        op: Binary::DivS,
        element: Type::I32,
        to: at(2),
        a: at(0),
        b: at(1),
        count: at(3),
    });
    let mut program = self::transition(Vec::new(), body, Vec::new());
    program.pages = 1;
    let bytes = [10_u32, 20, 30, 40, 2, 5, 0, 4];
    let bytes = bytes.iter().flat_map(|x| x.to_le_bytes()).collect();
    program.data = vec![Data { at: 0, bytes }];
    let mut machine = self::laid(&program);
    let stop = self::run(&mut machine, 0, &[], 0).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Interrupted);
    let memory = machine.memory();
    assert_eq!(memory[32..40], [5, 0, 0, 0, 4, 0, 0, 0]);
    assert_eq!(memory[40..48], [0; 8]);
}

#[test]
fn test_machine_default_bodies() {
    // `Exp` and `Softmax` write their default bodies: each exponential lies
    // within a relative error of the host exponential, and the softmax
    // answers the normalized exponentials.
    let (x, y) = (self::register(0, Type::F32), self::register(1, Type::F64));
    let (ex, ey) = (self::register(2, Type::F32), self::register(3, Type::F64));
    let body = vec![
        Instruction::Exp { to: ex, from: x },
        Instruction::Exp { to: ey, from: y },
    ];
    let mut machine =
        self::laid(&self::transition(vec![x, y], body, vec![ex, ey]));
    for z in [0.0_f32, 1.0, -2.5, 10.0] {
        let arguments = [self::single(z), self::double(z.into())];
        let answers = self::run(&mut machine, 0, &arguments, 2).unwrap();
        let [Value::F32(narrow), Value::F64(wide)] = answers[..] else {
            panic!("{answers:?}")
        };
        let (narrow, wide) = (f32::from_bits(narrow), f64::from_bits(wide));
        assert!((narrow / z.exp() - 1.0).abs() < 1e-6, "{z}: {narrow}");
        let host = f64::from(z).exp();
        assert!((wide / host - 1.0).abs() < 1e-12, "{z}: {wide}");
    }
    let at = |index| self::register(index, Type::I32);
    let body = vec![
        self::constant(at(0), Value::I32(0)),
        self::constant(at(1), Value::I32(16)),
        self::constant(at(2), Value::I32(4)),
        Instruction::Softmax {
            element: Type::F32,
            to: at(1),
            from: at(0),
            count: at(2),
        },
    ];
    let mut program = self::transition(Vec::new(), body, Vec::new());
    program.pages = 1;
    let inputs = [1.0_f32, 2.0, 3.0, 4.0];
    let bytes = inputs.iter().flat_map(|x| x.to_le_bytes()).collect();
    program.data = vec![Data { at: 0, bytes }];
    let mut machine = self::laid(&program);
    self::run(&mut machine, 0, &[], 0).unwrap();
    let total: f32 = inputs.iter().map(|x| (x - 4.0).exp()).sum();
    let memory = machine.memory();
    for (k, x) in inputs.iter().enumerate() {
        let bytes = memory[16 + 4 * k..20 + 4 * k].try_into().unwrap();
        let answer = f32::from_le_bytes(bytes);
        let expected = (x - 4.0).exp() / total;
        assert!((answer - expected).abs() < 1e-6, "{k}: {answer}");
    }
}

#[test]
fn test_machine_module() {
    // The module carries the head, the shared array of the block, the
    // function of each record and site, the dispatch of each signature, the
    // stop and the entry a launch reaches, the entry last; a machine with
    // zero records answers the stop and the entry.
    let empty = String::from_utf8(Vec::from(&GpuMachine::default())).unwrap();
    let head = ".version 7.0\n.target sm_70\n.address_size 64\n";
    let entry = ".visible .entry polytime (.param .b64 p0, .param .b64 p1, \
                 .param .b64 p2, .param .b32 p3)";
    assert!(empty.starts_with(head));
    assert!(empty.contains(".shared .align 8 .b64 polytime_shared[13];"));
    assert!(empty.contains(".func polytime_stop ()"));
    assert!(empty.contains(entry));
    let word = |index| self::register(index, Type::I32);
    let body = vec![
        self::constant(word(1), Value::I32(0)),
        self::constant(word(2), Value::I32(4)),
        Instruction::MemoryFill {
            to: word(1),
            value: word(1),
            length: word(2),
        },
        Instruction::Switch {
            index: word(0),
            targets: vec![Label(0)],
            default: Label(1),
        },
        Instruction::Label(Label(0)),
        Instruction::CallIndirect {
            callee: word(0),
            arguments: Vec::new(),
            results: Vec::new(),
        },
        Instruction::Label(Label(1)),
        Instruction::Trap,
    ];
    let mut program = self::transition(vec![word(0)], body, Vec::new());
    program.pages = 1;
    let mut machine = GpuMachine::default();
    let laid = self::compile(&program, &mut machine).unwrap();
    assert!(matches!(laid[..], [Some((0, bytes))] if bytes > 0));
    let module = String::from_utf8(Vec::from(&machine)).unwrap();
    for piece in [
        head,
        ".func polytime_r0 (.param .b32 p0)",
        ".func polytime_s1 (.param .b32 p0, .param .b32 p1)",
        ".func polytime_c0 (.param .b32 p0)",
        "brx.idx",
        "barrier.sync 0;",
        "call polytime_stop, ();",
        "call polytime_s1, (",
    ] {
        assert!(module.contains(piece), "{piece}");
    }
    let last = module.rfind(".visible .entry polytime").unwrap();
    assert!(module.rfind(".func polytime_stop ()\n{").unwrap() < last);
    // the record traps through the dispatch at index zero and at its own
    // trap past the targets
    for index in [0, 1, 5] {
        let stop = self::run(&mut machine, 0, &[Value::I32(index)], 0);
        assert_eq!(*stop.unwrap_err().kind(), ErrorKind::Interrupted);
    }
}

#[test]
fn test_machine_stops() {
    // A trap stops the guest with the writes before it in linear memory, an
    // import and a division of floats lie outside the machine, a close takes
    // an open record, and an open takes a record of the program.
    let (address, byte) =
        (self::register(0, Type::I32), self::register(1, Type::I32));
    let body = vec![
        self::constant(address, Value::I32(0)),
        self::constant(byte, Value::I32(7)),
        self::store(byte, self::access(address, 3, Bytes::One)),
        Instruction::Trap,
    ];
    let mut program = self::transition(Vec::new(), body, Vec::new());
    program.pages = 1;
    let mut machine = self::laid(&program);
    let stop = self::run(&mut machine, 0, &[], 0).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Interrupted);
    assert_eq!(machine.memory()[3], 7);
    let host = Instruction::Host {
        import: 0,
        arguments: Vec::new(),
        results: Vec::new(),
    };
    let (a, b) = (self::register(0, Type::F32), self::register(1, Type::F32));
    let divide = self::binary(Binary::DivS, a, a, b);
    for body in [vec![host], vec![divide]] {
        let mut program = self::transition(vec![a, b], body, Vec::new());
        program.imports = vec![Import {
            name: "import".into(),
            parameters: Vec::new(),
            results: Vec::new(),
        }];
        let stop = self::compile(&program, &mut GpuMachine::default());
        assert_eq!(*stop.unwrap_err().kind(), ErrorKind::Unsupported);
    }
    let program = self::transition(Vec::new(), Vec::new(), Vec::new());
    let mut machine = GpuMachine::default();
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
    let mut machine = GpuMachine::default();
    machine.open(&program, 0).unwrap();
    let fresh = machine.register(Type::I64);
    assert!(fresh.index > 6 && fresh.ty == Type::I64, "{fresh:?}");
    assert!(machine.label().0 > 8);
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
    let mut machine = GpuMachine::try_from(&program).unwrap();
    assert_eq!(machine.memory().len(), 65536);
    assert_eq!(machine.memory()[65533..], [0, 1, 2]);
    assert_eq!(machine.globals(), program.globals);
    program.data[0].at = 65535;
    let stop = GpuMachine::try_from(&program).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
}

/// The constants of a body, each in a fresh register numbered by its turn.
#[derive(Default)]
struct Numbers {
    constants: Vec<Instruction>,
}

impl Numbers {
    /// Answers a fresh register holding `value`.
    fn value(&mut self, value: Value) -> Register {
        let index = u32::try_from(self.constants.len()).unwrap();
        let to = self::register(index, value.ty());
        self.constants.push(self::constant(to, value));
        to
    }

    /// Answers a fresh 32-bit register holding `n`.
    fn at(&mut self, n: u32) -> Register {
        self.value(Value::I32(n))
    }

    /// Answers the product of `rows` by `columns` over `depth` of `element`
    /// values, each matrix given by its address and its stride.
    fn gemm(
        &mut self,
        element: Type,
        [rows, columns, depth]: [u32; 3],
        matrices: [[u32; 2]; 3],
    ) -> Instruction {
        let [rows, columns, depth] = [rows, columns, depth].map(|n| self.at(n));
        let [a, b, c] = matrices.map(|[address, stride]| Matrix {
            address: self.at(address),
            stride: self.at(stride),
        });
        Instruction::Gemm(Gemm {
            element,
            rows,
            columns,
            depth,
            a,
            b,
            c,
        })
    }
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

/// Compiles the program whose entry runs `body` and returns `values`, and
/// answers the values of one run.
fn answers(body: Vec<Instruction>, values: Vec<Register>) -> Vec<Value> {
    let count = values.len();
    let mut machine = self::laid(&self::transition(Vec::new(), body, values));
    self::run(&mut machine, 0, &[], count).unwrap()
}

/// Answers the program whose entry writes each of `ops` over its two
/// parameters of `ty` and returns the answers.
fn binaries(ops: &[Binary], ty: Type) -> Program {
    let (a, b) = (self::register(0, ty), self::register(1, ty));
    self::writes(vec![a, b], &vec![ty; ops.len()], |k, to| {
        self::binary(ops[k], to, a, b)
    })
}

/// Answers the instruction writing `op` over `a` and `b` into `to`.
fn binary(op: Binary, to: Register, a: Register, b: Register) -> Instruction {
    Instruction::Binary { op, to, a, b }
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
    machine: &mut GpuMachine,
) -> Result<Vec<Option<(usize, usize)>>> {
    let mut machines: [&mut dyn Machine; 1] = [machine];
    AotBackend.compile(Compile {
        program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    })
}

/// Answers the instruction writing `value` into `to`.
const fn constant(to: Register, value: Value) -> Instruction {
    Instruction::Const { to, value }
}

/// Answers the 64-bit float `x`.
const fn double(x: f64) -> Value {
    Value::F64(x.to_bits())
}

/// Compiles `program` ahead of time on a fresh machine and answers it.
fn laid(program: &Program) -> GpuMachine {
    let mut machine = GpuMachine::default();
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
const fn register(index: u32, ty: Type) -> Register {
    Register { index, ty }
}

/// Enters `record` of `machine` with `arguments`, and answers the `count`
/// values it returns.
fn run(
    machine: &mut GpuMachine,
    record: u32,
    arguments: &[Value],
    count: usize,
) -> Result<Vec<Value>> {
    let mut results = vec![Value::I64(0); count];
    machine
        .enter(record, arguments, &mut results)
        .map(|()| results)
}

/// Answers the 32-bit float `x`.
const fn single(x: f32) -> Value {
    Value::F32(x.to_bits())
}

/// Answers the instruction writing `from` through `access`.
const fn store(from: Register, access: Access) -> Instruction {
    Instruction::Store { from, access }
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
