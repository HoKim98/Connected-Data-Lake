#![feature(float_minimum_maximum)]

use ::polytime_backend_aot::AotBackend;
use ::polytime_backend_interpret::InterpretBackend;
use ::polytime_backend_jit::JitBackend;
use ::polytime_core::{
    Result,
    backend::{Backend, Compile},
    consts::PAGE,
    ir::{
        Access, Architecture, Atomic, Attributes, Binary, Bytes, Compare,
        Convert, Data, Families, Gemm, Instruction, Label, Matrix, Program,
        Record, Register, Type, Unary, Value,
    },
    machine::{Capabilities, Emitter, Environment, Machine},
    plugin::{Guard, Plugin},
};
use ::polytime_machine_host::HostMachine;
use ::polytime_plugin_bounds::BoundsPlugin;
use ::polytime_plugin_fuel::FuelPlugin;
use ::std::iter::once;
use ::wasm_direct_core::error::ErrorKind;

#[test]
fn test_machine_capabilities() {
    let accelerates = Families::MEMORY
        | Families::ELEMENTARY
        | Families::ARRAY
        | Families::MATRIX;
    let capabilities = Capabilities {
        spells: Families::all(),
        accelerates,
        demands: Attributes::empty(),
        architecture: Architecture::Host,
    };
    assert_eq!(HostMachine::default().capabilities(), capabilities);
}

#[test]
fn test_machine_integer_binary() {
    let narrow: [(Binary, fn(u32, u32) -> u32); 15] = [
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
    let pairs = [
        (0xffff_fff0, 3),
        (7, 0xffff_fffe),
        (0x8000_0000, 33),
        (12_345, 0x7fff_ffff),
    ];
    for (a, b) in pairs {
        let ops = narrow.map(|(op, _)| op);
        let arguments = [Value::I32(a), Value::I32(b)];
        let values = self::binaries(Type::I32, &ops, &arguments).unwrap();
        let expected = narrow.map(|(_, f)| Value::I32(f(a, b)));
        assert_eq!(values, expected, "{a:#x} and {b:#x}");
    }
    let wide: [(Binary, fn(u64, u64) -> u64); 15] = [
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
        (Binary::Shl, |a, b| a.wrapping_shl(self::low(b))),
        (Binary::ShrS, |a, b| {
            a.cast_signed().wrapping_shr(self::low(b)).cast_unsigned()
        }),
        (Binary::ShrU, |a, b| a.wrapping_shr(self::low(b))),
        (Binary::Rotl, |a, b| a.rotate_left(self::low(b))),
        (Binary::Rotr, |a, b| a.rotate_right(self::low(b))),
    ];
    let pairs = [
        (0xffff_ffff_ffff_fff0, 3),
        (7, 0xffff_ffff_ffff_fffe),
        (0x8000_0000_0000_0000, 65),
        (0x0123_4567_89ab_cdef, 0x7fff_ffff),
    ];
    for (a, b) in pairs {
        let ops = wide.map(|(op, _)| op);
        let arguments = [Value::I64(a), Value::I64(b)];
        let values = self::binaries(Type::I64, &ops, &arguments).unwrap();
        let expected = wide.map(|(_, f)| Value::I64(f(a, b)));
        assert_eq!(values, expected, "{a:#x} and {b:#x}");
    }
}

#[test]
fn test_machine_integer_unary() {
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
    for x in [0, 1, 0x80, 0x8000, 0xffff_fff0, 0x8000_0000] {
        let values = self::unaries(Type::I32, &ops, Value::I32(x)).unwrap();
        let expected = narrow.map(|f| Value::I32(f(x)));
        assert_eq!(values, expected, "{x:#x}");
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
        |x| i64::from(self::low(x).cast_signed()).cast_unsigned(),
    ];
    for x in [0, 1, 0x8000_0000, 0xffff_ffff_ffff_fff0, 1 << 63] {
        let values = self::unaries(Type::I64, &ops, Value::I64(x)).unwrap();
        let expected = wide.map(|f| Value::I64(f(x)));
        assert_eq!(values, expected, "{x:#x}");
    }
}

#[test]
fn test_machine_integer_compare() {
    let narrow: [(Compare, fn(u32, u32) -> bool); 10] = [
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
    let pairs = [(3, 0xffff_fff0), (5, 5), (0x8000_0000, 1)];
    for (a, b) in pairs {
        let arguments = [Value::I32(a), Value::I32(b)];
        let ops = narrow.map(|(op, _)| op);
        let values = self::compares(Type::I32, &ops, &arguments).unwrap();
        let expected = narrow.map(|(_, f)| Value::I32(u32::from(f(a, b))));
        assert_eq!(values, expected, "{a:#x} and {b:#x}");
        let (a, b) = (u64::from(a) << 32, u64::from(b) << 32);
        let arguments = [Value::I64(a), Value::I64(b)];
        let values = self::compares(Type::I64, &ops, &arguments).unwrap();
        assert_eq!(values, expected, "{a:#x} and {b:#x}");
    }
}

#[test]
fn test_machine_float_binary() {
    let ops = [
        Binary::Add,
        Binary::Sub,
        Binary::Mul,
        Binary::Div,
        Binary::Min,
        Binary::Max,
        Binary::Copysign,
    ];
    let narrow: [fn(f32, f32) -> f32; 7] = [
        |a, b| a + b,
        |a, b| a - b,
        |a, b| a * b,
        |a, b| a / b,
        f32::minimum,
        f32::maximum,
        f32::copysign,
    ];
    let wide: [fn(f64, f64) -> f64; 7] = [
        |a, b| a + b,
        |a, b| a - b,
        |a, b| a * b,
        |a, b| a / b,
        f64::minimum,
        f64::maximum,
        f64::copysign,
    ];
    let pairs = [
        (1.5, -2.25),
        (-0.0, 0.0),
        (0.0, -0.0),
        (f64::INFINITY, 3.0),
        (f64::NAN, 1.0),
        (7.0, f64::NAN),
        (1e300, 1e-300),
    ];
    for (a, b) in pairs {
        let (x, y) = (self::narrowed(a), self::narrowed(b));
        let arguments = [self::f32(x), self::f32(y)];
        let values = self::binaries(Type::F32, &ops, &arguments).unwrap();
        let expected = narrow.map(|f| self::f32(f(x, y)));
        self::alike(&values, &expected);
        let arguments = [self::f64(a), self::f64(b)];
        let values = self::binaries(Type::F64, &ops, &arguments).unwrap();
        let expected = wide.map(|f| self::f64(f(a, b)));
        self::alike(&values, &expected);
    }
}

#[test]
fn test_machine_float_unary() {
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
    for x in [
        2.5,
        -2.5,
        3.5,
        0.5,
        -0.0,
        -7.75,
        1e30,
        f64::INFINITY,
        f64::NAN,
    ] {
        let y = self::narrowed(x);
        let values = self::unaries(Type::F32, &ops, self::f32(y)).unwrap();
        self::alike(&values, &narrow.map(|f| self::f32(f(y))));
        let values = self::unaries(Type::F64, &ops, self::f64(x)).unwrap();
        self::alike(&values, &wide.map(|f| self::f64(f(x))));
    }
}

#[test]
fn test_machine_float_compare() {
    let float: [(Compare, fn(f64, f64) -> bool); 6] = [
        (Compare::Eq, |a, b| a == b),
        (Compare::Ne, |a, b| a != b),
        (Compare::Lt, |a, b| a < b),
        (Compare::Gt, |a, b| a > b),
        (Compare::Le, |a, b| a <= b),
        (Compare::Ge, |a, b| a >= b),
    ];
    let ops = float.map(|(op, _)| op);
    let pairs = [(1.0, 2.0), (2.0, 1.0), (-0.0, 0.0), (f64::NAN, 1.0)];
    for (a, b) in pairs {
        let expected = float.map(|(_, f)| Value::I32(u32::from(f(a, b))));
        let arguments = [self::f64(a), self::f64(b)];
        let values = self::compares(Type::F64, &ops, &arguments).unwrap();
        assert_eq!(values, expected, "{a} and {b}");
        let (x, y) = (self::narrowed(a), self::narrowed(b));
        let arguments = [self::f32(x), self::f32(y)];
        let values = self::compares(Type::F32, &ops, &arguments).unwrap();
        assert_eq!(values, expected, "{a} and {b}");
    }
}

#[test]
#[expect(
    clippy::as_conversions,
    reason = "`as` rounds and saturates as the conversions do"
)]
fn test_machine_conversions() {
    let to = |ty| Register { index: 1, ty };
    let convert = |op, from: Value, ty| {
        let body = vec![
            Instruction::Convert {
                op,
                to: to(ty),
                from: Register {
                    index: 0,
                    ty: from.ty(),
                },
            },
            Instruction::Return(vec![to(ty)]),
        ];
        self::answers(&[from], vec![ty], body).map(|values| values[0])
    };
    let n = 0xffff_fff0_u32;
    let m = 0x8000_0000_0000_0401_u64;
    let cases = [
        (Convert::Wrap, Value::I64(m), Value::I32(0x401)),
        (
            Convert::ExtendS,
            Value::I32(n),
            Value::I64(0xffff_ffff_ffff_fff0),
        ),
        (Convert::ExtendU, Value::I32(n), Value::I64(0xffff_fff0)),
        (Convert::FloatS, Value::I32(n), self::f32(-16.0)),
        (
            Convert::FloatS,
            Value::I64(m),
            self::f64(m.cast_signed() as f64),
        ),
        (Convert::FloatU, Value::I32(n), self::f32(n as f32)),
        (Convert::FloatU, Value::I32(n), self::f64(f64::from(n))),
        (Convert::FloatU, Value::I64(m), self::f32(m as f32)),
        (Convert::FloatU, Value::I64(m), self::f64(m as f64)),
        (
            Convert::FloatU,
            Value::I64(u64::MAX),
            self::f64(u64::MAX as f64),
        ),
        (Convert::FloatU, Value::I64(7), self::f64(7.0)),
        (Convert::Demote, self::f64(0.1), self::f32(0.1_f64 as f32)),
        (
            Convert::Promote,
            self::f32(0.1),
            self::f64(f64::from(0.1_f32)),
        ),
        (
            Convert::Reinterpret,
            self::f32(-1.0),
            Value::I32(0xbf80_0000),
        ),
        (Convert::Reinterpret, Value::I64(1 << 62), self::f64(2.0)),
    ];
    for (op, from, expected) in cases {
        let value = convert(op, from, expected.ty()).unwrap();
        assert_eq!(value, expected, "{op:?} of {from:?}");
    }
    // The saturating truncations follow `as`; the trapping ones answer the
    // same value inside the range and trap past it.
    let floats = [
        -2_147_483_649.0,
        -2_147_483_648.9,
        -1.0,
        -0.9,
        0.5,
        2_147_483_647.9,
        2_147_483_648.0,
        4_294_967_295.5,
        4_294_967_296.0,
        9.3e18,
        1.8e19,
        1.9e19,
        f64::INFINITY,
        f64::NEG_INFINITY,
        f64::NAN,
    ];
    for x in floats {
        let narrowed = self::narrowed(x);
        for from in [self::f64(x), self::f32(narrowed)] {
            let y = if from.ty() == Type::F64 {
                x
            } else {
                f64::from(narrowed)
            };
            let cases = [
                (Convert::TruncSatS, Value::I32((y as i32).cast_unsigned())),
                (Convert::TruncSatU, Value::I32(y as u32)),
                (Convert::TruncSatS, Value::I64((y as i64).cast_unsigned())),
                (Convert::TruncSatU, Value::I64(y as u64)),
            ];
            for (op, expected) in cases {
                let value = convert(op, from, expected.ty()).unwrap();
                assert_eq!(value, expected, "{op:?} of {from:?}");
                let trapping = if op == Convert::TruncSatS {
                    Convert::TruncS
                } else {
                    Convert::TruncU
                };
                let (whole, high) = (y.trunc(), 2.0_f64.powi(63));
                let inside = match expected {
                    Value::I32(_) if op == Convert::TruncSatS => {
                        (-2_147_483_648.0..=2_147_483_647.0).contains(&whole)
                    }
                    Value::I32(_) => (0.0..=4_294_967_295.0).contains(&whole),
                    _ if op == Convert::TruncSatS => {
                        (-high..high).contains(&whole)
                    }
                    _ => (0.0..2.0 * high).contains(&whole),
                };
                let answer = convert(trapping, from, expected.ty());
                if inside {
                    assert_eq!(answer.unwrap(), expected, "{op:?} of {from:?}");
                } else {
                    let stop = answer.unwrap_err();
                    assert_eq!(*stop.kind(), ErrorKind::Interrupted);
                }
            }
        }
    }
}

#[test]
fn test_machine_division_traps() {
    let cases = [
        (Binary::DivS, 7, 0),
        (Binary::DivU, 7, 0),
        (Binary::RemS, 7, 0),
        (Binary::RemU, 7, 0),
        (Binary::DivS, 0x8000_0000, 0xffff_ffff),
    ];
    for (op, a, b) in cases {
        let arguments = [Value::I32(a), Value::I32(b)];
        let stop = self::binaries(Type::I32, &[op], &arguments).unwrap_err();
        assert_eq!(*stop.kind(), ErrorKind::Interrupted, "{op:?}");
    }
    // The remainder of the least value by -1 answers zero.
    let arguments = [Value::I32(0x8000_0000), Value::I32(0xffff_ffff)];
    let values = self::binaries(Type::I32, &[Binary::RemS], &arguments);
    assert_eq!(values.unwrap(), [Value::I32(0)]);
    let arguments = [Value::I64(1 << 63), Value::I64(u64::MAX)];
    let values = self::binaries(Type::I64, &[Binary::RemS], &arguments);
    assert_eq!(values.unwrap(), [Value::I64(0)]);
    let ops = [Binary::DivS];
    let stop = self::binaries(Type::I64, &ops, &arguments).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Interrupted);
}

#[test]
fn test_machine_memory() {
    let [address, narrow, value] = [0, 1, 2].map(|k| self::at(k, Type::I32));
    let [wide, word] = [3, 4].map(|k| self::at(k, Type::I64));
    let [single, double] = [self::at(5, Type::F32), self::at(6, Type::F64)];
    let [grown, pages, size] = [7, 8, 9].map(|k| self::at(k, Type::I32));
    let load = |to, offset, bytes, signed| Instruction::Load {
        to,
        access: self::access(address, offset, bytes, false),
        signed,
    };
    let store = |from, offset, bytes| Instruction::Store {
        from,
        access: self::access(address, offset, bytes, false),
    };
    let mut body = vec![self::constant(address, Value::I32(16))];
    let mut expected = Vec::new();
    let mut registers = Vec::new();
    let reads = [
        (narrow, Bytes::One, false, Value::I32(0x80)),
        (narrow, Bytes::One, true, Value::I32(0xffff_ff80)),
        (wide, Bytes::One, true, Value::I64(0xffff_ffff_ffff_ff80)),
        (narrow, Bytes::Two, false, Value::I32(0xff80)),
        (narrow, Bytes::Two, true, Value::I32(0xffff_ff80)),
        (wide, Bytes::Two, true, Value::I64(0xffff_ffff_ffff_ff80)),
        (wide, Bytes::Four, true, Value::I64(0xffff_ffff_ffff_ff80)),
        (wide, Bytes::Four, false, Value::I64(0xffff_ff80)),
        (wide, Bytes::Eight, false, Value::I64(0x0807_0605_ffff_ff80)),
    ];
    for (index, (to, bytes, signed, read)) in (10..).zip(reads) {
        let held = Register { index, ..to };
        body.push(load(to, 0, bytes, signed));
        body.push(Instruction::Move { to: held, from: to });
        registers.push(held);
        expected.push(read);
    }
    body.extend([
        self::constant(value, Value::I32(0x1234_5678)),
        store(value, 32, Bytes::Two),
        store(value, 40, Bytes::Four),
        self::constant(word, Value::I64(0x0102_0304_0506_0708)),
        store(word, 48, Bytes::Eight),
        store(word, 56, Bytes::One),
        self::constant(single, self::f32(2.5)),
        self::constant(double, self::f64(-0.125)),
        Instruction::Store {
            from: single,
            access: self::access(address, 64, Bytes::Four, false),
        },
        Instruction::Store {
            from: double,
            access: self::access(address, 72, Bytes::Eight, false),
        },
        load(single, 64, Bytes::Four, false),
        load(double, 72, Bytes::Eight, false),
        self::constant(pages, Value::I32(2)),
        Instruction::MemoryGrow { to: grown, pages },
        Instruction::MemorySize { to: size },
        self::constant(address, Value::I32(0x2_0000)),
        store(value, 8, Bytes::Four),
        load(narrow, 8, Bytes::Four, false),
    ]);
    registers.extend([single, double, grown, size, narrow]);
    expected.extend([
        self::f32(2.5),
        self::f64(-0.125),
        Value::I32(1),
        Value::I32(3),
        Value::I32(0x1234_5678),
    ]);
    let results = registers.iter().map(|register| register.ty).collect();
    body.push(Instruction::Return(registers));
    let mut program =
        self::program(vec![self::record(Vec::new(), results, body)]);
    program.data = vec![Data {
        at: 16,
        bytes: vec![0x80, 0xff, 0xff, 0xff, 5, 6, 7, 8],
    }];
    let (values, mut machine) = self::run(&program, &[]).unwrap();
    assert_eq!(values, expected);
    let memory = machine.memory();
    assert_eq!(memory.len(), 3 * usize::try_from(PAGE).unwrap());
    assert_eq!(memory[48..52], [0x78, 0x56, 0, 0]);
    assert_eq!(memory[56..60], [0x78, 0x56, 0x34, 0x12]);
    assert_eq!(memory[64..73], [8, 7, 6, 5, 4, 3, 2, 1, 8]);
    assert_eq!(memory[0x2_0008..0x2_000c], [0x78, 0x56, 0x34, 0x12]);
    // A growth past the host answers all ones.
    let body = vec![
        self::constant(wide, Value::I64(1 << 50)),
        Instruction::MemoryGrow {
            to: word,
            pages: wide,
        },
        Instruction::Return(vec![word]),
    ];
    let values = self::answers(&[], vec![Type::I64], body).unwrap();
    assert_eq!(values, [Value::I64(u64::MAX)]);
}

#[test]
fn test_machine_atomics() {
    let address = self::at(0, Type::I32);
    let [value, old] = [1, 2].map(|k| self::at(k, Type::I64));
    let cases = [
        (Atomic::Add, Bytes::Eight, 5, 0x0807_0605_0403_0201),
        (Atomic::Sub, Bytes::Four, 0x0000_0002, 0x0403_0201),
        (Atomic::And, Bytes::Two, 0x00ff, 0x0201),
        (Atomic::Or, Bytes::One, 0xf0, 0x01),
        (Atomic::Xor, Bytes::Four, 0xffff_ffff, 0x0403_0201),
        (Atomic::Swap, Bytes::Eight, 9, 0x0807_0605_0403_0201),
    ];
    let start = 0x0807_0605_0403_0201_u64;
    for (op, bytes, operand, read) in cases {
        let body = vec![
            self::constant(address, Value::I32(64)),
            self::constant(value, Value::I64(operand)),
            Instruction::Atomic {
                op,
                to: old,
                access: self::access(address, 8, bytes, true),
                value,
            },
            Instruction::Return(vec![old]),
        ];
        let mut program = self::program(vec![self::record(
            Vec::new(),
            vec![Type::I64],
            body,
        )]);
        program.data = vec![Data {
            at: 72,
            bytes: start.to_le_bytes().to_vec(),
        }];
        let (values, mut machine) = self::run(&program, &[]).unwrap();
        assert_eq!(values, [Value::I64(read)], "{op:?}");
        let count = usize::from(bytes.count());
        let mask = u64::MAX >> (64 - 8 * count);
        let new = match op {
            Atomic::Add => read.wrapping_add(operand),
            Atomic::Sub => read.wrapping_sub(operand),
            Atomic::And => read & operand,
            Atomic::Or => read | operand,
            Atomic::Xor => read ^ operand,
            Atomic::Swap => operand,
        } & mask;
        let expected = (start & !mask) | new;
        let memory = machine.memory();
        assert_eq!(memory[72..80], expected.to_le_bytes(), "{op:?}");
    }
    // An exchange writes where memory holds the expected value, and answers
    // the value it read either way.
    let [expected, replacement] = [3, 4].map(|k| self::at(k, Type::I32));
    let read = self::at(5, Type::I32);
    for (hope, held) in [(0x0403_0201, 0x0000_0009), (7, 0x0403_0201)] {
        let body = vec![
            self::constant(address, Value::I32(72)),
            self::constant(expected, Value::I32(hope)),
            self::constant(replacement, Value::I32(9)),
            Instruction::Exchange {
                to: read,
                access: self::access(address, 0, Bytes::Four, true),
                expected,
                replacement,
            },
            Instruction::Load {
                to: expected,
                access: self::access(address, 0, Bytes::Four, true),
                signed: false,
            },
            Instruction::Fence,
            Instruction::Return(vec![read, expected]),
        ];
        let mut program = self::program(vec![self::record(
            Vec::new(),
            vec![Type::I32; 2],
            body,
        )]);
        program.data = vec![Data {
            at: 72,
            bytes: start.to_le_bytes().to_vec(),
        }];
        let (values, _) = self::run(&program, &[]).unwrap();
        assert_eq!(values, [Value::I32(0x0403_0201), Value::I32(held)]);
    }
    // An atomic access off its alignment traps.
    let body = vec![
        self::constant(address, Value::I32(66)),
        Instruction::Store {
            from: address,
            access: self::access(address, 0, Bytes::Four, true),
        },
        Instruction::Return(Vec::new()),
    ];
    let stop = self::answers(&[], Vec::new(), body).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Interrupted);
}

#[test]
fn test_machine_control() {
    // The sum of 1 to n through a loop of a label, a branch and a jump.
    let [n, sum, one, done] = [0, 1, 2, 3].map(|k| self::at(k, Type::I32));
    let body = vec![
        self::constant(sum, Value::I32(0)),
        self::constant(one, Value::I32(1)),
        Instruction::Label(Label(0)),
        Instruction::Unary {
            op: Unary::Eqz,
            to: done,
            from: n,
        },
        Instruction::Branch {
            condition: done,
            to: Label(1),
        },
        self::binary(Binary::Add, sum, sum, n),
        self::binary(Binary::Sub, n, n, one),
        Instruction::Jump(Label(0)),
        Instruction::Label(Label(1)),
        Instruction::Return(vec![sum]),
    ];
    let values = self::answers(&[Value::I32(100)], vec![Type::I32], body);
    assert_eq!(values.unwrap(), [Value::I32(5050)]);
    // A switch lands on the target its index selects and on the default past
    // the targets.
    let [index, picked] = [0, 1].map(|k| self::at(k, Type::I32));
    let mut body = vec![Instruction::Switch {
        index,
        targets: vec![Label(0), Label(1), Label(2)],
        default: Label(3),
    }];
    for (label, value) in [(0, 10), (1, 20), (2, 30), (3, 99)] {
        body.extend([
            Instruction::Label(Label(label)),
            self::constant(picked, Value::I32(value)),
            Instruction::Return(vec![picked]),
        ]);
    }
    let cases = [(0, 10), (1, 20), (2, 30), (3, 99), (u32::MAX, 99)];
    for (selected, value) in cases {
        let arguments = [Value::I32(selected)];
        let values = self::answers(&arguments, vec![Type::I32], body.clone());
        assert_eq!(values.unwrap(), [Value::I32(value)], "{selected}");
    }
    // A select picks its first value where the condition holds.
    let [condition, then, otherwise, to] =
        [0, 1, 2, 3].map(|k| self::at(k, Type::I64));
    let body = vec![
        Instruction::Select {
            to,
            condition,
            then,
            otherwise,
        },
        Instruction::Return(vec![to]),
    ];
    for (held, value) in [(1 << 40, 5), (0, 6)] {
        let arguments = [held, 5, 6].map(Value::I64);
        let values = self::answers(&arguments, vec![Type::I64], body.clone());
        assert_eq!(values.unwrap(), [Value::I64(value)]);
    }
    // A run past the end of the body returns, and a trap stops the run.
    let values = self::answers(&[], Vec::new(), Vec::new()).unwrap();
    assert!(values.is_empty());
    let stop = self::answers(&[], Vec::new(), vec![Instruction::Trap]);
    assert_eq!(*stop.unwrap_err().kind(), ErrorKind::Interrupted);
}

#[test]
fn test_machine_calls() {
    let [n, one, zero, fewer, product, callee] =
        [0, 1, 2, 3, 4, 5].map(|k| self::at(k, Type::I64));
    // Record 1 answers n! by recursion, and record 0 enters it directly and
    // through the callee register.
    let factorial = vec![
        self::constant(one, Value::I64(1)),
        Instruction::Unary {
            op: Unary::Eqz,
            to: Register {
                ty: Type::I32,
                ..zero
            },
            from: n,
        },
        Instruction::Branch {
            condition: Register {
                ty: Type::I32,
                ..zero
            },
            to: Label(0),
        },
        self::binary(Binary::Sub, fewer, n, one),
        Instruction::Call {
            record: 1,
            arguments: vec![fewer],
            results: vec![product],
        },
        self::binary(Binary::Mul, product, product, n),
        Instruction::Return(vec![product]),
        Instruction::Label(Label(0)),
        Instruction::Return(vec![one]),
    ];
    let entry = vec![
        Instruction::Call {
            record: 1,
            arguments: vec![n],
            results: vec![product],
        },
        Instruction::CallIndirect {
            callee,
            arguments: vec![n],
            results: vec![fewer],
        },
        Instruction::Return(vec![product, fewer]),
    ];
    let program = self::program(vec![
        self::record(vec![n, callee], vec![Type::I64; 2], entry),
        self::record(vec![n], vec![Type::I64], factorial),
    ]);
    let arguments = [Value::I64(20), Value::I64(1)];
    let (values, _) = self::run(&program, &arguments).unwrap();
    let expected = (1..=20).product::<u64>();
    assert_eq!(values, [Value::I64(expected); 2]);
    // A callee past the records traps.
    let arguments = [Value::I64(3), Value::I64(2)];
    let stop = self::run(&program, &arguments).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Interrupted);
    // An endless recursion passes the stack budget and traps.
    let endless = vec![
        Instruction::Call {
            record: 0,
            arguments: Vec::new(),
            results: Vec::new(),
        },
        Instruction::Return(Vec::new()),
    ];
    let stop = self::answers(&[], Vec::new(), endless).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Interrupted);
    // Two frames past one MiB together run within the stack budget.
    let wide = self::at(80_000, Type::I64);
    let inner = vec![
        self::constant(wide, Value::I64(9)),
        Instruction::Return(vec![wide]),
    ];
    let outer = vec![
        Instruction::Call {
            record: 1,
            arguments: Vec::new(),
            results: vec![wide],
        },
        Instruction::Return(vec![wide]),
    ];
    let deep = self::program(vec![
        self::record(Vec::new(), vec![Type::I64], outer),
        self::record(Vec::new(), vec![Type::I64], inner),
    ]);
    assert_eq!(self::run(&deep, &[]).unwrap().0, [Value::I64(9)]);
    // The just-in-time form compiles the entry alone, so its call of record
    // 1 reaches a record outside the machine.
    let mut machine = HostMachine::default();
    let mut machines: [&mut dyn Machine; 1] = [&mut machine];
    let compile = Compile {
        program: &program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    };
    assert!(JitBackend.compile(compile).unwrap().is_some());
    let mut results = [Value::I64(0); 2];
    let stop = machine.enter(0, &[Value::I64(3), Value::I64(1)], &mut results);
    assert_eq!(*stop.unwrap_err().kind(), ErrorKind::Unsupported);
    // Each entry of the just-in-time form compiles its record again.
    for _ in 0..2 {
        let entered = Program {
            entry: Some(1),
            ..program.clone()
        };
        let mut machines: [&mut dyn Machine; 1] = [&mut machine];
        let compile = Compile {
            program: &entered,
            guard: &(),
            placement: &(),
            machines: &mut machines,
        };
        assert_eq!(
            JitBackend.compile(compile).unwrap().map(|(k, _)| k),
            Some(0)
        );
        let mut results = [Value::I64(0)];
        machine.enter(1, &[Value::I64(5)], &mut results).unwrap();
        assert_eq!(results, [Value::I64(120)]);
    }
}

#[test]
fn test_machine_globals_and_imports() {
    let [x, y] = [0, 1].map(|k| self::at(k, Type::I64));
    let body = vec![
        Instruction::GlobalGet { to: x, global: 1 },
        self::binary(Binary::Add, y, x, x),
        Instruction::GlobalSet { global: 1, from: y },
        Instruction::GlobalGet { to: y, global: 1 },
        Instruction::Return(vec![x, y]),
    ];
    let mut program =
        self::program(vec![self::record(Vec::new(), vec![Type::I64; 2], body)]);
    program.globals = vec![Value::I32(7), Value::I64(21)];
    let (values, mut machine) = self::run(&program, &[]).unwrap();
    assert_eq!(values, [Value::I64(21), Value::I64(42)]);
    assert_eq!(machine.globals(), [Value::I32(7), Value::I64(42)]);
    let past = vec![Instruction::GlobalGet { to: x, global: 2 }];
    let stop = self::answers(&[], Vec::new(), past).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidData);
    let host = vec![Instruction::Host {
        import: 0,
        arguments: vec![x],
        results: vec![y],
    }];
    let stop = self::answers(&[], Vec::new(), host).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Unsupported);
}

#[test]
fn test_machine_composed_host() {
    // The answer reads the byte at its address argument, adds one to it in
    // linear memory and answers 100 · import plus the byte it read.
    let [address, answer] = [0, 1].map(|k| self::at(k, Type::I32));
    let body = vec![
        self::constant(address, Value::I32(8)),
        Instruction::Host {
            import: 3,
            arguments: vec![address],
            results: vec![answer],
        },
        Instruction::Return(vec![answer]),
    ];
    let program = Program {
        data: vec![Data {
            at: 8,
            bytes: vec![7],
        }],
        ..self::program(vec![self::record(Vec::new(), vec![Type::I32], body)])
    };
    let host = |memory: &mut [u8],
                import: u32,
                arguments: &[Value],
                results: &mut [Value]|
     -> Result<()> {
        let [Value::I32(at)] = *arguments else {
            panic!("{arguments:?} reach the host")
        };
        let byte = &mut memory[usize::try_from(at).unwrap()];
        results[0] = Value::I32(100 * import + u32::from(*byte));
        *byte += 1;
        Ok(())
    };
    let mut machine = HostMachine::try_from((&program, host)).unwrap();
    self::compile(&program, &(), &mut machine).unwrap();
    let mut values = [Value::I32(0)];
    machine.enter(0, &[], &mut values).unwrap();
    assert_eq!(values, [Value::I32(307)]);
    assert_eq!(machine.memory()[8], 8);
    machine.host(3, &[Value::I32(8)], &mut values).unwrap();
    assert_eq!(values, [Value::I32(308)]);
    assert_eq!(machine.memory()[8], 9);
}

#[test]
fn test_machine_engines() {
    // The engines of every complex instruction answer what the default
    // bodies answer through the interpreted form, bit for bit.
    let program = self::engines();
    let (values, mut machine) = self::run(&program, &[]).unwrap();
    let mut stepped = HostMachine::try_from(&program).unwrap();
    let mut machines: [&mut dyn Machine; 1] = [&mut stepped];
    let compile = Compile {
        program: &program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    };
    let expected = InterpretBackend.compile(compile).unwrap().unwrap();
    assert_eq!(values, expected);
    assert_eq!(machine.memory(), stepped.memory());
    // The product of the matrices sums each depth in order.
    let a = [
        1.5_f32, -2.0, 0.25, 4.0, 3.0, 0.5, -1.0, 2.0, 8.0, 1.0, 0.0, -0.5,
    ];
    let b = [2.0_f32, -1.0, 0.5, 3.0, 4.0, 1.5, -2.0, 0.25];
    let memory = machine.memory();
    for i in 0..3 {
        for j in 0..2 {
            let sum =
                (0..4).fold(0.0, |sum, k| sum + a[4 * i + k] * b[2 * k + j]);
            let at = 640 + 4 * (2 * i + j);
            let held =
                f32::from_le_bytes(memory[at..at + 4].try_into().unwrap());
            assert_eq!(held.to_bits(), sum.to_bits(), "{i} and {j}");
        }
    }
    let dot = (0..8).fold(0.5_f32, |sum, k| {
        sum + self::narrowed(self::X[k]) * self::narrowed(self::Y[k])
    });
    assert_eq!(values[0], self::f32(dot));
}

#[test]
fn test_machine_softmax() {
    let [from, to, count] = [0, 1, 2].map(|k| self::at(k, Type::I32));
    let [x, e] = [3, 4].map(|k| self::at(k, Type::F64));
    let inputs = [1.0_f64, -2.0, 0.5, 3.25];
    let body = vec![
        self::constant(from, Value::I32(0)),
        self::constant(to, Value::I32(64)),
        self::constant(count, Value::I32(4)),
        Instruction::Softmax {
            element: Type::F64,
            to,
            from,
            count,
        },
        self::constant(x, self::f64(1.5)),
        Instruction::Exp { to: e, from: x },
        Instruction::Return(vec![e]),
    ];
    let mut program =
        self::program(vec![self::record(Vec::new(), vec![Type::F64], body)]);
    program.data = vec![Data {
        at: 0,
        bytes: inputs.iter().flat_map(|x| x.to_le_bytes()).collect(),
    }];
    let (values, mut machine) = self::run(&program, &[]).unwrap();
    let Value::F64(bits) = values[0] else {
        panic!("{values:?}")
    };
    assert!((f64::from_bits(bits) - 1.5_f64.exp()).abs() < 1e-12);
    let peak = inputs.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let total: f64 = inputs.iter().map(|x| (x - peak).exp()).sum();
    let memory = machine.memory();
    for (k, x) in inputs.iter().enumerate() {
        let at = 64 + 8 * k;
        let held = f64::from_le_bytes(memory[at..at + 8].try_into().unwrap());
        assert!((held - (x - peak).exp() / total).abs() < 1e-12, "{k}");
    }
}

#[test]
fn test_machine_regions() {
    // A region past the end of linear memory traps, and a region of zero
    // elements reaches zero bytes.
    let [to, value, length] = [0, 1, 2].map(|k| self::at(k, Type::I32));
    for (start, count, stop) in [(65_000, 1000, true), (70_000, 0, false)] {
        let body = vec![
            self::constant(to, Value::I32(start)),
            self::constant(value, Value::I32(0xab)),
            self::constant(length, Value::I32(count)),
            Instruction::MemoryFill { to, value, length },
            Instruction::Map {
                op: Unary::Abs,
                element: Type::F32,
                to,
                from: to,
                count: length,
            },
            Instruction::Return(Vec::new()),
        ];
        let answer = self::answers(&[], Vec::new(), body);
        assert_eq!(answer.is_err(), stop, "{start}");
        if stop {
            assert_eq!(*answer.unwrap_err().kind(), ErrorKind::Interrupted);
        }
    }
}

#[test]
fn test_machine_bounds() {
    // The bounds plugin guards every access, so a load past the end traps
    // and a load inside memory reads.
    let [address, to] = [0, 1].map(|k| self::at(k, Type::I32));
    let body = vec![
        Instruction::Load {
            to,
            access: self::access(address, 4, Bytes::Four, false),
            signed: false,
        },
        Instruction::Return(vec![to]),
    ];
    let mut program =
        self::program(vec![self::record(vec![address], vec![Type::I32], body)]);
    program.data = vec![Data {
        at: 8,
        bytes: vec![1, 2, 3, 4],
    }];
    let plugin = BoundsPlugin;
    let mut machine = HostMachine::default();
    let offers = [machine.capabilities()];
    plugin.transform(&mut program, &offers).unwrap();
    self::compile(&program, &plugin, &mut machine).unwrap();
    let mut results = [Value::I32(0)];
    machine.enter(0, &[Value::I32(4)], &mut results).unwrap();
    assert_eq!(results, [Value::I32(0x0403_0201)]);
    let stop = machine.enter(0, &[Value::I32(65_533)], &mut results);
    assert_eq!(*stop.unwrap_err().kind(), ErrorKind::Interrupted);
}

#[test]
fn test_machine_fuel() {
    // The fuel plugin stops an endless loop, and a short loop runs.
    let [n, one, done] = [0, 1, 2].map(|k| self::at(k, Type::I32));
    let body = vec![
        self::constant(one, Value::I32(1)),
        Instruction::Label(Label(0)),
        Instruction::Unary {
            op: Unary::Eqz,
            to: done,
            from: n,
        },
        Instruction::Branch {
            condition: done,
            to: Label(1),
        },
        self::binary(Binary::Sub, n, n, one),
        Instruction::Jump(Label(0)),
        Instruction::Label(Label(1)),
        Instruction::Return(vec![n]),
    ];
    let plugin = FuelPlugin::from(Some(1000));
    for (count, stop) in [(10, false), (u32::MAX, true)] {
        let mut program = self::program(vec![self::record(
            vec![n],
            vec![Type::I32],
            body.clone(),
        )]);
        let mut machine = HostMachine::default();
        plugin
            .transform(&mut program, &[machine.capabilities()])
            .unwrap();
        self::compile(&program, &plugin, &mut machine).unwrap();
        let mut results = [Value::I32(9)];
        let answer = machine.enter(0, &[Value::I32(count)], &mut results);
        if stop {
            assert_eq!(*answer.unwrap_err().kind(), ErrorKind::Interrupted);
        } else {
            answer.unwrap();
            assert_eq!(results, [Value::I32(0)]);
        }
    }
}

#[test]
fn test_machine_fresh_names() {
    let narrow = |index| self::at(index, Type::I32);
    let program = self::program(vec![
        self::record(vec![narrow(9)], Vec::new(), Vec::new()),
        self::record(
            Vec::new(),
            Vec::new(),
            vec![
                Instruction::Label(Label(4)),
                self::binary(Binary::Add, narrow(12), narrow(1), narrow(2)),
                Instruction::Switch {
                    index: narrow(0),
                    targets: vec![Label(7)],
                    default: Label(2),
                },
            ],
        ),
    ]);
    let mut machine = HostMachine::default();
    for (record, index, label) in [(0, 10, 0), (1, 13, 8)] {
        machine.open(&program, record).unwrap();
        let ty = Type::F64;
        assert_eq!(machine.register(ty), Register { index, ty });
        assert_eq!(machine.label(), Label(label));
        assert_eq!(machine.label(), Label(label + 1));
        for label in [label, label + 1] {
            machine.emit(&Instruction::Label(Label(label))).unwrap();
        }
        for label in [2, 4, 7] {
            machine.emit(&Instruction::Label(Label(label))).unwrap();
        }
        machine.emit(&Instruction::Return(Vec::new())).unwrap();
        assert!(machine.close().unwrap() > 0);
    }
}

#[test]
fn test_machine_open_close() {
    let program = self::program(vec![self::record(
        Vec::new(),
        Vec::new(),
        vec![Instruction::Jump(Label(3))],
    )]);
    let mut machine = HostMachine::default();
    let stop = machine.close().unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
    let stop = machine.open(&program, 1).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
    // A transfer to a label outside the record stops the close.
    machine.open(&program, 0).unwrap();
    machine.emit(&Instruction::Jump(Label(3))).unwrap();
    let stop = machine.close().unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidData);
    let stop = machine.close().unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
    // A record ahead of its close lies outside the environment.
    let stop = machine.enter(0, &[], &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Unsupported);
    machine.open(&program, 0).unwrap();
    machine.emit(&Instruction::Label(Label(3))).unwrap();
    machine.emit(&Instruction::Return(Vec::new())).unwrap();
    assert!(machine.close().unwrap() > 0);
    machine.enter(0, &[], &mut []).unwrap();
}

#[test]
fn test_machine_types() {
    // Each operation outside the type of its operands stops the emission.
    let [narrow, single] = [self::at(0, Type::I32), self::at(1, Type::F32)];
    let rows = [
        Instruction::Unary {
            op: Unary::Sqrt,
            to: narrow,
            from: narrow,
        },
        Instruction::Unary {
            op: Unary::Clz,
            to: single,
            from: single,
        },
        self::binary(Binary::Div, narrow, narrow, narrow),
        self::binary(Binary::Shl, single, single, single),
        Instruction::Compare {
            op: Compare::Lt,
            to: narrow,
            a: narrow,
            b: narrow,
        },
        Instruction::Compare {
            op: Compare::LtS,
            to: narrow,
            a: single,
            b: single,
        },
        Instruction::Convert {
            op: Convert::Wrap,
            to: narrow,
            from: single,
        },
        Instruction::Exp {
            to: narrow,
            from: narrow,
        },
        Instruction::Map {
            op: Unary::Clz,
            element: Type::F32,
            to: narrow,
            from: narrow,
            count: narrow,
        },
        Instruction::Softmax {
            element: Type::I32,
            to: narrow,
            from: narrow,
            count: narrow,
        },
    ];
    let program =
        self::program(vec![self::record(Vec::new(), Vec::new(), Vec::new())]);
    for row in rows {
        let mut machine = HostMachine::default();
        machine.open(&program, 0).unwrap();
        let stop = machine.emit(&row).unwrap_err();
        assert_eq!(*stop.kind(), ErrorKind::InvalidData, "{row:?}");
    }
}

#[test]
fn test_machine_environment() {
    let program = Program {
        globals: vec![Value::F32(0x3f80_0000)],
        data: vec![Data {
            at: 65_534,
            bytes: vec![1, 2],
        }],
        ..self::program(vec![self::record(Vec::new(), Vec::new(), Vec::new())])
    };
    let mut machine = HostMachine::try_from(&program).unwrap();
    let memory = machine.memory();
    assert_eq!(memory.len(), 65_536);
    assert_eq!(memory[65_534..], [1, 2]);
    assert_eq!(machine.globals(), [Value::F32(0x3f80_0000)]);
    assert_eq!(machine.grow(1), Some(1));
    assert_eq!(machine.memory().len(), 2 * 65_536);
    assert_eq!(machine.grow(1 << 50), None);
    let stop = machine.enter(0, &[], &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Unsupported);
    let stop = machine.host(0, &[], &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Unsupported);
    let mut machine = HostMachine::default();
    assert!(machine.memory().is_empty());
    assert!(machine.globals().is_empty());
    let outside = Program {
        data: vec![Data {
            at: 65_535,
            bytes: vec![1, 2],
        }],
        ..program
    };
    let stop = HostMachine::try_from(&outside).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
}

/// The 32-bit floats of the array `x` of the engine program.
const X: [f64; 8] = [1.5, -2.25, 4.0, 9.0, 0.5, 100.0, -0.0, 3.0];

/// The 32-bit floats of the array `y` of the engine program.
const Y: [f64; 8] = [2.0, 0.5, -1.0, 3.0, 8.0, -0.25, 1.0, 7.5];

/// Answers a program that runs every complex instruction over its data and
/// returns the registers they fold into.
fn engines() -> Program {
    let k = |index| self::at(index, Type::I32);
    let mut next = 0;
    let mut body = Vec::new();
    let mut place = |value: u32, body: &mut Vec<Instruction>| {
        let register = k(next);
        next += 1;
        body.push(self::constant(register, Value::I32(value)));
        register
    };
    let mut rows = Vec::new();
    let map = |op, element, to, from, count| Instruction::Map {
        op,
        element,
        to,
        from,
        count,
    };
    let zip = |op, element, to, a, b, count| Instruction::Zip {
        op,
        element,
        to,
        a,
        b,
        count,
    };
    let [x, y, p, q, u, v, w] =
        [0, 64, 128, 160, 192, 224, 256].map(|at| place(at, &mut body));
    let [four, eight, zero] = [4, 8, 0].map(|n| place(n, &mut body));
    let out = [
        1024, 1088, 1120, 1152, 1184, 1216, 1248, 1280, 1312, 1344, 1376, 1408,
    ]
    .map(|at| place(at, &mut body));
    rows.extend([
        map(Unary::Abs, Type::F32, out[0], x, eight),
        map(Unary::Sqrt, Type::F32, out[0], out[0], eight),
        map(Unary::Nearest, Type::F32, out[1], y, eight),
        map(Unary::Clz, Type::I32, out[2], p, eight),
        map(Unary::Extend8S, Type::I32, out[3], p, eight),
        zip(Binary::Add, Type::F32, out[4], x, y, eight),
        zip(Binary::Mul, Type::F32, out[5], x, y, eight),
        zip(Binary::Min, Type::F32, out[6], x, y, eight),
        zip(Binary::Div, Type::F32, out[7], x, y, eight),
        zip(Binary::DivS, Type::I32, out[8], p, q, eight),
        zip(Binary::RemS, Type::I32, out[9], p, q, eight),
        zip(Binary::Shl, Type::I32, out[10], p, q, eight),
        zip(Binary::Copysign, Type::F64, out[11], u, v, four),
    ]);
    let [dot, peak] = [0, 1].map(|index| self::at(100 + index, Type::F32));
    let [sum, wide] = [0, 1].map(|index| self::at(102 + index, Type::I64));
    let [product, integers] =
        [0, 1].map(|index| self::at(104 + index, Type::I32));
    let [double, alpha] = [0, 1].map(|index| self::at(106 + index, Type::F64));
    let three = self::at(108, Type::I32);
    rows.extend([
        self::constant(dot, self::f32(0.5)),
        Instruction::Dot {
            to: dot,
            a: x,
            b: y,
            count: eight,
        },
        self::constant(peak, self::f32(f32::NEG_INFINITY)),
        Instruction::Reduce {
            op: Binary::Max,
            to: peak,
            from: x,
            count: eight,
        },
        self::constant(sum, Value::I64(0)),
        Instruction::Reduce {
            op: Binary::Add,
            to: sum,
            from: w,
            count: four,
        },
        self::constant(product, Value::I32(1)),
        Instruction::Reduce {
            op: Binary::Mul,
            to: product,
            from: p,
            count: eight,
        },
        self::constant(integers, Value::I32(0)),
        Instruction::Dot {
            to: integers,
            a: p,
            b: q,
            count: eight,
        },
        self::constant(double, self::f64(0.0)),
        Instruction::Dot {
            to: double,
            a: u,
            b: v,
            count: four,
        },
        self::constant(alpha, self::f64(2.0)),
        Instruction::Axpy {
            alpha,
            x: u,
            y: v,
            count: four,
        },
        self::constant(three, Value::I32(3)),
        Instruction::Axpy {
            alpha: three,
            x: p,
            y: q,
            count: eight,
        },
        self::constant(wide, Value::I64(0)),
    ]);
    let [two, matrices] = [2, 512].map(|n| place(n, &mut body));
    let [b, c, d, e, f, g, h] =
        [576, 640, 768, 816, 864, 1600, 70_000].map(|at| place(at, &mut body));
    let [length, sixteen, fill] = [3, 16, 0xab].map(|n| place(n, &mut body));
    let [ahead, behind] = [8, 72].map(|at| place(at, &mut body));
    let matrix = |address, stride| Matrix { address, stride };
    rows.extend([
        Instruction::Gemm(Gemm {
            element: Type::F32,
            rows: length,
            columns: two,
            depth: four,
            a: matrix(matrices, four),
            b: matrix(b, two),
            c: matrix(c, two),
        }),
        Instruction::Gemm(Gemm {
            element: Type::I64,
            rows: two,
            columns: two,
            depth: length,
            a: matrix(d, length),
            b: matrix(e, two),
            c: matrix(f, two),
        }),
        Instruction::Gemm(Gemm {
            element: Type::F32,
            rows: two,
            columns: two,
            depth: zero,
            a: matrix(h, two),
            b: matrix(h, two),
            c: matrix(g, two),
        }),
        map(Unary::Abs, Type::F32, h, h, zero),
        Instruction::MemoryCopy {
            to: ahead,
            from: x,
            length: sixteen,
        },
        Instruction::MemoryCopy {
            to: y,
            from: behind,
            length: sixteen,
        },
        Instruction::MemoryCopy {
            to: p,
            from: q,
            length: sixteen,
        },
        Instruction::MemoryFill {
            to: g,
            value: fill,
            length: sixteen,
        },
        Instruction::Return(vec![dot, peak, sum, product, integers, double]),
    ]);
    body.extend(rows);
    let results = vec![
        Type::F32,
        Type::F32,
        Type::I64,
        Type::I32,
        Type::I32,
        Type::F64,
    ];
    let floats = |values: &[f64]| -> Vec<u8> {
        values
            .iter()
            .flat_map(|&x| self::narrowed(x).to_le_bytes())
            .collect()
    };
    let words = |values: &[i32]| -> Vec<u8> {
        values.iter().flat_map(|x| x.to_le_bytes()).collect()
    };
    let doubles = |values: &[f64]| -> Vec<u8> {
        values.iter().flat_map(|x| x.to_le_bytes()).collect()
    };
    let longs = |values: &[i64]| -> Vec<u8> {
        values.iter().flat_map(|x| x.to_le_bytes()).collect()
    };
    let left = [
        1.5, -2.0, 0.25, 4.0, 3.0, 0.5, -1.0, 2.0, 8.0, 1.0, 0.0, -0.5,
    ];
    let right = [2.0, -1.0, 0.5, 3.0, 4.0, 1.5, -2.0, 0.25];
    let data = [
        (0, floats(&X)),
        (64, floats(&Y)),
        (128, words(&[7, -3, 100, i32::MIN, 12, -1, 5, 9])),
        (160, words(&[2, 5, -7, 3, 4, 1, -2, 3])),
        (192, doubles(&[1.0, 2.5, -3.0, 0.125])),
        (224, doubles(&[4.0, -1.5, 2.0, -8.0])),
        (256, longs(&[1, -2, 3, 1 << 40])),
        (512, floats(&left)),
        (576, floats(&right)),
        (768, longs(&[1, 2, 3, -4, 5, 6])),
        (816, longs(&[7, 8, -9, 10, 11, i64::MAX])),
    ];
    let data = data.into_iter().map(|(at, bytes)| Data { at, bytes });
    Program {
        data: data.collect(),
        ..self::program(vec![self::record(Vec::new(), results, body)])
    }
}

/// Answers the values each operation of `ops` writes over the two
/// parameters `arguments`, in order.
fn binaries(
    ty: Type,
    ops: &[Binary],
    arguments: &[Value],
) -> Result<Vec<Value>> {
    let (a, b) = (self::at(0, ty), self::at(1, ty));
    let targets: Vec<_> =
        (2..).take(ops.len()).map(|k| self::at(k, ty)).collect();
    let body = ops
        .iter()
        .zip(&targets)
        .map(|(&op, &to)| self::binary(op, to, a, b))
        .chain(once(Instruction::Return(targets.clone())))
        .collect();
    self::answers(arguments, vec![ty; ops.len()], body)
}

/// Answers the values each operation of `ops` writes over the parameter
/// `argument`, in order.
fn unaries(ty: Type, ops: &[Unary], argument: Value) -> Result<Vec<Value>> {
    let from = self::at(0, ty);
    let targets: Vec<_> =
        (1..).take(ops.len()).map(|k| self::at(k, ty)).collect();
    let body = ops
        .iter()
        .zip(&targets)
        .map(|(&op, &to)| Instruction::Unary { op, to, from })
        .chain(once(Instruction::Return(targets.clone())))
        .collect();
    self::answers(&[argument], vec![ty; ops.len()], body)
}

/// Answers the values each comparison of `ops` writes over the two
/// parameters `arguments`, in order.
fn compares(
    ty: Type,
    ops: &[Compare],
    arguments: &[Value],
) -> Result<Vec<Value>> {
    let (a, b) = (self::at(0, ty), self::at(1, ty));
    let targets: Vec<_> = (2..)
        .take(ops.len())
        .map(|k| self::at(k, Type::I32))
        .collect();
    let body = ops
        .iter()
        .zip(&targets)
        .map(|(&op, &to)| Instruction::Compare { op, to, a, b })
        .chain(once(Instruction::Return(targets.clone())))
        .collect();
    self::answers(arguments, vec![Type::I32; ops.len()], body)
}

/// Answers the values the record of `body` returns when entered on
/// `arguments`, which its parameters from register 0 on hold.
fn answers(
    arguments: &[Value],
    results: Vec<Type>,
    body: Vec<Instruction>,
) -> Result<Vec<Value>> {
    let parameters = (0..)
        .zip(arguments)
        .map(|(index, value)| self::at(index, value.ty()))
        .collect();
    let program = self::program(vec![self::record(parameters, results, body)]);
    self::run(&program, arguments).map(|(values, _)| values)
}

/// Compiles every record of `program` ahead of time on a fresh host machine,
/// enters the entry on `arguments`, and answers its values and the machine.
fn run(
    program: &Program,
    arguments: &[Value],
) -> Result<(Vec<Value>, HostMachine)> {
    let mut machine = HostMachine::default();
    self::compile(program, &(), &mut machine)?;
    let entry = program.entry.unwrap_or_default();
    let count = program.records[usize::try_from(entry).unwrap()]
        .results
        .len();
    let mut values = vec![Value::I32(0); count];
    machine.enter(entry, arguments, &mut values)?;
    Ok((values, machine))
}

/// Compiles every record of `program` ahead of time on `machine` under
/// `guard`.
fn compile(
    program: &Program,
    guard: &dyn Guard,
    machine: &mut HostMachine,
) -> Result<()> {
    let mut machines: [&mut dyn Machine; 1] = [machine];
    let compile = Compile {
        program,
        guard,
        placement: &(),
        machines: &mut machines,
    };
    AotBackend.compile(compile).map(|_| ())
}

/// Asserts that each value holds the bits of its expected value, or NaN
/// where the expected value is NaN.
fn alike(values: &[Value], expected: &[Value]) {
    assert_eq!(values.len(), expected.len());
    for (value, expected) in values.iter().zip(expected) {
        let nan = match *expected {
            Value::F32(bits) => f32::from_bits(bits).is_nan(),
            Value::F64(bits) => f64::from_bits(bits).is_nan(),
            _ => false,
        };
        let held = match *value {
            Value::F32(bits) => f32::from_bits(bits).is_nan(),
            Value::F64(bits) => f64::from_bits(bits).is_nan(),
            _ => false,
        };
        if nan {
            assert!(held, "{value:?} for {expected:?}");
        } else {
            assert_eq!(value, expected);
        }
    }
}

/// Answers the access of `bytes` at `address` plus `offset`.
fn access(
    address: Register,
    offset: u64,
    bytes: Bytes,
    atomic: bool,
) -> Access {
    Access {
        address,
        offset,
        bytes,
        atomic,
    }
}

/// Answers the register of `index` and `ty`.
fn at(index: u32, ty: Type) -> Register {
    Register { index, ty }
}

/// Answers `Binary` of `op`.
fn binary(op: Binary, to: Register, a: Register, b: Register) -> Instruction {
    Instruction::Binary { op, to, a, b }
}

/// Answers `Const` of `value` into `to`.
fn constant(to: Register, value: Value) -> Instruction {
    Instruction::Const { to, value }
}

/// Answers the 32-bit float value of `x`.
fn f32(x: f32) -> Value {
    Value::F32(x.to_bits())
}

/// Answers the 64-bit float value of `x`.
fn f64(x: f64) -> Value {
    Value::F64(x.to_bits())
}

/// Answers the low 32 bits of `number`.
fn low(number: u64) -> u32 {
    u32::try_from(number & u64::from(u32::MAX)).unwrap()
}

/// Answers `x` rounded to 32 bits.
#[expect(clippy::as_conversions, reason = "`as` rounds to the nearest float")]
fn narrowed(x: f64) -> f32 {
    x as f32
}

/// Answers a program of one page whose entry is record 0.
fn program(records: Vec<Record>) -> Program {
    Program {
        entry: Some(0),
        records,
        pages: 1,
        ..Program::default()
    }
}

/// Answers a record over `parameters` returning values of `results`.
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
