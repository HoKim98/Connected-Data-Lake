#![feature(float_minimum_maximum)]

use ::std::iter::once;

use ::polytime_backend_aot::AotBackend;
use ::polytime_backend_jit::JitBackend;
use ::polytime_core::{
    Result,
    backend::{Backend, Compile},
    consts::PAGE,
    frontend::Frontend,
    ir::{
        Access, Architecture, Atomic, Attributes, Binary, Bytes, Compare,
        Convert, Data, Extension, Families, Import, Instruction, Label,
        Program, Record, Register, Type, Unary, Value,
    },
    machine::{Capabilities, Emitter, Environment, Machine},
    plugin::{Guard, Plugin},
};
use ::polytime_frontend_llvm::LlvmFrontend;
use ::polytime_machine_host::HostMachine;
use ::polytime_plugin_bounds::BoundsPlugin;
use ::polytime_plugin_fuel::FuelPlugin;
use ::wasm_direct_core::error::ErrorKind;

/// An operation on two values and its spelling in Rust over `T`.
type Spelled<T> = (Binary, fn(T, T) -> T);

/// A comparison and its spelling in Rust over two values of `T`.
type Ordered<T> = (Compare, fn(T, T) -> bool);

#[test]
fn test_machine_capabilities() {
    let unspelled = Families::TABLE | Families::SEGMENT | Families::WAIT;
    let capabilities = Capabilities {
        spells: Families::all().difference(unspelled),
        accelerates: Families::MEMORY,
        demands: Attributes::empty(),
        architecture: Architecture::Host,
        extensions: &["math", "cipher", "vector", "memory"],
    };
    assert_eq!(HostMachine::default().capabilities(), capabilities);
}

#[test]
fn test_machine_integer_binary() {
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
    let narrow: [Ordered<u32>; 10] = [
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
    let float: [Ordered<f64>; 6] = [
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
    // Frames past the stack of the calling thread run on the stack of the
    // machine: 21 frames of 80001 registers, 13.4 MB.
    let mut deep = program.clone();
    deep.records[1]
        .body
        .insert(0, self::constant(wide, Value::I64(0)));
    let (values, _) =
        self::run(&deep, &[Value::I64(20), Value::I64(1)]).unwrap();
    assert_eq!(values, [Value::I64(expected); 2]);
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
fn test_machine_extensions() {
    // The machine accelerates the fused product and sum and the scale of the
    // math set, the rounds of AES of the cipher set and the vector set with
    // the functions of each set as the host processor runs them, and every
    // other extension function, the operator set, the rest of the math set,
    // the ChaCha rounds and the CRC-32 of the cipher set, the matrix set and
    // the slice functions of the vector set among them, runs its fallback
    // body.
    let machine = HostMachine::default();
    for (namespace, name, accelerated) in [
        ("math", "exp_f32_exact", false),
        ("math", "fma_f64", true),
        ("tensor", "gemm_f64_exact", false),
        ("matrix", "axpy_f32", false),
        ("matrix", "dot_f32_exact", false),
        ("matrix", "sum_f32_exact", false),
        ("matrix", "sum_i32", false),
        ("matrix", "sum_i64", false),
        ("cipher", "aes_encrypt_round", true),
        ("cipher", "chacha_double_round", false),
        ("cipher", "crc32", false),
        ("vector", "i8x16_add", true),
        ("vector", "map_f32", false),
        ("vector", "map_f64", false),
        ("vector", "zip_f32", false),
        ("vector", "zip_f64", false),
        ("vector", "reduce_f32", false),
        ("vector", "reduce_f64", false),
        ("vector", "gather_u32", false),
        ("vector", "gather_sum_u32", false),
        ("operator", "fma_f32", false),
        ("math", "log_f32", false),
    ] {
        let extension = self::identity(namespace, name);
        assert_eq!(machine.accelerates(&extension), accelerated, "{name}");
    }
    let state: [u8; 16] = ::std::array::from_fn(|k| u8::try_from(k).unwrap());
    let key = [0x2b; 16];
    let round = <::polyasm_plugin_cipher::Block as ::polyasm_plugin_cipher::Aes>::encrypt_round(state, key);
    let data = vec![Data {
        at: 64,
        bytes: [state, key].concat(),
    }];
    let arguments = [128, 64, 80].map(Value::I32);
    let (_, memory) =
        self::laid("cipher.aes_encrypt_round", &arguments, Vec::new(), data)
            .unwrap();
    assert_eq!(memory[128..144], round);
    // The fallback body runs where the machine leaves the set to it.
    let to = self::at(0, Type::I32);
    let body = vec![
        self::constant(to, Value::I32(7)),
        Instruction::Return(vec![to]),
    ];
    let mut record = self::record(Vec::new(), vec![Type::I32], body);
    record.extension = Some(self::identity("math", "log_f32"));
    let program = self::program(vec![record]);
    let (values, _) = self::run(&program, &[]).unwrap();
    assert_eq!(values, [Value::I32(7)]);
}

#[test]
fn test_machine_memory_set() {
    // The machine accelerates the fetch of the memory set, and the copies,
    // the fill, the comparison and the searches run their fallbacks.
    let machine = HostMachine::default();
    let names = [
        ("fetch", true),
        ("copy", false),
        ("fill", false),
        ("compare", false),
        ("find_substring", false),
        ("move", false),
    ];
    for (name, accelerated) in names {
        let extension = self::identity("memory", name);
        assert_eq!(machine.accelerates(&extension), accelerated, "{name}");
    }
    // A record of the set whose parameters depart from the shape of its
    // function, as the LTO of an image rewrites them, runs its body.
    let [a, b] = [0, 1].map(|k| self::at(k, Type::I32));
    let body = vec![Instruction::Return(vec![b])];
    let mut record = self::record(vec![a, b], vec![Type::I32], body);
    record.extension = Some(self::identity("memory", "compare"));
    let program = self::program(vec![record]);
    let (values, _) = self::run(&program, &[3, 4].map(Value::I32)).unwrap();
    assert_eq!(values, [Value::I32(4)]);
}

#[test]
fn test_machine_vectors() {
    // The machine accelerates the lane functions of the vector set: each lane
    // function writes its answer at the address of parameter 0 or returns it,
    // and a lane past the lanes of a vector traps.
    use ::polyasm_plugin_vector::{AnyTrue, Extract, Name, Shuffle, Zip};

    let (a, b): ([i8; 16], [i8; 16]) = (
        ::std::array::from_fn(|k| i8::try_from(k).unwrap().wrapping_mul(9)),
        ::std::array::from_fn(|k| i8::try_from(k).unwrap() - 120),
    );
    let bytes = |values: [i8; 16]| values.map(i8::cast_unsigned).to_vec();
    let data = vec![
        Data {
            at: 64,
            bytes: bytes(a),
        },
        Data {
            at: 80,
            bytes: bytes(b),
        },
    ];
    let arguments = [128, 64, 80].map(Value::I32);
    let (_, memory) =
        self::laid("vector.i8x16_add", &arguments, Vec::new(), data.clone())
            .unwrap();
    assert_eq!(
        memory[128..144],
        bytes(Zip::<{ Name::I8x16Add }>::zip(a, b))
    );
    let arguments = [64, 3].map(Value::I32);
    let (values, _) = self::laid(
        "vector.i32x4_extract_lane",
        &arguments,
        vec![Type::I32],
        data.clone(),
    )
    .unwrap();
    let lanes: [i32; 4] = ::std::array::from_fn(|k| {
        i32::from_le_bytes(bytes(a)[4 * k..4 * k + 4].try_into().unwrap())
    });
    let lane = Extract::<{ Name::I32x4ExtractLane }>::extract(lanes, 3)
        .cast_unsigned();
    assert_eq!(values, [Value::I32(lane)]);
    let arguments = [64, 4].map(Value::I32);
    let stop = self::laid(
        "vector.i32x4_extract_lane",
        &arguments,
        vec![Type::I32],
        data.clone(),
    );
    assert_eq!(*stop.unwrap_err().kind(), ErrorKind::Interrupted);
    let (values, _) = self::laid(
        "vector.v128_any_true",
        &[Value::I32(64)],
        vec![Type::I32],
        data.clone(),
    )
    .unwrap();
    let any = AnyTrue::<{ Name::V128AnyTrue }>::any_true([0, 1].map(|k| {
        u64::from_le_bytes(bytes(a)[8 * k..8 * k + 8].try_into().unwrap())
    }));
    assert_eq!(values, [Value::I32(u32::from(any))]);
    let mut shuffle = data.clone();
    shuffle.push(Data {
        at: 96,
        bytes: (0..16).map(|k| 31 - 2 * k).collect(),
    });
    let arguments = [128, 64, 80, 96].map(Value::I32);
    let (_, memory) = self::laid(
        "vector.i8x16_shuffle",
        &arguments,
        Vec::new(),
        shuffle.clone(),
    )
    .unwrap();
    let lanes = ::std::array::from_fn(|k| 31 - 2 * u8::try_from(k).unwrap());
    assert_eq!(
        memory[128..144],
        bytes(Shuffle::<{ Name::I8x16Shuffle }>::shuffle(a, b, lanes))
    );
    shuffle[2].bytes[5] = 32;
    let stop =
        self::laid("vector.i8x16_shuffle", &arguments, Vec::new(), shuffle);
    assert_eq!(*stop.unwrap_err().kind(), ErrorKind::Interrupted);
    // A record of the set that takes and answers the lanes of its vectors,
    // as the LLVM frontend reads vector code, runs its body.
    let [a, b] = [0, 1].map(|k| self::at(k, Type::I32));
    let body = vec![Instruction::Return(vec![b, a])];
    let mut record = self::record(vec![a, b], vec![Type::I32; 2], body);
    record.extension = Some(self::identity("vector", "i32x4_add"));
    let program = self::program(vec![record]);
    let (values, _) = self::run(&program, &[3, 4].map(Value::I32)).unwrap();
    assert_eq!(values, [Value::I32(4), Value::I32(3)]);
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
    // A record closed again runs its newest code.
    machine.open(&program, 0).unwrap();
    machine.emit(&Instruction::Trap).unwrap();
    assert!(machine.close().unwrap() > 0);
    let stop = machine.enter(0, &[], &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Interrupted);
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
    let base = memory.as_ptr();
    assert_eq!(memory.len(), 65_536);
    assert_eq!(memory[65_534..], [1, 2]);
    assert_eq!(machine.globals(), [Value::F32(0x3f80_0000)]);
    // Linear memory grows in place inside the 65536 pages it reserves.
    assert_eq!(machine.grow(1), Some(1));
    assert_eq!(machine.memory().len(), 2 * 65_536);
    assert_eq!(machine.memory().as_ptr(), base);
    assert_eq!(machine.grow(65_535), None);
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

#[test]
fn test_machine_places() {
    // Twenty values live across a loop and past it, more than the machine
    // registers hold, and each keeps its value in the place it takes.
    let held: Vec<_> = (0..20).map(|k| self::at(k, Type::I64)).collect();
    let [count, sum, one] = [20, 21, 22].map(|k| self::at(k, Type::I64));
    let done = self::at(23, Type::I32);
    let adds = held
        .iter()
        .map(|&each| self::binary(Binary::Add, sum, sum, each));
    let mut body = vec![
        self::constant(sum, Value::I64(0)),
        self::constant(one, Value::I64(1)),
        Instruction::Label(Label(0)),
        Instruction::Unary {
            op: Unary::Eqz,
            to: done,
            from: count,
        },
        Instruction::Branch {
            condition: done,
            to: Label(1),
        },
    ];
    body.extend(adds.clone());
    body.extend([
        self::binary(Binary::Sub, count, count, one),
        Instruction::Jump(Label(0)),
        Instruction::Label(Label(1)),
    ]);
    body.extend(adds);
    body.push(Instruction::Return(vec![sum]));
    let mut arguments: Vec<_> = (1..=20).map(Value::I64).collect();
    arguments.push(Value::I64(3));
    let values = self::answers(&arguments, vec![Type::I64], body);
    assert_eq!(values.unwrap(), [Value::I64(210 * 4)]);
    // An integer and a float live across a call whose callee writes the
    // registers every call clobbers.
    let [x, answer, total] = [0, 2, 3].map(|k| self::at(k, Type::I64));
    let [y, z] = [1, 4].map(|k| self::at(k, Type::F64));
    let caller = vec![
        Instruction::Call {
            record: 1,
            arguments: Vec::new(),
            results: vec![answer],
        },
        self::binary(Binary::Add, total, x, answer),
        Instruction::Return(vec![total, y]),
    ];
    let callee = vec![
        self::constant(z, self::f64(2.5)),
        self::binary(Binary::Add, z, z, z),
        self::constant(answer, Value::I64(7)),
        Instruction::Return(vec![answer]),
    ];
    let program = self::program(vec![
        self::record(vec![x, y], vec![Type::I64, Type::F64], caller),
        self::record(Vec::new(), vec![Type::I64], callee),
    ]);
    let arguments = [Value::I64(35), self::f64(1.5)];
    let (values, _) = self::run(&program, &arguments).unwrap();
    assert_eq!(values, [Value::I64(42), self::f64(1.5)]);
    // A register a path reads ahead of every write holds zero.
    let [condition, read] = [self::at(0, Type::I32), self::at(1, Type::I64)];
    let body = vec![
        Instruction::Branch {
            condition,
            to: Label(0),
        },
        self::constant(read, Value::I64(5)),
        Instruction::Label(Label(0)),
        Instruction::Return(vec![read]),
    ];
    for (taken, value) in [(1, 0), (0, 5)] {
        let arguments = [Value::I32(taken)];
        let values = self::answers(&arguments, vec![Type::I64], body.clone());
        assert_eq!(values.unwrap(), [Value::I64(value)]);
    }
    // A selection of two comparisons that one branch to a trap reads, a
    // comparison its branch reads alone and a branch past a jump, and the
    // bytes of linear memory through `MemorySize`.
    let [a, b, bound, pages, page, bytes] =
        [0, 1, 2, 3, 4, 5].map(|k| self::at(k, Type::I64));
    let [low, high, flag, equal, picked] =
        [6, 7, 8, 9, 10].map(|k| self::at(k, Type::I32));
    let compare = |op, to, a, b| Instruction::Compare { op, to, a, b };
    let body = vec![
        Instruction::Jump(Label(1)),
        Instruction::Label(Label(0)),
        Instruction::Trap,
        Instruction::Label(Label(1)),
        self::constant(bound, Value::I64(10)),
        compare(Compare::LtU, low, a, bound),
        compare(Compare::LtU, high, b, bound),
        self::constant(flag, Value::I32(1)),
        Instruction::Select {
            to: picked,
            condition: low,
            then: flag,
            otherwise: high,
        },
        Instruction::Branch {
            condition: picked,
            to: Label(0),
        },
        Instruction::MemorySize { to: pages },
        self::constant(page, Value::I64(16)),
        self::binary(Binary::Shl, bytes, pages, page),
        compare(Compare::Eq, equal, a, b),
        Instruction::Branch {
            condition: equal,
            to: Label(2),
        },
        Instruction::Jump(Label(3)),
        Instruction::Label(Label(2)),
        Instruction::Return(vec![bytes]),
        Instruction::Label(Label(3)),
        Instruction::Return(vec![a]),
    ];
    for (pair, value) in [((20, 20), Some(65_536)), ((20, 30), Some(20))] {
        let arguments = [pair.0, pair.1].map(Value::I64);
        let values = self::answers(&arguments, vec![Type::I64], body.clone());
        assert_eq!(values.ok(), value.map(|each| vec![Value::I64(each)]));
    }
    for pair in [(3, 20), (20, 3)] {
        let arguments = [pair.0, pair.1].map(Value::I64);
        let stop = self::answers(&arguments, vec![Type::I64], body.clone());
        assert_eq!(*stop.unwrap_err().kind(), ErrorKind::Interrupted);
    }
    // The guard of a region of four bytes at a widened 32-bit address.
    let narrow = self::at(0, Type::I32);
    let [address, room, four] = [1, 2, 3].map(|k| self::at(k, Type::I64));
    let mut body = body[..4].to_vec();
    body.extend([
        Instruction::Convert {
            op: Convert::ExtendU,
            to: address,
            from: narrow,
        },
        Instruction::MemorySize { to: pages },
        self::constant(page, Value::I64(16)),
        self::binary(Binary::Shl, bytes, pages, page),
        compare(Compare::LtU, low, bytes, address),
        self::binary(Binary::Sub, room, bytes, address),
        self::constant(four, Value::I64(4)),
        compare(Compare::LtU, high, room, four),
        self::constant(flag, Value::I32(1)),
        Instruction::Select {
            to: picked,
            condition: low,
            then: flag,
            otherwise: high,
        },
        Instruction::Branch {
            condition: picked,
            to: Label(0),
        },
        Instruction::Load {
            to: equal,
            access: self::access(address, 0, Bytes::Four, false),
            signed: false,
        },
        Instruction::Return(vec![equal]),
    ]);
    let arguments = [Value::I32(65_532)];
    let values = self::answers(&arguments, vec![Type::I32], body.clone());
    assert_eq!(values.unwrap(), [Value::I32(0)]);
    for at in [65_533, u32::MAX] {
        let arguments = [Value::I32(at)];
        let stop = self::answers(&arguments, vec![Type::I32], body.clone());
        assert_eq!(*stop.unwrap_err().kind(), ErrorKind::Interrupted);
    }
}

#[test]
fn test_machine_native() {
    // The native code the LLVM frontend writes, with zero records the machine
    // emits itself, sums the words a loop stores into linear memory, doubles
    // the sum through a call and again through the code table, keeps it in a
    // global, grows linear memory, runs an import, and runs again past the
    // trap of a division by zero; a record of one integer argument and one
    // integer result runs straight in its function `r<k>` over values and
    // over words, past its trap too, a record of four results answers the word
    // of its first over a word, and past the trap of a record it calls, which
    // unwinds both frames, and
    // past an endless recursion, which traps in the guard pages of the stack
    // twice.
    let r = |k| self::at(k, Type::I32);
    let (top, end) = (Label(0), Label(1));
    let access = self::access(r(7), 0, Bytes::Four, false);
    let entry = vec![
        self::constant(r(1), Value::I32(0)),
        self::constant(r(2), Value::I32(0)),
        self::constant(r(3), Value::I32(4)),
        self::constant(r(4), Value::I32(1024)),
        self::constant(r(9), Value::I32(1)),
        Instruction::Label(top),
        Instruction::Compare {
            op: Compare::GeU,
            to: r(5),
            a: r(1),
            b: r(0),
        },
        Instruction::Branch {
            condition: r(5),
            to: end,
        },
        self::binary(Binary::Mul, r(6), r(1), r(3)),
        self::binary(Binary::Add, r(7), r(6), r(4)),
        Instruction::Store { from: r(1), access },
        Instruction::Load {
            to: r(8),
            access,
            signed: false,
        },
        self::binary(Binary::Add, r(2), r(2), r(8)),
        self::binary(Binary::Add, r(1), r(1), r(9)),
        Instruction::Jump(top),
        Instruction::Label(end),
        Instruction::Call {
            record: 1,
            arguments: vec![r(2)],
            results: vec![r(10)],
        },
        self::constant(r(11), Value::I32(1)),
        Instruction::CallIndirect {
            callee: r(11),
            arguments: vec![r(10)],
            results: vec![r(12)],
        },
        Instruction::GlobalSet {
            global: 0,
            from: r(12),
        },
        Instruction::GlobalGet {
            to: r(13),
            global: 0,
        },
        Instruction::MemoryGrow {
            to: r(15),
            pages: r(9),
        },
        Instruction::MemorySize { to: r(16) },
        Instruction::Host {
            import: 0,
            arguments: vec![r(13)],
            results: vec![r(17)],
        },
        Instruction::Return(vec![r(13), r(15), r(16), r(17)]),
    ];
    let double = vec![
        self::binary(Binary::Add, r(1), r(0), r(0)),
        Instruction::Return(vec![r(1)]),
    ];
    let divide = vec![
        self::binary(Binary::DivU, r(2), r(0), r(1)),
        Instruction::Return(vec![r(2)]),
    ];
    let zero = vec![
        self::constant(r(1), Value::I32(0)),
        self::binary(Binary::DivU, r(2), r(0), r(1)),
        Instruction::Return(vec![r(2)]),
    ];
    let deep = vec![
        Instruction::Call {
            record: 3,
            arguments: vec![r(0)],
            results: vec![r(1)],
        },
        Instruction::Return(vec![r(1)]),
    ];
    let endless = vec![
        Instruction::Unary {
            op: Unary::Eqz,
            to: r(2),
            from: r(0),
        },
        Instruction::Branch {
            condition: r(2),
            to: end,
        },
        Instruction::Call {
            record: 5,
            arguments: vec![r(0)],
            results: vec![r(1)],
        },
        self::binary(Binary::Sub, r(1), r(1), r(0)),
        Instruction::Return(vec![r(1)]),
        Instruction::Label(end),
        Instruction::Return(vec![r(0)]),
    ];
    let program = Program {
        imports: vec![Import {
            name: "plus".into(),
            parameters: vec![Type::I32],
            results: vec![Type::I32],
        }],
        globals: vec![Value::I32(0)],
        ..self::program(vec![
            self::record(vec![r(0)], vec![Type::I32; 4], entry),
            self::record(vec![r(0)], vec![Type::I32], double),
            self::record(vec![r(0), r(1)], vec![Type::I32], divide),
            self::record(vec![r(0)], vec![Type::I32], zero),
            self::record(vec![r(0)], vec![Type::I32], deep),
            self::record(vec![r(0)], vec![Type::I32], endless),
        ])
    };
    let host =
        |_: &mut [u8], _: u32, arguments: &[Value], results: &mut [Value]| {
            let [Value::I32(x)] = *arguments else {
                panic!("{arguments:?} reach the host")
            };
            results[0] = Value::I32(x + 1);
            Ok(())
        };
    let mut machine = HostMachine::try_from((&program, host)).unwrap();
    let mut machines: [&mut dyn Machine; 1] = [&mut machine];
    let compile = Compile {
        program: &program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    };
    LlvmFrontend.target(&(), compile).unwrap();
    let expected = [180, 1, 2, 181].map(Value::I32);
    let mut values = [Value::I32(0); 4];
    machine.enter(0, &[Value::I32(10)], &mut values).unwrap();
    assert_eq!(values, expected);
    assert_eq!(machine.globals(), [Value::I32(180)]);
    // A machine over the native code of another runs on a fresh guest state.
    let mut fresh = HostMachine::try_from((&program, host, &machine)).unwrap();
    fresh.enter(0, &[Value::I32(10)], &mut values).unwrap();
    assert_eq!(values, expected);
    let mut quotient = [Value::I32(0)];
    let arguments = [Value::I32(7), Value::I32(0)];
    let stop = machine.enter(2, &arguments, &mut quotient).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Interrupted);
    machine
        .enter(2, &[Value::I32(7), Value::I32(2)], &mut quotient)
        .unwrap();
    assert_eq!(quotient, [Value::I32(3)]);
    machine.enter(0, &[Value::I32(3)], &mut values).unwrap();
    assert_eq!(values, [12, 2, 3, 13].map(Value::I32));
    let mut doubled = [Value::I32(0)];
    machine.enter(1, &[Value::I32(21)], &mut doubled).unwrap();
    assert_eq!(doubled, [Value::I32(42)]);
    assert_eq!(machine.enter_word(1, 21).unwrap(), 42);
    let stop = machine.enter_word(3, 7).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Interrupted);
    assert_eq!(machine.enter_word(0, 3).unwrap(), 12);
    let stop = machine
        .enter(3, &[Value::I32(7)], &mut doubled)
        .unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Interrupted);
    machine.enter(1, &[Value::I32(4)], &mut doubled).unwrap();
    assert_eq!(doubled, [Value::I32(8)]);
    let stop = machine
        .enter(4, &[Value::I32(7)], &mut doubled)
        .unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Interrupted);
    machine.enter(1, &[Value::I32(5)], &mut doubled).unwrap();
    assert_eq!(doubled, [Value::I32(10)]);
    for _ in 0..2 {
        let stop = machine
            .enter(5, &[Value::I32(8)], &mut doubled)
            .unwrap_err();
        assert_eq!(*stop.kind(), ErrorKind::Interrupted);
        machine.enter(1, &[Value::I32(6)], &mut doubled).unwrap();
        assert_eq!(doubled, [Value::I32(12)]);
    }
    let stop = machine.load(&program, &[b"\x7fELF".to_vec()]).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidData);
}

#[test]
#[expect(
    clippy::as_conversions,
    reason = "`as` truncates a float with saturation, as `TruncSatS` and \
              `TruncSatU` do"
)]
fn test_machine_native_conversions() {
    // The native code of the LLVM frontend truncates floats with saturation
    // as `as` does, spells the record of a function of the vector set over
    // the lanes of its vectors as one vector operation, and the binary32
    // fused product and sum and the binary32 scale by a power of two of the
    // math set rounded once.
    let (s, u) = (Convert::TruncSatS, Convert::TruncSatU);
    let shapes = [
        (Type::F32, Type::I32, s),
        (Type::F32, Type::I32, u),
        (Type::F64, Type::I64, s),
        (Type::F64, Type::I64, u),
        (Type::F64, Type::I32, s),
        (Type::F32, Type::I64, u),
    ];
    let mut records: Vec<_> = shapes
        .into_iter()
        .map(|(source, target, op)| {
            let (x, y) = (self::at(0, source), self::at(1, target));
            let convert = Instruction::Convert { op, to: y, from: x };
            let body = vec![convert, Instruction::Return(vec![y])];
            self::record(vec![x], vec![target], body)
        })
        .collect();
    let lanes: Vec<_> = (0..12).map(|k| self::at(k, Type::I32)).collect();
    let body = (0..4)
        .map(|k| {
            self::binary(Binary::Add, lanes[k + 8], lanes[k], lanes[k + 4])
        })
        .chain(once(Instruction::Return(lanes[8..].to_vec())))
        .collect();
    let mut add = self::record(lanes[..8].to_vec(), vec![Type::I32; 4], body);
    add.extension = Some(self::identity("vector", "i32x4_add"));
    records.push(add);
    let operands = [0, 1, 2].map(|it| self::at(it, Type::F32)).to_vec();
    let mut fma =
        self::record(operands, vec![Type::F32], vec![Instruction::Trap]);
    fma.extension = Some(self::identity("math", "fma_f32"));
    records.push(fma);
    let operands = vec![self::at(0, Type::F32), self::at(1, Type::I32)];
    let mut ldexp =
        self::record(operands, vec![Type::F32], vec![Instruction::Trap]);
    ldexp.extension = Some(self::identity("math", "ldexp_f32"));
    records.push(ldexp);
    let program = self::program(records);
    let host = |_: &mut [u8], _: u32, _: &[Value], _: &mut [Value]| Ok(());
    let mut machine = HostMachine::try_from((&program, host)).unwrap();
    let mut machines: [&mut dyn Machine; 1] = [&mut machine];
    let compile = Compile {
        program: &program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    };
    LlvmFrontend.target(&(), compile).unwrap();
    let inputs = [
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        3.7,
        -3.7,
        -0.5,
        -1.0,
        3e9,
        -3e9,
        2_147_483_520.0,
        -2_147_483_648.0,
        4.3e9,
        1e19,
        -1e19,
        9.2e18,
    ];
    for x in inputs {
        let y = x as f32;
        let answers = [
            (self::f32(y), Value::I32((y as i32).cast_unsigned())),
            (self::f32(y), Value::I32(y as u32)),
            (self::f64(x), Value::I64((x as i64).cast_unsigned())),
            (self::f64(x), Value::I64(x as u64)),
            (self::f64(x), Value::I32((x as i32).cast_unsigned())),
            (self::f32(y), Value::I64(y as u64)),
        ];
        for (k, (argument, answer)) in (0..).zip(answers) {
            let mut values = [Value::I32(0)];
            machine.enter(k, &[argument], &mut values).unwrap();
            assert_eq!(values, [answer], "{k} {x}");
        }
    }
    let arguments = [1, 2, 3, u32::MAX, 10, 20, 30, 2].map(Value::I32);
    let mut values = [Value::I32(0); 4];
    machine.enter(6, &arguments, &mut values).unwrap();
    assert_eq!(values, [11, 22, 33, 1].map(Value::I32));
    let tiny = f32::EPSILON;
    let arguments = [1.0 + tiny, 1.0 - tiny, -1.0].map(self::f32);
    let mut values = [Value::I32(0)];
    machine.enter(7, &arguments, &mut values).unwrap();
    assert_eq!(values, [self::f32(-tiny * tiny)]);
    let arguments = [self::f32(1.0), Value::I32((-149_i32).cast_unsigned())];
    machine.enter(8, &arguments, &mut values).unwrap();
    assert_eq!(values, [self::f32(f32::from_bits(1))]);
}

#[test]
fn test_machine_native_memory() {
    // The native code of the LLVM frontend runs each record of the memory set
    // as its body, the copies and the fill as the core copy and fill: a region
    // past the end traps, and the copies and the fill write as the fallbacks
    // do over short and long regions.
    let r = |k| self::at(k, Type::I32);
    let (to, from, length) = (r(0), r(1), r(2));
    let copy = vec![
        Instruction::MemoryCopy { to, from, length },
        Instruction::Return(Vec::new()),
    ];
    let value = from;
    let fill = vec![
        Instruction::MemoryFill { to, value, length },
        Instruction::Return(Vec::new()),
    ];
    let names = [
        ("find", 3, 2),
        ("find_last", 3, 2),
        ("find_two", 4, 2),
        ("find_last_two", 4, 2),
        ("find_three", 5, 2),
        ("find_last_three", 5, 2),
        ("find_substring", 4, 2),
        ("compare", 3, 1),
        ("copy", 3, 0),
        ("copy_within", 3, 0),
        ("fill", 3, 0),
    ];
    let mut records: Vec<_> = (names.iter())
        .map(|&(name, count, answers)| {
            let parameters = (0..count).map(r).collect();
            let results = vec![Type::I32; answers];
            let body = match name {
                "copy" | "copy_within" => copy.clone(),
                "fill" => fill.clone(),
                _ => vec![Instruction::Trap],
            };
            let mut record = self::record(parameters, results, body);
            record.extension = Some(self::identity("memory", name));
            record
        })
        .collect();
    let call = vec![
        Instruction::Call {
            record: 0,
            arguments: vec![r(0), r(1), r(2)],
            results: vec![r(3), r(4)],
        },
        Instruction::Return(vec![r(3), r(4)]),
    ];
    let pair = vec![Type::I32; 2];
    records.push(self::record(vec![r(0), r(1), r(2)], pair, call));
    // Record 12 departs from the shape of its function and runs its body.
    let body = vec![Instruction::Return(vec![r(1)])];
    let mut record = self::record(vec![r(0), r(1)], vec![Type::I32], body);
    record.extension = Some(self::identity("memory", "compare"));
    records.push(record);
    let h: &[u8] = b"every record names the work it runs; each pattern \
        finds a record and the bytes past one run of 32 bytes.";
    let mut program = self::program(records);
    program.data = vec![
        Data {
            at: 64,
            bytes: [h, b"record"].concat(),
        },
        Data {
            at: 1024,
            bytes: b"every rXcord".to_vec(),
        },
    ];
    let mut machine = HostMachine::try_from(&program).unwrap();
    let mut machines: [&mut dyn Machine; 1] = [&mut machine];
    let compile = Compile {
        program: &program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    };
    LlvmFrontend.target(&(), compile).unwrap();
    let word = |k: usize| Value::I32(u32::try_from(k).unwrap());
    let mut answer = [Value::I32(0)];
    machine.enter(12, &[3, 4].map(word), &mut answer).unwrap();
    assert_eq!(answer, [Value::I32(4)]);
    machine
        .enter(8, &[1024, 64, 12].map(word), &mut [])
        .unwrap();
    machine.enter(9, &[65, 64, 5].map(word), &mut []).unwrap();
    machine
        .enter(10, &[1030, u32::from(b'z'), 3].map(Value::I32), &mut [])
        .unwrap();
    machine
        .enter(8, &[4608, 64, 40].map(word), &mut [])
        .unwrap();
    machine
        .enter(10, &[4700, u32::from(b'q'), 50].map(Value::I32), &mut [])
        .unwrap();
    let stop = machine.enter(8, &[65_530, 64, 12].map(word), &mut []);
    assert_eq!(*stop.unwrap_err().kind(), ErrorKind::Interrupted);
    let memory = machine.memory();
    assert_eq!(memory[1024..1036], *b"every zzzord");
    assert_eq!(memory[64..71], *b"eeveryr");
    assert_eq!(memory[4608..4648], memory[64..104]);
    assert_eq!(memory[4700..4750], [b'q'; 50]);
}

#[test]
fn test_machine_native_bulk() {
    // The native code of the LLVM frontend spells the copy and the fill of the
    // core instructions as the first and the last word of the widest width a
    // region spans below 64 bytes, in vectors from 64 bytes on for regions
    // apart below 2048 bytes and for copies apart from 32 KiB to 1 MiB, and
    // through the intrinsic of LLVM for the rest:
    // every count from zero to past those bounds copies and fills as Rust
    // does, over regions apart, from a bound of 32 bytes and past it, and over
    // regions that overlap either way; a fill of zero from 64 KiB on writes
    // zeros over every byte of its region, from a page bound and past it.
    let [to, from, length] = [0, 1, 2].map(|k| self::at(k, Type::I32));
    let copy = vec![
        Instruction::MemoryCopy { to, from, length },
        Instruction::Return(vec![]),
    ];
    let value = from;
    let fill = vec![
        Instruction::MemoryFill { to, value, length },
        Instruction::Return(vec![]),
    ];
    let mut program = self::program(vec![
        self::record(vec![to, from, length], vec![], copy),
        self::record(vec![to, from, length], vec![], fill),
    ]);
    program.data = vec![Data {
        at: 4096,
        bytes: (0..=255).collect(),
    }];
    program.pages = 4;
    let mut machine = HostMachine::try_from(&program).unwrap();
    let mut machines: [&mut dyn Machine; 1] = [&mut machine];
    let compile = Compile {
        program: &program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    };
    LlvmFrontend.target(&(), compile).unwrap();
    let mut expected = machine.memory().to_vec();
    let counts = [0, 1, 2, 3, 5, 8, 13, 16, 31, 32, 33, 63, 64, 65, 200];
    for n in counts.into_iter().chain([1000, 2047, 2048]) {
        let pairs = [(8192, 4096), (8195, 4097), (4100, 4096), (4096, 4103)];
        for (a, b) in pairs {
            let word = |k: usize| Value::I32(u32::try_from(k).unwrap());
            expected.copy_within(b..b + n, a);
            machine.enter(0, &[a, b, n].map(word), &mut []).unwrap();
            assert_eq!(machine.memory(), expected, "copy {a} {b} {n}");
            expected[b..b + n].fill(u8::try_from(n % 251).unwrap());
            machine
                .enter(1, &[b, n % 251, n].map(word), &mut [])
                .unwrap();
            assert_eq!(machine.memory(), expected, "fill {b} {n}");
        }
    }
    let word = |k: usize| Value::I32(u32::try_from(k).unwrap());
    for (a, b, n) in [(131_072, 4096, 32_768), (131_075, 4097, 65_541)] {
        expected.copy_within(b..b + n, a);
        machine.enter(0, &[a, b, n].map(word), &mut []).unwrap();
        assert_eq!(machine.memory(), expected, "copy {a} {b} {n}");
    }
    for (b, n) in [(4096, 65536), (4099, 70000), (8190, 131_072)] {
        machine
            .enter(1, &[4096, 7, 200_000].map(word), &mut [])
            .unwrap();
        expected[4096..204_096].fill(7);
        expected[b..b + n].fill(0);
        machine.enter(1, &[b, 0, n].map(word), &mut []).unwrap();
        assert_eq!(machine.memory(), expected, "zero {b} {n}");
    }
}

#[test]
fn test_machine_native_ordered_products() {
    // The native code of the LLVM frontend runs a loop over a 64-bit index
    // whose two binary64 elements stand at 32-bit addresses eight bytes an
    // index apart, as a compiler of 32-bit addresses writes the ordered sum of
    // their products, and answers the bits Rust folds in that order, over
    // bases the call passes, from the first index and from the second on,
    // with the path out of the loop past the latch and between the branch
    // and the latch alike; a run past the end of linear memory traps.
    let [a, b, three, w, scaled, x_at, y_at] =
        [0, 1, 2, 3, 4, 5, 6].map(|k| self::at(k, Type::I32));
    let [i, n, one, next, wide_x, wide_y] =
        [7, 8, 9, 10, 11, 12].map(|k| self::at(k, Type::I64));
    let [s, x, y, product, sum] =
        [13, 14, 15, 16, 17].map(|k| self::at(k, Type::F64));
    let done = self::at(18, Type::I32);
    let (top, end) = (Label(0), Label(1));
    let load = |to, address| Instruction::Load {
        to,
        access: self::access(address, 0, Bytes::Eight, false),
        signed: false,
    };
    let convert = |op, to, from| Instruction::Convert { op, to, from };
    let body = vec![
        self::constant(n, Value::I64(64)),
        self::constant(three, Value::I32(3)),
        self::constant(one, Value::I64(1)),
        self::constant(s, self::f64(0.0)),
        Instruction::Label(top),
        self::binary(Binary::Add, next, i, one),
        convert(Convert::Wrap, w, i),
        self::binary(Binary::Shl, scaled, w, three),
        self::binary(Binary::Add, x_at, a, scaled),
        convert(Convert::ExtendU, wide_x, x_at),
        load(x, wide_x),
        self::binary(Binary::Add, y_at, b, scaled),
        convert(Convert::ExtendU, wide_y, y_at),
        load(y, wide_y),
        self::binary(Binary::Mul, product, x, y),
        self::binary(Binary::Add, sum, s, product),
        Instruction::Compare {
            op: Compare::Eq,
            to: done,
            a: next,
            b: n,
        },
        Instruction::Branch {
            condition: done,
            to: end,
        },
        Instruction::Move { to: s, from: sum },
        Instruction::Move { to: i, from: next },
        Instruction::Jump(top),
        Instruction::Label(end),
        Instruction::Return(vec![sum]),
    ];
    let branch = body
        .iter()
        .position(|it| matches!(it, Instruction::Branch { .. }));
    let (latch, after, out) = (Label(2), Label(3), self::at(19, Type::F64));
    let mut apart = body[..=branch.unwrap()].to_vec();
    apart.extend([
        Instruction::Jump(latch),
        Instruction::Label(end),
        Instruction::Move { to: out, from: sum },
        Instruction::Jump(after),
        Instruction::Label(latch),
        Instruction::Move { to: s, from: sum },
        Instruction::Move { to: i, from: next },
        Instruction::Jump(top),
        Instruction::Label(after),
        Instruction::Return(vec![out]),
    ]);
    let parameters = vec![a, b, i];
    let record = self::record(parameters.clone(), vec![Type::F64], body);
    let apart = self::record(parameters, vec![Type::F64], apart);
    let scales = [1.0, 1.0e16];
    let left: Vec<_> = (0..64_u8)
        .map(|k| (f64::from(k) - 31.5) * scales[usize::from(k % 2)])
        .collect();
    let right: Vec<_> = (0..64_u8).map(|k| 1.0 + f64::from(k) / 64.0).collect();
    let mut program = self::program(vec![record, apart]);
    program.data = [(1024, &left), (1536, &right)]
        .map(|(at, values)| Data {
            at,
            bytes: values.iter().flat_map(|it| it.to_le_bytes()).collect(),
        })
        .to_vec();
    let mut machine = HostMachine::try_from(&program).unwrap();
    let mut machines: [&mut dyn Machine; 1] = [&mut machine];
    let compile = Compile {
        program: &program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    };
    LlvmFrontend.target(&(), compile).unwrap();
    let products: Vec<_> =
        left.iter().zip(&right).map(|(x, y)| x * y).collect();
    for first in [0, 1] {
        let ordered = products[first..].iter().fold(0.0, |sum, it| sum + it);
        let pairs = products[first..]
            .chunks(2)
            .fold(0.0, |sum, it| sum + it.iter().sum::<f64>());
        assert_ne!(ordered.to_bits(), pairs.to_bits());
        let arguments = [
            Value::I32(1024),
            Value::I32(1536),
            Value::I64(first.try_into().unwrap()),
        ];
        for record in [0, 1] {
            let mut values = [Value::F64(0)];
            machine.enter(record, &arguments, &mut values).unwrap();
            assert_eq!(values, [self::f64(ordered)], "{record} {first}");
        }
    }
    let past = [Value::I32(65280), Value::I32(1536), Value::I64(0)];
    let mut values = [Value::F64(0)];
    assert!(machine.enter(0, &past, &mut values).is_err());
}

#[test]
fn test_machine_native_gather() {
    // The native code of the LLVM frontend runs a loop that sums the 32-bit
    // elements its 32-bit indices four bytes apart name, each index checked
    // against a count whose failure calls a record and traps, as a compiler of
    // 32-bit addresses writes it, and answers the wrapping sum of one to eight
    // indices, over a count whose elements stand below the end of 32-bit
    // addresses and over one past it; an index of the count or more traps.
    let [p, end, count, base, s, index, inside, two, scaled] =
        [0, 1, 2, 3, 4, 5, 6, 7, 8].map(|k| self::at(k, Type::I32));
    let [at, four, next, value, sum, done, zero] =
        [9, 10, 11, 12, 13, 14, 15].map(|k| self::at(k, Type::I32));
    let [wide_p, wide_at] = [16, 17].map(|k| self::at(k, Type::I64));
    let (top, end_label, fine) = (Label(0), Label(1), Label(2));
    let load = |to, address| Instruction::Load {
        to,
        access: self::access(address, 0, Bytes::Four, false),
        signed: false,
    };
    let extend = |to, from| Instruction::Convert {
        op: Convert::ExtendU,
        to,
        from,
    };
    let body = vec![
        self::constant(two, Value::I32(2)),
        self::constant(four, Value::I32(4)),
        self::constant(s, Value::I32(0)),
        Instruction::Label(top),
        extend(wide_p, p),
        load(index, wide_p),
        Instruction::Compare {
            op: Compare::LtU,
            to: inside,
            a: index,
            b: count,
        },
        Instruction::Branch {
            condition: inside,
            to: fine,
        },
        self::constant(zero, Value::I32(0)),
        Instruction::Call {
            record: 1,
            arguments: vec![zero],
            results: vec![],
        },
        Instruction::Trap,
        Instruction::Label(fine),
        self::binary(Binary::Shl, scaled, index, two),
        self::binary(Binary::Add, at, base, scaled),
        self::binary(Binary::Add, next, p, four),
        extend(wide_at, at),
        load(value, wide_at),
        self::binary(Binary::Add, sum, value, s),
        Instruction::Compare {
            op: Compare::Eq,
            to: done,
            a: next,
            b: end,
        },
        Instruction::Branch {
            condition: done,
            to: end_label,
        },
        Instruction::Move { to: s, from: sum },
        Instruction::Move { to: p, from: next },
        Instruction::Jump(top),
        Instruction::Label(end_label),
        Instruction::Return(vec![sum]),
    ];
    let record = self::record(vec![p, end, count, base], vec![Type::I32], body);
    let called =
        self::record(vec![zero], vec![], vec![Instruction::Return(vec![])]);
    let values: Vec<_> = (0..16_u32)
        .map(|k| 0x9e37_79b9_u32.wrapping_mul(k + 1))
        .collect();
    let indices: Vec<_> = (0..8_u32).map(|k| (5 * k + 3) % 16).collect();
    let mut program = self::program(vec![record, called]);
    program.data = [(1024, &values), (2048, &indices)]
        .map(|(at, words)| Data {
            at,
            bytes: words.iter().flat_map(|it| it.to_le_bytes()).collect(),
        })
        .to_vec();
    let mut machine = HostMachine::try_from(&program).unwrap();
    let mut machines: [&mut dyn Machine; 1] = [&mut machine];
    let compile = Compile {
        program: &program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    };
    LlvmFrontend.target(&(), compile).unwrap();
    for (n, past) in (1..=8).zip((2052..).step_by(4)) {
        let total = indices[..n].iter().fold(0_u32, |sum, &k| {
            sum.wrapping_add(values[usize::try_from(k).unwrap()])
        });
        for bound in [16, 1 << 30] {
            let arguments = [2048, past, bound, 1024].map(Value::I32);
            let mut answer = [Value::I32(0)];
            machine.enter(0, &arguments, &mut answer).unwrap();
            assert_eq!(answer, [Value::I32(total)], "{n} {bound}");
        }
    }
    let arguments = [2048, 2080, 8, 1024].map(Value::I32);
    let mut answer = [Value::I32(0)];
    assert!(machine.enter(0, &arguments, &mut answer).is_err());
}

#[test]
fn test_machine_native_frame_reload() {
    // The native code of the LLVM frontend reads back 256 words a record wrote
    // further back than one hundred instructions, answers their sum and leaves
    // every word in linear memory.
    let [value, base, word, sum] = [0, 1, 2, 3].map(|k| self::at(k, Type::I32));
    let access = |offset| self::access(base, offset, Bytes::Four, false);
    let mut body = vec![
        self::constant(base, Value::I32(1024)),
        self::constant(sum, Value::I32(0)),
    ];
    body.extend((0..256).map(|k| Instruction::Store {
        from: value,
        access: access(4 * k),
    }));
    for k in 0..256 {
        body.extend([
            Instruction::Load {
                to: word,
                access: access(4 * k),
                signed: false,
            },
            self::binary(Binary::Add, sum, sum, word),
        ]);
    }
    body.push(Instruction::Return(vec![sum]));
    let record = self::record(vec![value], vec![Type::I32], body);
    let program = self::program(vec![record]);
    let mut machine = HostMachine::try_from(&program).unwrap();
    let mut machines: [&mut dyn Machine; 1] = [&mut machine];
    let compile = Compile {
        program: &program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    };
    LlvmFrontend.target(&(), compile).unwrap();
    let mut values = [Value::I32(0)];
    machine.enter(0, &[Value::I32(7)], &mut values).unwrap();
    assert_eq!(values, [Value::I32(7 * 256)]);
    let mut words = machine.memory()[1024..2048].chunks(4);
    assert!(words.all(|it| it == 7_u32.to_le_bytes()));
}

#[test]
fn test_machine_native_bounds() {
    // The native code of a program the bounds plugin guards reads inside
    // linear memory, the hardware of the machine traps each load past the end
    // and past the reach of 32 bits, and the machine runs again past each trap.
    let [address, to] = [0, 1].map(|k| self::at(k, Type::I32));
    let body = vec![
        Instruction::Load {
            to,
            access: self::access(address, 4, Bytes::Four, false),
            signed: false,
        },
        Instruction::Return(vec![to]),
    ];
    let grow = vec![
        Instruction::MemoryGrow { to, pages: address },
        Instruction::Return(vec![to]),
    ];
    let mut program = self::program(vec![
        self::record(vec![address], vec![Type::I32], body),
        self::record(vec![address], vec![Type::I32], grow),
    ]);
    program.data = vec![Data {
        at: 8,
        bytes: vec![1, 2, 3, 4],
    }];
    let mut machine = HostMachine::try_from(&program).unwrap();
    assert_eq!(machine.guards(), 2 << 32);
    let offers = [machine.capabilities()];
    BoundsPlugin.transform(&mut program, &offers).unwrap();
    let mut machines: [&mut dyn Machine; 1] = [&mut machine];
    let compile = Compile {
        program: &program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    };
    LlvmFrontend.target(&(), compile).unwrap();
    let mut results = [Value::I32(0)];
    for at in [65_533, 0x7fff_0000, u32::MAX] {
        let stop = machine.enter(0, &[Value::I32(at)], &mut results);
        assert_eq!(*stop.unwrap_err().kind(), ErrorKind::Interrupted, "{at}");
        machine.enter(0, &[Value::I32(4)], &mut results).unwrap();
        assert_eq!(results, [Value::I32(0x0403_0201)]);
    }
}

#[test]
fn test_machine_native_vector_body() {
    // The native code of the LLVM frontend runs the body of a record of the
    // vector and the matrix set it spells as zero vector operations, joining
    // its caller, in the place of the engine of the machine: the body of the
    // map and of the axpy below writes its mark where the engine writes a
    // square root or leaves the operand as it stands.
    let [operation, to, count, from, length] =
        [0, 1, 2, 3, 4].map(|k| self::at(k, Type::I32));
    let mark = self::at(5, Type::F32);
    let body = vec![
        self::constant(mark, self::f32(7.0)),
        Instruction::Store {
            from: mark,
            access: self::access(to, 0, Bytes::Four, false),
        },
        Instruction::Return(Vec::new()),
    ];
    let parameters = vec![operation, to, count, from, length];
    for (set, name) in [("vector", "map_f64"), ("matrix", "axpy_f32")] {
        let mut map =
            self::record(parameters.clone(), Vec::new(), body.clone());
        map.extension = Some(self::identity(set, name));
        let words = [2, 3072, 1, 1024, 1].map(Value::I32);
        let mut entry: Vec<_> = (parameters.iter().zip(words))
            .map(|(&to, value)| self::constant(to, value))
            .collect();
        entry.push(Instruction::Call {
            record: 1,
            arguments: parameters.clone(),
            results: Vec::new(),
        });
        entry.push(Instruction::Return(Vec::new()));
        let entry = self::record(Vec::new(), Vec::new(), entry);
        let mut program = self::program(vec![entry, map]);
        program.data = vec![Data {
            at: 1024,
            bytes: 16.0_f32.to_le_bytes().to_vec(),
        }];
        let mut machine = HostMachine::try_from(&program).unwrap();
        let mut machines: [&mut dyn Machine; 1] = [&mut machine];
        let compile = Compile {
            program: &program,
            guard: &(),
            placement: &(),
            machines: &mut machines,
        };
        LlvmFrontend.target(&(), compile).unwrap();
        machine.enter(0, &[], &mut []).unwrap();
        assert_eq!(
            machine.memory()[3072..3076],
            7.0_f32.to_le_bytes(),
            "{name}"
        );
    }
}

#[test]
fn test_machine_native_vector_pointed() {
    // The native code of the LLVM frontend spells a lane function of the
    // vector set that takes the address of the vector it answers and of each
    // vector it reads, as the Rust ABI of PolyASM passes them, as one
    // operation over the vectors it loads from linear memory: the wrapping
    // sums of the lanes and the truths of a comparison, all ones or zeros, land
    // at their answers, and the bodies, which trap, never run.
    use ::polyasm_plugin_vector::{Name, Zip};
    let [to, a, b] = [0, 1, 2].map(|k| self::at(k, Type::I32));
    let trap = vec![Instruction::Trap];
    let mut add = self::record(vec![to, a, b], Vec::new(), trap.clone());
    add.extension = Some(self::identity("vector", "i32x4_add"));
    let mut gt = self::record(vec![to, a, b], Vec::new(), trap);
    gt.extension = Some(self::identity("vector", "i32x4_gt_s"));
    let mut program = self::program(vec![add, gt]);
    let (x, y) = ([1, -2, i32::MAX, 7], [5, 9, 1, -7]);
    let lanes = |v: [i32; 4]| v.into_iter().flat_map(i32::to_le_bytes);
    let bytes = lanes(x).chain(lanes(y)).collect();
    program.data = vec![Data { at: 1024, bytes }];
    let mut machine = HostMachine::try_from(&program).unwrap();
    let mut machines: [&mut dyn Machine; 1] = [&mut machine];
    let compile = Compile {
        program: &program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    };
    LlvmFrontend.target(&(), compile).unwrap();
    let arguments = [3072, 1024, 1040].map(Value::I32);
    machine.enter(0, &arguments, &mut []).unwrap();
    let sums: Vec<_> = lanes(Zip::<{ Name::I32x4Add }>::zip(x, y)).collect();
    assert_eq!(machine.memory()[3072..3088], sums);
    machine.enter(1, &arguments, &mut []).unwrap();
    let truths: Vec<_> = lanes(::polyasm_plugin_vector::Compare::<
        { Name::I32x4GtS },
    >::compare(x, y))
    .collect();
    assert_eq!(machine.memory()[3072..3088], truths);
}

#[test]
fn test_machine_native_vector_writers() {
    // The native code of the LLVM frontend spells the exponential, the BF16
    // widening and narrowings and the E2M1 and E4M3 widenings of the vector
    // set over the addresses the Rust ABI of PolyASM passes, the bits their
    // bodies answer: the exponential below 87 and past it, NaN and the
    // infinities, and the bodies, which trap, never run.
    use ::polyasm_plugin_vector::{
        Coded, GatedRaised, Load, Map, Name, Narrow, Raised, Zip,
    };
    let [to, a, b] = [0, 1, 2].map(|k| self::at(k, Type::I32));
    let names = [
        "f32x16_exp",
        "f32x16_widen_bf16",
        "f32x16_narrow_bf16",
        "u16x32_widen_e2m1",
        "f32x16_widen_e4m3",
        "f32x16_narrow_bf16_pairs",
        "i32x16_evens",
        "i32x16_odds",
        "f32x16_round_bf16",
    ];
    let records = names.map(|name| {
        let parameters = match name {
            "f32x16_narrow_bf16_pairs" | "i32x16_evens" | "i32x16_odds" => {
                vec![to, a, b]
            }
            _ => vec![to, a],
        };
        let mut record =
            self::record(parameters, Vec::new(), vec![Instruction::Trap]);
        record.extension = Some(self::identity("vector", name));
        record
    });
    let near: [f32; 16] = ::core::array::from_fn(|k| {
        (f32::from(u8::try_from(k).unwrap_or(0)) - 8.0) * 5.3
    });
    let far = [
        100.0,
        -100.0,
        88.0,
        f32::NAN,
        f32::INFINITY,
        f32::NEG_INFINITY,
        0.0,
        -0.0,
        1e-30,
        86.9,
        -86.9,
        87.0,
        -103.0,
        104.5,
        3.0,
        -7.0,
    ];
    let halves: [u16; 16] = ::core::array::from_fn(|k| {
        u16::try_from(k).unwrap_or(0).wrapping_mul(0x1357)
    });
    let codes: [u8; 16] = ::core::array::from_fn(|k| {
        u8::try_from(k).unwrap_or(0).wrapping_mul(17)
    });
    let floats = |v: [f32; 16]| v.into_iter().flat_map(f32::to_le_bytes);
    let words = |v: &[u16]| v.iter().flat_map(|it| it.to_le_bytes()).collect();
    let run: [u16; 32] = ::core::array::from_fn(|k| {
        0x3c00 + u16::try_from(k * 0x123 % 0x800).unwrap_or(0)
    });
    let mut bytes: Vec<u8> = floats(near).chain(floats(far)).collect();
    bytes.extend(halves.iter().flat_map(|it| it.to_le_bytes()));
    bytes.extend(codes);
    bytes.extend(run.iter().flat_map(|it| it.to_le_bytes()));
    // A zero and subnormal values of both signs, no NaN.
    let tiny: [f32; 16] = ::core::array::from_fn(|k| {
        let bits = u32::try_from(k).unwrap_or(0).wrapping_mul(0x0007_9b35);
        f32::from_bits((bits % 0x0080_0000) | (u32::from(k % 2 == 1) << 31))
    });
    bytes.extend(floats(tiny));
    // BF16 gates and up projections of bits across their whole range, then
    // NaN, the infinities, subnormal and large values among them.
    let mut gate: [u16; 64] = ::core::array::from_fn(|k| {
        let bits = u32::try_from(k).unwrap_or(0).wrapping_mul(0x9e37_79b9);
        u16::try_from(bits >> 16).unwrap_or(0)
    });
    gate[3..9]
        .copy_from_slice(&[0x7fc1, 0x7f80, 0xff80, 0x0001, 0x42c0, 0xc2c0]);
    let up: [u16; 64] = ::core::array::from_fn(|k| {
        let bits = u32::try_from(k).unwrap_or(0).wrapping_mul(0x85eb_ca6b);
        u16::try_from(bits >> 16).unwrap_or(0)
    });
    bytes.extend(gate.iter().chain(&up).flat_map(|it| it.to_le_bytes()));
    let mut records = records.to_vec();
    let mut load =
        self::record(vec![to, a], vec![Type::F32; 16], vec![Instruction::Trap]);
    load.extension = Some(self::identity("vector", "f32x16_load_bf16"));
    let lanes = (2..18).map(|k| self::at(k, Type::F32));
    let parameters = [to, a].into_iter().chain(lanes).collect();
    let mut store =
        self::record(parameters, Vec::new(), vec![Instruction::Trap]);
    store.extension = Some(self::identity("vector", "f32x16_store_bf16"));
    let sums = (0..16).map(|k| self::at(k, Type::F32));
    let slices = (16..20).map(|k| self::at(k, Type::I32));
    let mut dot = self::record(
        sums.chain(slices).collect(),
        vec![Type::F32; 16],
        vec![Instruction::Trap],
    );
    dot.extension = Some(self::identity("vector", "f32x16_dot_bf16_e2m1_add"));
    let slices = (0..4).map(|k| self::at(k, Type::I32));
    let mut raise =
        self::record(slices.collect(), Vec::new(), vec![Instruction::Trap]);
    raise.extension = Some(self::identity("vector", "bf16x64_silu_raise"));
    let slices = (0..8).map(|k| self::at(k, Type::I32));
    let mut passed =
        self::record(slices.collect(), Vec::new(), vec![Instruction::Trap]);
    passed.extension = Some(self::identity("vector", "bf16x64_silu_gated"));
    records.extend([load, store, dot, raise, passed]);
    let mut program = self::program(records);
    program.data = vec![Data { at: 1024, bytes }];
    let mut machine = HostMachine::try_from(&program).unwrap();
    let mut machines: [&mut dyn Machine; 1] = [&mut machine];
    let compile = Compile {
        program: &program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    };
    LlvmFrontend.target(&(), compile).unwrap();
    let exp = |x| Map::<{ Name::F32x16Exp }>::map(x);
    let narrow = |x| Map::<{ Name::F32x16NarrowBf16 }>::map(x);
    let parts = |deinterleave: fn([i32; 16], [i32; 16]) -> [i32; 16]| {
        let [a, b] =
            [near, far].map(|v| v.map(|it| it.to_bits().cast_signed()));
        deinterleave(a, b)
            .into_iter()
            .flat_map(i32::to_le_bytes)
            .collect()
    };
    let round = |x| Map::<{ Name::F32x16RoundBf16 }>::map(x);
    let cases: [(u32, Vec<u32>, Vec<u8>); 15] = [
        (0, vec![1024], floats(exp(near)).collect()),
        (0, vec![1088], floats(exp(far)).collect()),
        (
            1,
            vec![1152],
            floats(Map::<{ Name::F32x16WidenBf16 }>::map(halves)).collect(),
        ),
        (2, vec![1088], words(&narrow(far))),
        (2, vec![1024], words(&narrow(near))),
        (2, vec![1264], words(&narrow(tiny))),
        (8, vec![1024], floats(round(near)).collect()),
        (8, vec![1264], floats(round(tiny)).collect()),
        (
            5,
            vec![1264, 1024],
            words(&Narrow::<{ Name::F32x16NarrowBf16Pairs }>::narrow(
                tiny, near,
            )),
        ),
        (
            3,
            vec![1184],
            words(&Map::<{ Name::U16x32WidenE2m1 }>::map(codes)),
        ),
        (
            4,
            vec![1184],
            floats(Map::<{ Name::F32x16WidenE4m3 }>::map(codes)).collect(),
        ),
        (
            5,
            vec![1024, 1088],
            words(&Narrow::<{ Name::F32x16NarrowBf16Pairs }>::narrow(
                near, far,
            )),
        ),
        (
            6,
            vec![1024, 1088],
            parts(Zip::<{ Name::I32x16Evens }>::zip),
        ),
        (7, vec![1024, 1088], parts(Zip::<{ Name::I32x16Odds }>::zip)),
        (
            8,
            vec![1088],
            floats(Map::<{ Name::F32x16RoundBf16 }>::map(far)).collect(),
        ),
    ];
    for (record, from, expected) in cases {
        let arguments: Vec<_> =
            once(3072).chain(from).map(Value::I32).collect();
        machine.enter(record, &arguments, &mut []).unwrap();
        let end = 3072 + expected.len();
        let name = names[usize::try_from(record).unwrap_or(0)];
        assert_eq!(machine.memory()[3072..end], expected, "{name}");
    }
    // The BF16 load and store of a slice reach its first elements alone.
    for n in [0_usize, 5, 16] {
        let count = Value::I32(u32::try_from(n).unwrap_or(0));
        let mut lanes = [self::f32(0.0); 16];
        machine
            .enter(9, &[Value::I32(1152), count], &mut lanes)
            .unwrap();
        let wide = Load::<{ Name::F32x16LoadBf16 }>::load(&halves[..n]);
        assert_eq!(lanes, wide.map(self::f32), "load {n}");
        let arguments: Vec<_> = [Value::I32(3104), count]
            .into_iter()
            .chain(far.map(self::f32))
            .collect();
        machine.memory()[3104..3136].fill(0xa5);
        machine.enter(10, &arguments, &mut []).unwrap();
        let mut expected = vec![0xa5_u8; 32];
        expected[..2 * n].copy_from_slice(&words(&narrow(far))[..2 * n]);
        assert_eq!(machine.memory()[3104..3136], expected, "store {n}");
    }
    // The pair dot of a BF16 run and E2M1 codes reads the first elements of
    // each slice alone, on a processor of the BF16 pair dot.
    let dots = ::std::arch::is_x86_feature_detected!("avx512bf16");
    let cases = [(32_usize, 16_usize), (7, 5), (0, 16)];
    for (n, m) in cases.into_iter().filter(|_| dots) {
        let [n32, m32] =
            [n, m].map(|it| Value::I32(u32::try_from(it).unwrap_or(0)));
        let arguments: Vec<_> = near
            .map(self::f32)
            .into_iter()
            .chain([Value::I32(1200), n32, Value::I32(1184), m32])
            .collect();
        let mut lanes = [self::f32(0.0); 16];
        machine.enter(11, &arguments, &mut lanes).unwrap();
        let expected = Coded::<{ Name::F32x16DotBf16E2m1Add }>::coded(
            near,
            &run[..n],
            &codes[..m],
        );
        assert_eq!(lanes, expected.map(self::f32), "dot {n} {m}");
    }
    // The two passes of the gated SiLU of up to 64 BF16 elements, the
    // exponentials into 3200 first, write the first elements alone, the bits
    // of their bodies.
    for n in [0_usize, 5, 16, 37, 64] {
        let count = Value::I32(u32::try_from(n).unwrap_or(0));
        let raise = [Value::I32(3200), count, Value::I32(1328), count];
        machine.memory()[3200..3456].fill(0xa5);
        machine.enter(12, &raise, &mut []).unwrap();
        let mut raised = [f32::from_bits(0xa5a5_a5a5); 64];
        Raised::<{ Name::Bf16x64SiluRaise }>::raised(
            &mut raised[..n],
            &gate[..n],
        );
        let bytes: Vec<u8> =
            raised.iter().flat_map(|it| it.to_le_bytes()).collect();
        assert_eq!(machine.memory()[3200..3456], bytes, "raise {n}");
        let passes = [
            Value::I32(3072),
            count,
            Value::I32(1328),
            count,
            Value::I32(3200),
            count,
            Value::I32(1456),
            count,
        ];
        machine.memory()[3072..3200].fill(0xa5);
        machine.enter(13, &passes, &mut []).unwrap();
        let mut expected = [0xa5a5_u16; 64];
        GatedRaised::<{ Name::Bf16x64SiluGated }>::gated_raised(
            &mut expected[..n],
            &gate[..n],
            &raised[..n],
            &up[..n],
        );
        assert_eq!(machine.memory()[3072..3200], words(&expected), "gated {n}");
    }
    // The same passes over more elements than one step of 64 lanes, the
    // gates at 4096 (NaN, the infinities, a subnormal value and 96 in both
    // signs in the first step and the last), the up projections at 4608, the
    // exponentials into 5632 and `y` at 5120: the whole steps and the last
    // one masked, the bits of their bodies.
    let spread =
        |k: u32, by: u32| u16::try_from(k.wrapping_mul(by) >> 16).unwrap_or(0);
    let mut gates: Vec<u16> =
        (0..256).map(|k| spread(k, 0x9e37_79b9)).collect();
    let ups: Vec<u16> = (0..256).map(|k| spread(k, 0x85eb_ca6b)).collect();
    let odd = [0x7fc1, 0x7f80, 0xff80, 0x0001, 0x42c0, 0xc2c0];
    gates[3..9].copy_from_slice(&odd);
    gates[195..201].copy_from_slice(&odd);
    let data: Vec<u8> = gates
        .iter()
        .chain(&ups)
        .flat_map(|it| it.to_le_bytes())
        .collect();
    machine.memory()[4096..5120].copy_from_slice(&data);
    for n in [65_usize, 100, 128, 200, 256] {
        let count = Value::I32(u32::try_from(n).unwrap_or(0));
        let raise = [Value::I32(5632), count, Value::I32(4096), count];
        machine.memory()[5632..6656].fill(0xa5);
        machine.enter(12, &raise, &mut []).unwrap();
        let mut raised = [f32::from_bits(0xa5a5_a5a5); 256];
        Raised::<{ Name::Bf16x64SiluRaise }>::raised(
            &mut raised[..n],
            &gates[..n],
        );
        let bytes: Vec<u8> =
            raised.iter().flat_map(|it| it.to_le_bytes()).collect();
        assert_eq!(machine.memory()[5632..6656], bytes, "raise {n}");
        let passes = [
            Value::I32(5120),
            count,
            Value::I32(4096),
            count,
            Value::I32(5632),
            count,
            Value::I32(4608),
            count,
        ];
        machine.memory()[5120..5632].fill(0xa5);
        machine.enter(13, &passes, &mut []).unwrap();
        let mut expected = [0xa5a5_u16; 256];
        GatedRaised::<{ Name::Bf16x64SiluGated }>::gated_raised(
            &mut expected[..n],
            &gates[..n],
            &raised[..n],
            &ups[..n],
        );
        assert_eq!(machine.memory()[5120..5632], words(&expected), "gated {n}");
    }
    // Every BF16 gate value, 256 at a time, under up projections of bits
    // across their whole range: the bits of the bodies of both passes.
    for first in (0..=u16::MAX).step_by(256) {
        let gates: [u16; 256] = ::core::array::from_fn(|k| {
            first.wrapping_add(u16::try_from(k).unwrap_or(0))
        });
        let ups: [u16; 256] =
            ::core::array::from_fn(|k| gates[k].wrapping_mul(0x9e37) ^ 0x3c00);
        let data: Vec<u8> = gates
            .iter()
            .chain(&ups)
            .flat_map(|it| it.to_le_bytes())
            .collect();
        machine.memory()[4096..5120].copy_from_slice(&data);
        let count = Value::I32(256);
        let raise = [Value::I32(5632), count, Value::I32(4096), count];
        machine.enter(12, &raise, &mut []).unwrap();
        let mut raised = [0.0_f32; 256];
        Raised::<{ Name::Bf16x64SiluRaise }>::raised(&mut raised[..], &gates);
        let bytes: Vec<u8> =
            raised.iter().flat_map(|it| it.to_le_bytes()).collect();
        assert_eq!(machine.memory()[5632..6656], bytes, "raise {first:#06x}");
        let passes = [
            Value::I32(5120),
            count,
            Value::I32(4096),
            count,
            Value::I32(5632),
            count,
            Value::I32(4608),
            count,
        ];
        machine.memory()[5120..5632].fill(0xa5);
        machine.enter(13, &passes, &mut []).unwrap();
        let mut expected = [0_u16; 256];
        GatedRaised::<{ Name::Bf16x64SiluGated }>::gated_raised(
            &mut expected[..],
            &gates,
            &raised,
            &ups,
        );
        assert_eq!(
            machine.memory()[5120..5632],
            words(&expected),
            "gates from {first:#06x}"
        );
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

/// Answers the values the record of the extension function `function`, a
/// namespace and a name apart by a dot, returns when entered on `arguments`
/// over linear memory laid with `data`, and linear memory past the run. The
/// fallback body of the record traps.
fn laid(
    function: &str,
    arguments: &[Value],
    results: Vec<Type>,
    data: Vec<Data>,
) -> Result<(Vec<Value>, Vec<u8>)> {
    let parameters = (0..)
        .zip(arguments)
        .map(|(index, value)| self::at(index, value.ty()))
        .collect();
    let mut record = self::record(parameters, results, vec![Instruction::Trap]);
    let (namespace, name) = function.split_once('.').unwrap();
    record.extension = Some(self::identity(namespace, name));
    let mut program = self::program(vec![record]);
    program.data = data;
    let (values, mut machine) = self::run(&program, arguments)?;
    Ok((values, machine.memory().to_vec()))
}

/// Answers the identity of the extension function `name` of `namespace`.
fn identity(namespace: &str, name: &str) -> Extension {
    Extension {
        namespace: namespace.into(),
        name: name.into(),
    }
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
        extension: None,
        parameters,
        results,
        body,
    }
}
