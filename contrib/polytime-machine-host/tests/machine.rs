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
        extensions: &[
            "math", "matrix", "cipher", "vector", "memory", "operator",
        ],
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
    // The machine accelerates the math, matrix, cipher, vector and operator
    // sets with the functions of each set as the host processor runs them,
    // and every other extension function runs its fallback body.
    let machine = HostMachine::default();
    for (namespace, name, accelerated) in [
        ("math", "exp_f32", true),
        ("math", "cos_f64", true),
        ("matrix", "gemm_f64", true),
        ("cipher", "chacha_double_round", true),
        ("vector", "i8x16_add", true),
        ("operator", "gemm", true),
        ("math", "log_f32", false),
    ] {
        let extension = self::identity(namespace, name);
        assert_eq!(machine.accelerates(&extension), accelerated, "{name}");
    }
    let exp = ::polyasm_plugin_math::__exp_f64(0.75);
    let arguments = [self::f64(0.75)];
    let (values, _) =
        self::laid("math.exp_f64", &arguments, vec![Type::F64], Vec::new())
            .unwrap();
    assert_eq!(values, [self::f64(exp)]);
    let pow = ::polyasm_plugin_math::__pow_f64(0.75, -2.5);
    let arguments = [self::f64(0.75), self::f64(-2.5)];
    let (values, _) =
        self::laid("math.pow_f64", &arguments, vec![Type::F64], Vec::new())
            .unwrap();
    assert_eq!(values, [self::f64(pow)]);
    let words = |values: &[f32]| -> Vec<u8> {
        values.iter().flat_map(|each| each.to_le_bytes()).collect()
    };
    let from = [1.0, 2.0, 0.5];
    let mut softmax = [0.0; 3];
    ::polyasm_plugin_math::__softmax_f32(&mut softmax, &from);
    let data = vec![Data {
        at: 64,
        bytes: words(&from),
    }];
    let arguments = [128, 3, 64, 3].map(Value::I32);
    let (_, memory) =
        self::laid("math.softmax_f32", &arguments, Vec::new(), data).unwrap();
    assert_eq!(memory[128..140], words(&softmax));
    let a = [1.5, 2.0, -3.0, 4.0, 0.25, 6.0];
    let b = [0.5, -1.0, 2.0, 8.0, 1.0, 3.0];
    let dot = ::polyasm_plugin_matrix::__dot_f32(&a, &b[..4]);
    let data = vec![Data {
        at: 64,
        bytes: [words(&a), words(&b)].concat(),
    }];
    let arguments = [64, 6, 88, 4].map(Value::I32);
    let (values, _) =
        self::laid("matrix.dot_f32", &arguments, vec![Type::F32], data.clone())
            .unwrap();
    assert_eq!(values, [self::f32(dot)]);
    let sum = ::polyasm_plugin_matrix::__sum_f32(&a);
    let arguments = [64, 6].map(Value::I32);
    let (values, _) =
        self::laid("matrix.sum_f32", &arguments, vec![Type::F32], data.clone())
            .unwrap();
    assert_eq!(values, [self::f32(sum)]);
    let shape = ::polyasm_plugin_matrix::Shape {
        rows: 2,
        columns: 2,
        depth: 3,
        strides: [3, 2, 3],
    };
    let mut c = [9.0; 5];
    ::polyasm_plugin_matrix::__gemm_f32(shape, &a, &b, &mut c);
    let mut gemm = data.clone();
    gemm.push(Data {
        at: 0,
        bytes: [2, 2, 3, 3, 2, 3]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect(),
    });
    gemm.push(Data {
        at: 128,
        bytes: words(&[9.0; 5]),
    });
    let arguments = [0, 64, 6, 88, 6, 128, 5].map(Value::I32);
    let (_, memory) =
        self::laid("matrix.gemm_f32", &arguments, Vec::new(), gemm.clone())
            .unwrap();
    assert_eq!(memory[128..148], words(&c));
    // A product whose rows reach past the slice of `a` traps.
    let arguments = [0, 64, 5, 88, 6, 128, 5].map(Value::I32);
    let stop = self::laid("matrix.gemm_f32", &arguments, Vec::new(), gemm);
    assert_eq!(*stop.unwrap_err().kind(), ErrorKind::Interrupted);
    let state: [u8; 16] = ::std::array::from_fn(|k| u8::try_from(k).unwrap());
    let key = [0x2b; 16];
    let round = ::polyasm_plugin_cipher::__aes_encrypt_round(state, key);
    let data = vec![Data {
        at: 64,
        bytes: [state, key].concat(),
    }];
    let arguments = [128, 64, 80].map(Value::I32);
    let (_, memory) =
        self::laid("cipher.aes_encrypt_round", &arguments, Vec::new(), data)
            .unwrap();
    assert_eq!(memory[128..144], round);
    let data = vec![Data {
        at: 64,
        bytes: b"123456789".to_vec(),
    }];
    let arguments = [u32::MAX, 64, 9].map(Value::I32);
    let (values, _) =
        self::laid("cipher.crc32", &arguments, vec![Type::I32], data).unwrap();
    assert_eq!(values, [Value::I32(!0xcbf4_3926)]);
    // A slice past the end of linear memory traps.
    let arguments = [65_530, 4, 64, 4].map(Value::I32);
    let stop =
        self::laid("matrix.dot_f32", &arguments, vec![Type::F32], vec![]);
    assert_eq!(*stop.unwrap_err().kind(), ErrorKind::Interrupted);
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
fn test_machine_operator_set() {
    // The machine runs each row of the operator set over its descriptor and
    // operands in linear memory: a fused product and sum over four binary32
    // elements, the third operand one element broadcast, straight and into
    // binary64 through the reference body of the host, and an operand past
    // the end of memory traps.
    use ::wasm_direct_core::math::kernel::{
        FillDescriptor, MapTernaryDescriptor, Operand, code, form, role,
        scalar, ternary,
    };

    let words = |values: &[f32]| -> Vec<u8> {
        values.iter().flat_map(|x| x.to_le_bytes()).collect()
    };
    let (a, b) = ([1.5_f32, -2.0, 3.25, 0.5], [2.0_f32, 4.0, -1.0, 8.0]);
    let operand = |at, code, strides: &[i64], role| {
        Operand::strided(at, code, &[4], strides, role)
    };
    let descriptor = |output, wide| {
        let operands = [
            operand(1024, code::F32, &[1], role::READ),
            operand(1040, code::F32, &[1], role::READ),
            operand(1056, code::F32, &[0], role::READ),
            operand(output, wide, &[1], role::WRITE),
            Operand::ABSENT,
        ];
        let row = MapTernaryDescriptor::new(operands, [ternary::FMA, 0, 0]);
        row.words().iter().flat_map(|x| x.to_le_bytes()).collect()
    };
    let data = |output, wide| {
        vec![
            Data {
                at: 1024,
                bytes: [words(&a), words(&b), words(&[0.25])].concat(),
            },
            Data {
                at: 2048,
                bytes: descriptor(output, wide),
            },
        ]
    };
    let arguments = [Value::I32(2048)];
    let (values, memory) = self::laid(
        "operator.map_ternary",
        &arguments,
        vec![Type::I64],
        data(1072, code::F32),
    )
    .unwrap();
    assert_eq!(values, [Value::I64(0)]);
    let fused =
        ::std::array::from_fn::<f32, 4, _>(|k| a[k].mul_add(b[k], 0.25));
    assert_eq!(memory[1072..1088], words(&fused));
    let laid = self::laid(
        "operator.map_ternary",
        &arguments,
        vec![Type::I64],
        data(1088, code::F64),
    );
    let wide = fused.map(|x| f64::from(x).to_le_bytes()).concat();
    assert_eq!(laid.unwrap().1[1088..1120], wide);
    let stop = self::laid(
        "operator.map_ternary",
        &arguments,
        vec![Type::I64],
        data(65_530, code::F32),
    );
    assert_eq!(*stop.unwrap_err().kind(), ErrorKind::Interrupted);
    // A fill row, whose descriptor holds one operand, writes its constant.
    let operands = [operand(1072, code::F32, &[1], role::WRITE)];
    let fill = FillDescriptor::new(operands, [form::CONSTANT, scalar(0.75), 0]);
    let bytes = fill.words().iter().flat_map(|x| x.to_le_bytes()).collect();
    let fill = vec![Data { at: 2048, bytes }];
    let laid = self::laid("operator.fill", &arguments, vec![Type::I64], fill);
    let (values, memory) = laid.unwrap();
    assert_eq!(values, [Value::I64(0)]);
    assert_eq!(memory[1072..1088], words(&[0.75; 4]));
}

#[test]
fn test_machine_memory_set() {
    // The machine accelerates every function of the memory set over linear
    // memory, each search answering the tag and the offset of the fallback.
    use ::polyasm_plugin_memory::{
        __find, __find_last, __find_last_three, __find_last_two,
        __find_substring, __find_three, __find_two,
    };

    let machine = HostMachine::default();
    for (name, accelerated) in [("find_substring", true), ("move", false)] {
        let extension = self::identity("memory", name);
        assert_eq!(machine.accelerates(&extension), accelerated, "{name}");
    }
    let h: &[u8] = b"every record names the work it runs; each pattern \
        finds a record and the bytes past one run of 32 bytes.";
    let n = u32::try_from(h.len()).unwrap();
    let data = vec![Data {
        at: 64,
        bytes: [h, b"record"].concat(),
    }];
    let found = |answer: Option<usize>| {
        let offset = answer.map_or(0, |k| u32::try_from(k).unwrap());
        vec![Value::I32(u32::from(answer.is_some())), Value::I32(offset)]
    };
    let searches = [
        ("find", vec![b'r'], __find(h, b'r')),
        ("find", vec![b'Q'], __find(h, b'Q')),
        ("find_last", vec![b'r'], __find_last(h, b'r')),
        ("find_two", vec![b'z', b'k'], __find_two(h, b'z', b'k')),
        (
            "find_last_two",
            vec![b'y', b'n'],
            __find_last_two(h, b'y', b'n'),
        ),
        (
            "find_three",
            vec![b'x', b'q', b';'],
            __find_three(h, b'x', b'q', b';'),
        ),
        (
            "find_last_three",
            vec![b'v', b'w', b'x'],
            __find_last_three(h, b'v', b'w', b'x'),
        ),
    ];
    let pair = vec![Type::I32; 2];
    for (name, bytes, answer) in searches {
        let mut arguments = vec![Value::I32(64), Value::I32(n)];
        arguments.extend(bytes.into_iter().map(|b| Value::I32(b.into())));
        let function = format!("memory.{name}");
        let (values, _) =
            self::laid(&function, &arguments, pair.clone(), data.clone())
                .unwrap();
        assert_eq!(values, found(answer), "{name}");
    }
    let arguments = [64, n, 64 + n, 6].map(Value::I32);
    let substring = "memory.find_substring";
    let (values, _) =
        self::laid(substring, &arguments, pair.clone(), data.clone()).unwrap();
    assert_eq!(values, found(__find_substring(h, b"record")));
    // A haystack past the end of linear memory traps.
    let arguments = [65_530, 8, 1].map(Value::I32);
    let stop = self::laid("memory.find", &arguments, pair, vec![]);
    assert_eq!(*stop.unwrap_err().kind(), ErrorKind::Interrupted);
    let region =
        |memory: &[u8], at: usize, k: usize| memory[at..at + k].to_vec();
    let arguments = [256, 64, 12].map(Value::I32);
    let (_, memory) =
        self::laid("memory.copy", &arguments, Vec::new(), data.clone())
            .unwrap();
    assert_eq!(region(&memory, 256, 12), h[..12]);
    let arguments = [65, 64, 5].map(Value::I32);
    let within = "memory.copy_within";
    let (_, memory) =
        self::laid(within, &arguments, Vec::new(), data.clone()).unwrap();
    assert_eq!(region(&memory, 64, 7), b"eeveryr");
    let arguments = [66, u32::from(b'z'), 3].map(Value::I32);
    let (_, memory) =
        self::laid("memory.fill", &arguments, Vec::new(), data.clone())
            .unwrap();
    assert_eq!(region(&memory, 64, 7), b"evzzz r");
    let mut same = data;
    same.push(Data {
        at: 512,
        bytes: [&h[..40], b"Z"].concat(),
    });
    for (a, b, length, answer) in [
        (64, 512, 40, 0),
        (64, 512, 41, i32::from(h[40]) - i32::from(b'Z')),
        (64, 70, 3, i32::from(b'e') - i32::from(b'r')),
        (64, 70, 0, 0),
    ] {
        let arguments = [a, b, length].map(Value::I32);
        let results = vec![Type::I32];
        let (values, _) =
            self::laid("memory.compare", &arguments, results, same.clone())
                .unwrap();
        assert_eq!(values, [Value::I32(answer.cast_unsigned())], "{length}");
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
#[expect(
    clippy::as_conversions,
    reason = "a fieldless enum casts to its discriminant"
)]
fn test_machine_vectors() {
    // The machine accelerates the vector set: each lane function writes its
    // answer at the address of parameter 0 or returns it, each slice function
    // takes its operation by its discriminant, and a lane past the lanes of a
    // vector traps.
    use ::polyasm_plugin_vector::{
        __i8x16_add, __i8x16_shuffle, __i32x4_extract_lane, __map_f32,
        __reduce_f64, __v128_any_true, __zip_f32, Binary, Unary,
    };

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
    assert_eq!(memory[128..144], bytes(__i8x16_add(a, b)));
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
    let lane = __i32x4_extract_lane(lanes, 3).cast_unsigned();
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
    let any = __v128_any_true([0, 1].map(|k| {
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
    assert_eq!(memory[128..144], bytes(__i8x16_shuffle(a, b, lanes)));
    shuffle[2].bytes[5] = 32;
    let stop =
        self::laid("vector.i8x16_shuffle", &arguments, Vec::new(), shuffle);
    assert_eq!(*stop.unwrap_err().kind(), ErrorKind::Interrupted);
    let words = |values: &[f32]| -> Vec<u8> {
        values.iter().flat_map(|each| each.to_le_bytes()).collect()
    };
    let (x, y) = ([1.5, -2.0, 0.25, 8.0], [3.0, 0.5, -4.0, 2.0]);
    let operations = [
        Binary::Add,
        Binary::Sub,
        Binary::Mul,
        Binary::Div,
        Binary::Min,
        Binary::Max,
        Binary::Copysign,
    ];
    for operation in operations {
        let data = vec![Data {
            at: 64,
            bytes: [words(&x), words(&y)].concat(),
        }];
        let code = u32::from(operation as u8);
        let arguments = [code, 128, 4, 64, 4, 80, 4].map(Value::I32);
        let (_, memory) =
            self::laid("vector.zip_f32", &arguments, Vec::new(), data).unwrap();
        let mut to = [0.0; 4];
        __zip_f32(operation, &mut to, &x, &y);
        assert_eq!(memory[128..144], words(&to), "{operation:?}");
        let doubles: Vec<u8> = [2.5_f64, -7.0, 9.25]
            .iter()
            .flat_map(|each| each.to_le_bytes())
            .collect();
        let data = vec![Data {
            at: 64,
            bytes: doubles,
        }];
        let arguments = [
            Value::I32(code),
            self::f64(1.0),
            Value::I32(64),
            Value::I32(3),
        ];
        let (values, _) =
            self::laid("vector.reduce_f64", &arguments, vec![Type::F64], data)
                .unwrap();
        let fold = __reduce_f64(operation, 1.0, &[2.5, -7.0, 9.25]);
        self::alike(&values, &[self::f64(fold)]);
    }
    let operations = [
        Unary::Abs,
        Unary::Neg,
        Unary::Sqrt,
        Unary::Ceil,
        Unary::Floor,
        Unary::Trunc,
        Unary::Nearest,
    ];
    for operation in operations {
        let data = vec![Data {
            at: 64,
            bytes: words(&y),
        }];
        let code = u32::from(operation as u8);
        let arguments = [code, 128, 4, 64, 4].map(Value::I32);
        let (_, memory) =
            self::laid("vector.map_f32", &arguments, Vec::new(), data).unwrap();
        let mut to = [0.0; 4];
        __map_f32(operation, &mut to, &y);
        assert_eq!(memory[128..144], words(&to), "{operation:?}");
    }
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
    // exponential of the math set within one unit in the last place of the
    // exponential of the host.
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
    let x = self::at(0, Type::F32);
    let mut exp =
        self::record(vec![x], vec![Type::F32], vec![Instruction::Trap]);
    exp.extension = Some(self::identity("math", "exp_f32"));
    records.push(exp);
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
    let edges = [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 89.0, -104.0];
    for x in (-1100..=900)
        .map(|k| f32::from(i16::try_from(k).unwrap()) / 10.0)
        .chain(edges)
    {
        let mut values = [Value::I32(0)];
        machine.enter(7, &[self::f32(x)], &mut values).unwrap();
        let [Value::F32(bits)] = values else {
            panic!("{values:?}")
        };
        let (answer, exp) = (f32::from_bits(bits), x.exp());
        let ulps = bits.abs_diff(exp.to_bits());
        assert!(
            ulps <= 1 || (answer.is_nan() && exp.is_nan()),
            "exp({x}) = {answer}, {exp}"
        );
    }
}

#[test]
fn test_machine_native_waves() {
    // The native code of the LLVM frontend spells the binary32 sine and
    // cosine of the math set within two units in the last place of the sine
    // and the cosine of the host, alone and inside a loop that calls both
    // and the exponential over linear memory, over arguments near zero, near
    // multiples of pi, from 2^20 on, at the largest binary32 values, infinity
    // and NaN.
    let [n, k, four, one, done, at] =
        [0, 1, 2, 3, 4, 5].map(|it| self::at(it, Type::I32));
    let [x, sine, cosine, exp] = [6, 7, 8, 9].map(|it| self::at(it, Type::F32));
    let access = |offset| self::access(at, offset, Bytes::Four, false);
    let call = |record, to| Instruction::Call {
        record,
        arguments: vec![x],
        results: vec![to],
    };
    let body = vec![
        self::constant(k, Value::I32(0)),
        self::constant(four, Value::I32(4)),
        self::constant(one, Value::I32(1)),
        Instruction::Label(Label(0)),
        Instruction::Compare {
            op: Compare::Eq,
            to: done,
            a: k,
            b: n,
        },
        Instruction::Branch {
            condition: done,
            to: Label(1),
        },
        self::binary(Binary::Mul, at, k, four),
        Instruction::Load {
            to: x,
            access: access(1024),
            signed: false,
        },
        call(1, sine),
        call(2, cosine),
        call(3, exp),
        Instruction::Store {
            from: sine,
            access: access(2048),
        },
        Instruction::Store {
            from: exp,
            access: access(4096),
        },
        Instruction::Store {
            from: cosine,
            access: access(3072),
        },
        self::binary(Binary::Add, k, k, one),
        Instruction::Jump(Label(0)),
        Instruction::Label(Label(1)),
        Instruction::Return(Vec::new()),
    ];
    let mut records = vec![self::record(vec![n], Vec::new(), body)];
    for name in ["sin_f32", "cos_f32", "exp_f32"] {
        let trap = vec![Instruction::Trap];
        let mut record = self::record(vec![x], vec![Type::F32], trap);
        record.extension = Some(self::identity("math", name));
        records.push(record);
    }
    let edges = [
        0.0,
        -0.0,
        1e-30,
        ::core::f32::consts::PI,
        -::core::f32::consts::TAU,
        355.0,
        103_993.0,
        1_048_575.9,
        1_048_576.0,
        -3e9,
        1e20,
        f32::MAX,
        f32::MIN,
        f32::NAN,
        f32::INFINITY,
        f32::NEG_INFINITY,
    ];
    let inputs: Vec<_> = (-500..=500)
        .map(|it| f32::from(i16::try_from(it).unwrap()) * 0.37)
        .chain(edges)
        .collect();
    let mut program = self::program(records);
    let bytes = inputs[985..].iter().flat_map(|it| it.to_le_bytes());
    program.data = vec![Data {
        at: 1024,
        bytes: bytes.collect(),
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
    let near = |answer: f32, want: f32| {
        let ulps = answer.to_bits().abs_diff(want.to_bits());
        ulps <= 2 || (answer.is_nan() && want.is_nan())
    };
    for &x in &inputs {
        for (record, want) in [(1, x.sin()), (2, x.cos())] {
            let mut values = [Value::I32(0)];
            machine.enter(record, &[self::f32(x)], &mut values).unwrap();
            let [Value::F32(bits)] = values else {
                panic!("{values:?}")
            };
            let answer = f32::from_bits(bits);
            assert!(near(answer, want), "{record} {x} = {answer}, {want}");
        }
    }
    for count in [32_u16, 29] {
        let arguments = [Value::I32(count.into())];
        machine.enter(0, &arguments, &mut []).unwrap();
        let memory = machine.memory();
        let laid = &inputs[985..985 + usize::from(count)];
        for (i, &x) in laid.iter().enumerate() {
            let wants = [(2048, x.sin()), (3072, x.cos()), (4096, x.exp())];
            for (offset, want) in wants {
                let at = offset + 4 * i;
                let bytes = memory[at..at + 4].try_into().unwrap();
                let answer = f32::from_le_bytes(bytes);
                assert!(near(answer, want), "{count} {i} {x}: {answer}");
            }
        }
    }
}

#[test]
fn test_machine_native_power() {
    // The native code of the LLVM frontend spells the binary32 power of the
    // math set within one unit in the last place of the power of the host,
    // alone and inside a loop over linear memory, over bases from zero past
    // one and below zero, whole, odd and broken exponents, answers past the
    // binary32 range, zero, infinity and NaN.
    let [n, k, four, one, done, at] =
        [0, 1, 2, 3, 4, 5].map(|it| self::at(it, Type::I32));
    let [x, y, power] = [6, 7, 8].map(|it| self::at(it, Type::F32));
    let access = |offset| self::access(at, offset, Bytes::Four, false);
    let body = vec![
        self::constant(k, Value::I32(0)),
        self::constant(four, Value::I32(4)),
        self::constant(one, Value::I32(1)),
        Instruction::Label(Label(0)),
        Instruction::Compare {
            op: Compare::Eq,
            to: done,
            a: k,
            b: n,
        },
        Instruction::Branch {
            condition: done,
            to: Label(1),
        },
        self::binary(Binary::Mul, at, k, four),
        Instruction::Load {
            to: x,
            access: access(1024),
            signed: false,
        },
        Instruction::Load {
            to: y,
            access: access(2048),
            signed: false,
        },
        Instruction::Call {
            record: 1,
            arguments: vec![x, y],
            results: vec![power],
        },
        Instruction::Store {
            from: power,
            access: access(3072),
        },
        self::binary(Binary::Add, k, k, one),
        Instruction::Jump(Label(0)),
        Instruction::Label(Label(1)),
        Instruction::Return(Vec::new()),
    ];
    let trap = vec![Instruction::Trap];
    let mut pow = self::record(vec![x, y], vec![Type::F32], trap);
    pow.extension = Some(self::identity("math", "pow_f32"));
    let mut program =
        self::program(vec![self::record(vec![n], Vec::new(), body), pow]);
    let (inf, nan) = (f32::INFINITY, f32::NAN);
    let bases = [0.0, -0.0, 1e-40, 0.3, 1.0, -1.0, 2.0, 3.5, -2.0, 1e30];
    let exponents = [0.0, 0.5, 3.0, -2.0, -0.5, 7.25, 150.0, -150.0, inf];
    let pairs: Vec<_> = (bases.into_iter().chain([inf, -inf, nan]))
        .flat_map(|a| {
            exponents
                .into_iter()
                .chain([-inf, nan])
                .map(move |b| (a, b))
        })
        .collect();
    let laid = |side: fn(&(f32, f32)) -> f32| {
        pairs.iter().map(side).flat_map(f32::to_le_bytes).collect()
    };
    program.data = vec![
        Data {
            at: 1024,
            bytes: laid(|it| it.0),
        },
        Data {
            at: 2048,
            bytes: laid(|it| it.1),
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
    let near = |answer: f32, want: f32| {
        let ulps = answer.to_bits().abs_diff(want.to_bits());
        ulps <= 1 || (answer.is_nan() && want.is_nan())
    };
    let grid = (0..=64_u8).flat_map(|a| {
        (0..=32_u8)
            .map(move |b| (f32::from(a) / 16.0, f32::from(b) / 4.0 - 4.0))
    });
    for (a, b) in grid.chain(pairs.iter().copied()) {
        let mut values = [Value::I32(0)];
        machine
            .enter(1, &[self::f32(a), self::f32(b)], &mut values)
            .unwrap();
        let [Value::F32(bits)] = values else {
            panic!("{values:?}")
        };
        let (answer, want) = (f32::from_bits(bits), a.powf(b));
        assert!(near(answer, want), "pow({a}, {b}) = {answer}, {want}");
    }
    for count in [pairs.len(), 29] {
        let arguments = [Value::I32(u32::try_from(count).unwrap())];
        machine.enter(0, &arguments, &mut []).unwrap();
        let memory = machine.memory();
        for (i, &(a, b)) in pairs[..count].iter().enumerate() {
            let at = 3072 + 4 * i;
            let bytes = memory[at..at + 4].try_into().unwrap();
            let answer = f32::from_le_bytes(bytes);
            assert!(near(answer, a.powf(b)), "{count} pow({a}, {b}): {answer}");
        }
    }
}

#[test]
fn test_machine_native_memory() {
    // The native code of the LLVM frontend spells each function of the
    // memory set as vector code, inside a record that calls it too, with zero
    // engines of the machine: every search answers as the fallback over
    // haystacks of runs of 32 bytes and shorter ones, in the middle and at
    // the end of linear memory, a region past the end traps, a copy of zero
    // bytes past the end returns, and the copies,
    // the fill and the comparison write and answer as the fallbacks do, the
    // copies and the fill over short and long regions, the comparison over
    // runs of 256 bytes, the ones between the first and the last among them,
    // the last run over bytes before it, and their rest as well.
    use ::polyasm_plugin_memory::{
        __compare, __find, __find_last, __find_last_three, __find_last_two,
        __find_substring, __find_three, __find_two,
    };

    let r = |k| self::at(k, Type::I32);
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
            let trap = vec![Instruction::Trap];
            let mut record = self::record(parameters, results, trap);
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
    let (n, tail) = (h.len(), 65_536 - 20);
    let mut program = self::program(records);
    program.data = vec![
        Data {
            at: 64,
            bytes: [h, b"record"].concat(),
        },
        Data {
            at: 512,
            bytes: [&h[..40], b"Z"].concat(),
        },
        Data {
            at: u64::try_from(tail).unwrap(),
            bytes: h[..20].to_vec(),
        },
        Data {
            at: 1024,
            bytes: b"every rXcord".to_vec(),
        },
    ];
    // Five runs of 300 bytes past 2048, the last three differing from the
    // first at byte 200, 70 and 290.
    let run: Vec<u8> =
        (0..300_u16).map(|i| (i % 251).to_le_bytes()[0]).collect();
    for (k, at) in [(0, 300), (1, 300), (2, 200), (3, 70), (4, 290)] {
        let mut bytes = run.clone();
        if k > 1 {
            bytes[at] ^= 0x80;
        }
        program.data.push(Data {
            at: 2048 + 512 * k,
            bytes,
        });
    }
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
    let found = |answer: Option<usize>| {
        [
            Value::I32(u32::from(answer.is_some())),
            word(answer.unwrap_or(0)),
        ]
    };
    let memory = machine.memory().to_vec();
    let mut values = [Value::I32(0); 2];
    let spans = [(64, n), (64, 20), (70, 7), (tail, 20), (tail + 5, 15)];
    for (at, length) in spans.into_iter().chain([(64, 0)]) {
        let haystack = &memory[at..at + length];
        let searches: [(u32, &[u8], Option<usize>); 8] = [
            (0, b"r", __find(haystack, b'r')),
            (0, b"Q", __find(haystack, b'Q')),
            (1, b"r", __find_last(haystack, b'r')),
            (2, b"zk", __find_two(haystack, b'z', b'k')),
            (3, b"yn", __find_last_two(haystack, b'y', b'n')),
            (4, b"xq;", __find_three(haystack, b'x', b'q', b';')),
            (5, b"vwx", __find_last_three(haystack, b'v', b'w', b'x')),
            (11, b"e", __find(haystack, b'e')),
        ];
        for (record, bytes, answer) in searches {
            let mut arguments = vec![word(at), word(length)];
            arguments.extend(bytes.iter().map(|&b| Value::I32(b.into())));
            machine.enter(record, &arguments, &mut values).unwrap();
            assert_eq!(values, found(answer), "{record} {at} {length}");
        }
        let needles = [(64 + n, 6), (64 + n, 0), (64 + n, 1), (64, n)];
        let words = [(1024, 12), (1030, 6), (1027, 9)];
        for (needle, size) in needles.into_iter().chain(words) {
            let arguments = [at, length, needle, size].map(word);
            machine.enter(6, &arguments, &mut values).unwrap();
            let answer = __find_substring(haystack, &memory[needle..][..size]);
            assert_eq!(values, found(answer), "{at} {length} {size}");
        }
    }
    let stop = machine.enter(0, &[65_530, 8, 1].map(word), &mut values);
    assert_eq!(*stop.unwrap_err().kind(), ErrorKind::Interrupted);
    let mut answer = [Value::I32(0)];
    let pairs = [(64, 512, 40), (64, 512, 41), (64, 70, 3), (tail, 64, 20)];
    let runs = [
        (2048, 2560, 300),
        (2048, 2560, 129),
        (2048, 3072, 300),
        (2048, 3072, 256),
        (2048, 3072, 140),
        (2048, 3072, 128),
        (2048, 3584, 300),
        (2051, 3587, 297),
        (2048, 4096, 300),
        (2048, 4096, 291),
        (2048, 4096, 290),
        (2048, 2560, 600),
        (2048, 2560, 812),
        (2051, 2563, 710),
    ];
    let pairs = pairs.into_iter().chain(runs);
    for (a, b, length) in pairs.chain([(tail + 4, 70, 16), (64, 70, 0)]) {
        let arguments = [a, b, length].map(word);
        machine.enter(7, &arguments, &mut answer).unwrap();
        // SAFETY: both regions lie inside the copy of linear memory.
        let expected = unsafe {
            __compare(memory[a..].as_ptr(), memory[b..].as_ptr(), length)
        };
        assert_eq!(answer, [Value::I32(expected.cast_unsigned())]);
    }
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
    machine
        .enter(8, &[70_000, 64, 0].map(word), &mut [])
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
fn test_machine_native_matrix() {
    // The native code of the LLVM frontend spells each product of the matrix
    // set as vector code, alone and inside a record that calls it, with zero
    // engines of the machine: the binary32 and the 32-bit integer products
    // write the bits of the fallbacks, over values whose sums stay exact in
    // every order, over rows longer than one block, a depth of zero, row
    // counts off the rows summed at once, rows of fewer columns than the
    // narrow bound, a depth past one panel read straight and copied, rows
    // past one band, rows that share cells of `c`, columns and a depth that
    // fill one line through the second copy of the paths and a depth past it
    // through the first, few rows over more runs than half a block of the
    // short path holds, two and four columns whose rows of `b` follow each
    // other over depths from below four folded vectors to past them, the last
    // vector whole or masked, eight columns over nine rows folded two rows of
    // `b` a vector and over 64 and 65 rows from a run of `b` off its line, one
    // row and one column of a depth of one, seven and eight rows of one line
    // of columns at most summed straight over a depth past one panel and a
    // whole line, eight rows over rows of `b` off a line that share one place,
    // a multiple of the bytes of the sets of the cache apart, copied into the
    // frame, two and three rows of more than one line of columns and two at
    // most summed through the tiles from a run of `b` off its line, four
    // rows of half a line of columns written in plain stores, and a shape
    // whose rows reach past their slice traps.
    use ::polyasm_plugin_matrix::{__gemm_f32, __gemm_i32, Shape};

    let r = |k| self::at(k, Type::I32);
    let parameters: Vec<_> = (0..7).map(r).collect();
    let products = ["gemm_f32", "gemm_i32"].map(|name| {
        let trap = vec![Instruction::Trap];
        let mut record = self::record(parameters.clone(), vec![], trap);
        record.extension = Some(self::identity("matrix", name));
        record
    });
    let call = vec![
        Instruction::Call {
            record: 0,
            arguments: parameters.clone(),
            results: vec![],
        },
        Instruction::Return(vec![]),
    ];
    let mut records = products.to_vec();
    records.push(self::record(parameters, vec![], call));
    let shape = |rows, depth| Shape {
        rows,
        columns: 37,
        depth,
        strides: [7, 40, 41],
    };
    let narrow = |rows, columns, depth, strides| Shape {
        rows,
        columns,
        depth,
        strides,
    };
    let shapes = [
        shape(3, 5),
        shape(3, 0),
        shape(4, 5),
        narrow(6, 3, 3, [3, 5, 4]),
        narrow(6, 9, 3, [3, 10, 20]),
        narrow(5, 1, 4, [4, 1, 1]),
        narrow(9, 5, 130, [0, 1, 5]),
        narrow(300, 5, 3, [0, 1, 0]),
        narrow(16, 5, 130, [0, 1, 0]),
        narrow(64, 5, 130, [0, 1, 5]),
        narrow(5, 1, 20, [20, 1, 1]),
        narrow(2, 66, 2, [2, 66, 66]),
        narrow(5, 4, 9, [9, 4, 4]),
        narrow(3, 4, 21, [21, 4, 4]),
        narrow(7, 2, 19, [19, 2, 2]),
        narrow(2, 2, 40, [40, 2, 2]),
        narrow(1, 1, 1, [1, 1, 1]),
        narrow(7, 7, 130, [0, 1, 7]),
        narrow(8, 16, 5, [5, 16, 16]),
        narrow(9, 8, 3, [3, 8, 8]),
        narrow(64, 8, 3, [3, 8, 0]),
        narrow(8, 37, 130, [0, 0, 37]),
        narrow(2, 24, 8, [8, 24, 24]),
        narrow(3, 20, 9, [9, 20, 20]),
        narrow(4, 8, 6, [6, 9, 8]),
        narrow(65, 8, 3, [3, 8, 0]),
    ];
    let words = shapes.iter().flat_map(|each| {
        let Shape {
            rows,
            columns,
            depth,
            strides,
        } = *each;
        [rows, columns, depth].into_iter().chain(strides)
    });
    let words = words.map(|word| u32::try_from(word).unwrap());
    let a: Vec<_> = (0..200_u16).map(|k| f32::from(k % 9) - 4.0).collect();
    let b: Vec<_> = (0..200_u16).map(|k| 3.0 - f32::from(k % 7)).collect();
    let (c, wrap) = (vec![9.0_f32; 320], 0x0123_4567_u32);
    let x: Vec<_> = (0..200_u32).map(|k| k.wrapping_mul(wrap)).collect();
    let y: Vec<_> = (0..200_u32).map(|k| wrap.wrapping_sub(k)).collect();
    let x: Vec<_> = x.into_iter().map(u32::cast_signed).collect();
    let y: Vec<_> = y.into_iter().map(u32::cast_signed).collect();
    let bytes = |values: Vec<[u8; 4]>| values.concat();
    let mut program = self::program(records);
    program.data = [
        (512, bytes(words.map(u32::to_le_bytes).collect())),
        (1152, bytes(a.iter().map(|it| it.to_le_bytes()).collect())),
        (2048, bytes(b.iter().map(|it| it.to_le_bytes()).collect())),
        (4096, bytes(c.iter().map(|it| it.to_le_bytes()).collect())),
        (8192, bytes(x.iter().map(|it| it.to_le_bytes()).collect())),
        (9216, bytes(y.iter().map(|it| it.to_le_bytes()).collect())),
        (12288, bytes(vec![[7; 4]; 320])),
    ]
    .map(|(at, bytes)| Data { at, bytes })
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
    let slices = |shape, (a, b, c)| [shape, a, 200, b, 200, c, 320];
    let cells = |memory: &[u8], at: usize| {
        let words = memory[at..at + 1280].chunks(4);
        words
            .map(|it| it.try_into().unwrap())
            .collect::<Vec<[u8; 4]>>()
    };
    let mut expected = c.clone();
    let calls = [(2, 0), (0, 1), (0, 0), (0, 3), (2, 4), (0, 5), (0, 6)];
    let more = [(2, 7), (0, 8), (0, 9), (2, 10), (0, 11), (0, 12), (2, 13)];
    let more = more.into_iter().chain([(0, 14), (2, 15), (0, 16), (2, 17)]);
    let more = more.chain([(0, 18), (2, 19), (0, 20), (2, 21)]);
    let more = more.chain([(0, 22), (2, 23), (0, 24), (0, 25)]);
    for (record, shape) in calls.into_iter().chain(more) {
        let at = 512 + 24 * u32::try_from(shape).unwrap();
        let (skew, bat) =
            (usize::from(shape >= 20), 2048 + 4 * u32::from(shape >= 20));
        let arguments = slices(at, (1152, bat, 4096)).map(Value::I32);
        machine.enter(record, &arguments, &mut []).unwrap();
        __gemm_f32(shapes[shape], &a, &b[skew..], &mut expected);
        let held = cells(machine.memory(), 4096).into_iter();
        let held = held.map(|it| f32::from_le_bytes(it).to_bits());
        let expected = expected.iter().map(|it| it.to_bits());
        assert!(held.eq(expected), "{record} {shape}");
    }
    let mut expected = vec![0x0707_0707; 320];
    for shape in [0, 17] {
        let at = 512 + 24 * u32::try_from(shape).unwrap();
        let arguments = slices(at, (8192, 9216, 12288)).map(Value::I32);
        machine.enter(1, &arguments, &mut []).unwrap();
        __gemm_i32(shapes[shape], &x, &y, &mut expected);
        let held = cells(machine.memory(), 12288).into_iter();
        assert!(held.map(i32::from_le_bytes).eq(expected.iter().copied()));
    }
    let arguments = [560, 1152, 21, 2048, 200, 4096, 320].map(Value::I32);
    let stop = machine.enter(0, &arguments, &mut []);
    assert_eq!(*stop.unwrap_err().kind(), ErrorKind::Interrupted);
}

#[test]
fn test_machine_native_matrix_stream() {
    // The native code of the LLVM frontend spells a product of the matrix set
    // whose `b` spans two MiB or more, of one row in passes over a few rows of
    // `b` and of eight rows over panels of `b` copied into the frame, and of
    // four rows over eight runs of a `b` one element off its line, its first
    // run ending on a line, and one binary64 row whose last vectors of
    // columns run under masks, and each writes the bits of the fallback over
    // values whose sums stay exact in every order.
    use ::polyasm_plugin_matrix::{__gemm_f32, __gemm_f64, Shape};

    let parameters: Vec<_> = (0..7).map(|k| self::at(k, Type::I32)).collect();
    let records = ["gemm_f32", "gemm_f64"].map(|name| {
        let trap = vec![Instruction::Trap];
        let mut record = self::record(parameters.clone(), vec![], trap);
        record.extension = Some(self::identity("matrix", name));
        record
    });
    let wide = [[1, 200, 2700, 2700, 0, 200], [8, 200, 2700, 0, 0, 200]];
    let thin = [[4, 256, 1, 0, 256, 256], [1, 100, 2700, 2700, 0, 100]];
    let shapes = [wide[0], wide[1], thin[0], thin[1]];
    let flat = shapes.iter().flatten();
    let words = flat.map(|&it| u32::try_from(it).unwrap());
    let a: Vec<_> = (0..2700_u16).map(|k| f32::from(k % 9) - 4.0).collect();
    let b: Vec<_> = (0..300_u16).map(|k| 3.0 - f32::from(k % 7)).collect();
    let x: Vec<_> = a.iter().map(|&it| f64::from(it)).collect();
    let y: Vec<_> = b[..100].iter().map(|&it| f64::from(it)).collect();
    let bytes = |values: Vec<[u8; 4]>| values.concat();
    let mut program = self::program(records.to_vec());
    program.data = [
        (512, bytes(words.map(u32::to_le_bytes).collect())),
        (1024, bytes(a.iter().map(|it| it.to_le_bytes()).collect())),
        (16384, bytes(b.iter().map(|it| it.to_le_bytes()).collect())),
        (32768, x.iter().flat_map(|it| it.to_le_bytes()).collect()),
        (55296, y.iter().flat_map(|it| it.to_le_bytes()).collect()),
    ]
    .map(|(at, bytes)| Data { at, bytes })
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
    let mut expected = vec![0.0_f32; 1600];
    for (k, [rows, columns, depth, across, down, to]) in (0..).zip(shapes) {
        let (at, skew) = (512 + 24 * k, u32::from(k == 2));
        let (b_at, b_count) = (16384 + 4 * skew, 300 - skew);
        let arguments = [at, 1024, 2700, b_at, b_count, 20480, 1600];
        let arguments = arguments.map(Value::I32);
        machine.enter(0, &arguments, &mut []).unwrap();
        let shape = Shape {
            rows,
            columns,
            depth,
            strides: [across, down, to],
        };
        __gemm_f32(shape, &a, &b[usize::from(k == 2)..], &mut expected);
        let held = machine.memory()[20480..26880].chunks(4);
        let held = held.map(|it| u32::from_le_bytes(it.try_into().unwrap()));
        assert!(held.eq(expected.iter().map(|it| it.to_bits())), "{k}");
    }
    let arguments = [584, 32768, 2700, 55296, 100, 57344, 100];
    let arguments = arguments.map(Value::I32);
    machine.enter(1, &arguments, &mut []).unwrap();
    let shape = Shape {
        rows: 1,
        columns: 100,
        depth: 2700,
        strides: [2700, 0, 100],
    };
    let mut expected = vec![0.0_f64; 100];
    __gemm_f64(shape, &x, &y, &mut expected);
    let held = machine.memory()[57344..58144].chunks(8);
    let held = held.map(|it| u64::from_le_bytes(it.try_into().unwrap()));
    assert!(held.eq(expected.iter().map(|it| it.to_bits())));
}

#[test]
fn test_machine_native_matrix_tiles() {
    // The native code of the LLVM frontend spells a product of floats of the
    // matrix set of four rows or more over columns of three vectors of a line
    // or more, and of fewer rows over two vectors of a line at most through
    // its thin tiles, its `b` and `c` on the bounds of lines or one element
    // past them, through its narrow and wide tiles: bands of eight, four, two
    // and one rows, and of five or three rows where one row would be left
    // past bands of four or two, whole runs and the masked last run, near and
    // far (`b` of 1 MiB or more, its rows one place), and the last columns of
    // a quarter of a vector at most in groups of 32 rows, past three vectors
    // or more among them, and of half of one in groups of 16 rows, the last
    // group short, or over a depth of eight vectors or more as dot products
    // of its columns turned into the frame, three and four of them, the last
    // of an odd count of rows twice, and each writes the bits of the fallback
    // over values whose sums stay exact in every order.
    use ::polyasm_plugin_matrix::{__gemm_f32, __gemm_f64, Shape};

    let parameters: Vec<_> = (0..7).map(|k| self::at(k, Type::I32)).collect();
    let products = ["gemm_f32", "gemm_f64"].map(|name| {
        let trap = vec![Instruction::Trap];
        let mut record = self::record(parameters.clone(), vec![], trap);
        record.extension = Some(self::identity("matrix", name));
        record
    });
    let shapes = [
        [15, 100, 20, 20, 100, 100],
        [9, 64, 7, 7, 64, 64],
        [8, 200, 2700, 0, 0, 200],
        [12, 40, 5, 5, 40, 40],
        [12, 50, 5, 5, 50, 50],
        [66, 64, 5, 5, 64, 64],
        [15, 100, 19, 20, 100, 100],
        [40, 68, 6, 6, 68, 68],
        [33, 34, 2, 1, 34, 34],
        [17, 36, 5, 1, 36, 36],
        [18, 72, 9, 9, 72, 72],
        [40, 25, 9, 0, 25, 25],
        [33, 52, 7, 0, 52, 52],
        [9, 136, 7, 7, 136, 136],
        [9, 72, 3, 3, 72, 72],
        [2, 32, 8, 8, 32, 32],
        [3, 24, 5, 5, 24, 24],
        [17, 12, 70, 70, 12, 12],
        [16, 11, 64, 64, 11, 11],
    ];
    let words = shapes
        .iter()
        .flatten()
        .map(|&it| u32::try_from(it).unwrap());
    let a: Vec<_> = (0..2700_u16).map(|k| f32::from(k % 9) - 4.0).collect();
    let b: Vec<_> = (0..2000_u16).map(|k| 3.0 - f32::from(k % 7)).collect();
    let x: Vec<_> = a[..60].iter().map(|&it| f64::from(it)).collect();
    let y: Vec<_> = b[..250].iter().map(|&it| f64::from(it)).collect();
    let deep: Vec<_> = a[..1190].iter().map(|&it| f64::from(it)).collect();
    let turned: Vec<_> = b[..840].iter().map(|&it| f64::from(it)).collect();
    let bytes = |values: Vec<Vec<u8>>| values.concat();
    let le = |it: &f32| it.to_le_bytes().to_vec();
    let wide = |it: &f64| it.to_le_bytes().to_vec();
    let mut program = self::program(products.to_vec());
    program.data = [
        (
            512,
            bytes(words.map(|it| it.to_le_bytes().to_vec()).collect()),
        ),
        (1024, bytes(a.iter().map(le).collect())),
        (16384, bytes(b.iter().map(le).collect())),
        (40960, bytes(x.iter().map(wide).collect())),
        (45056, bytes(y.iter().map(wide).collect())),
        (90112, bytes(deep.iter().map(wide).collect())),
        (100352, bytes(turned.iter().map(wide).collect())),
    ]
    .map(|(at, bytes)| Data { at, bytes })
    .to_vec();
    program.pages = 2;
    let mut machine = HostMachine::try_from(&program).unwrap();
    let mut machines: [&mut dyn Machine; 1] = [&mut machine];
    let compile = Compile {
        program: &program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    };
    LlvmFrontend.target(&(), compile).unwrap();
    let mut cells = vec![0.0_f64; 204];
    let (mut expected, mut wider) = (vec![0.0_f32; 4224], vec![0.0_f64; 1200]);
    for (k, [rows, columns, depth, across, down, to]) in (0..).zip(shapes) {
        let shape = Shape {
            rows,
            columns,
            depth,
            strides: [across, down, to],
        };
        let at = 512 + 24 * k;
        let (record, arguments) = match k {
            3 | 4 | 8 | 9 | 11 | 14 => {
                (1, [at, 40960, 60, 45056, 250, 49152, 1200])
            }
            6 => (0, [at, 1024, 2700, 16388, 1999, 65540, 4223]),
            17 | 18 => (1, [at, 90112, 1190, 100352, 840, 108544, 204]),
            _ => (0, [at, 1024, 2700, 16384, 2000, 65536, 4224]),
        };
        machine
            .enter(record, &arguments.map(Value::I32), &mut [])
            .unwrap();
        let memory = machine.memory();
        if k >= 17 {
            __gemm_f64(shape, &deep, &turned, &mut cells);
            let held = memory[108544..110176].chunks(8);
            let held =
                held.map(|it| u64::from_le_bytes(it.try_into().unwrap()));
            assert!(held.eq(cells.iter().map(|it| it.to_bits())), "{k}");
        } else if record == 1 {
            __gemm_f64(shape, &x, &y, &mut wider);
            let held = memory[49152..58752].chunks(8);
            let held =
                held.map(|it| u64::from_le_bytes(it.try_into().unwrap()));
            assert!(held.eq(wider.iter().map(|it| it.to_bits())), "{k}");
        } else {
            let off = usize::from(k == 6);
            __gemm_f32(shape, &a, &b[off..], &mut expected[off..]);
            let held = memory[65536..82432].chunks(4);
            let held =
                held.map(|it| u32::from_le_bytes(it.try_into().unwrap()));
            assert!(held.eq(expected.iter().map(|it| it.to_bits())), "{k}");
        }
    }
}

#[test]
fn test_machine_native_dot() {
    // The native code of the LLVM frontend spells each dot product of the
    // matrix set as vector code, alone and inside a record that calls it,
    // with zero engines of the machine: the four element types answer the
    // bits of the fallbacks over values whose sums stay exact in every order,
    // over counts from zero through the runs of every chain and their masked
    // ends and slices of two counts, long slices off a line among them,
    // binary64 slices of 3200, 16400 and 65600 elements on and off a line
    // past the first and the second level of the cache, and a slice past the
    // end of linear memory traps.
    use ::polyasm_plugin_matrix::{__dot_f32, __dot_f64, __dot_i32, __dot_i64};

    let parameters: Vec<_> = (0..4).map(|k| self::at(k, Type::I32)).collect();
    let types = [Type::F32, Type::F64, Type::I32, Type::I64];
    let names = ["dot_f32", "dot_f64", "dot_i32", "dot_i64"];
    let mut records: Vec<_> = (names.iter().zip(types))
        .map(|(name, ty)| {
            let trap = vec![Instruction::Trap];
            let mut record = self::record(parameters.clone(), vec![ty], trap);
            record.extension = Some(self::identity("matrix", name));
            record
        })
        .collect();
    let sum = self::at(4, Type::F32);
    let call = vec![
        Instruction::Call {
            record: 0,
            arguments: parameters.clone(),
            results: vec![sum],
        },
        Instruction::Return(vec![sum]),
    ];
    records.push(self::record(parameters, vec![Type::F32], call));
    let a: Vec<_> = (0..1100_u16).map(|k| f32::from(k % 9) - 4.0).collect();
    let b: Vec<_> = (0..1100_u16).map(|k| 3.0 - f32::from(k % 7)).collect();
    let (c, d): (Vec<_>, Vec<_>) = a
        .iter()
        .zip(&b)
        .map(|(&x, &y)| (f64::from(x), f64::from(y)))
        .unzip();
    let wrap = 0x0123_4567_u32;
    let x: Vec<_> = (0..1100_u32).map(|k| k.wrapping_mul(wrap)).collect();
    let y: Vec<_> = (0..1100_u32).map(|k| wrap.wrapping_sub(k)).collect();
    let x: Vec<_> = x.into_iter().map(u32::cast_signed).collect();
    let y: Vec<_> = y.into_iter().map(u32::cast_signed).collect();
    let (z, w): (Vec<_>, Vec<_>) = x
        .iter()
        .zip(&y)
        .map(|(&x, &y)| {
            ((i64::from(x) << 21) ^ i64::from(y), i64::from(y) << 9)
        })
        .unzip();
    let mut program = self::program(records);
    program.data = [
        (1024, a.iter().flat_map(|it| it.to_le_bytes()).collect()),
        (5632, b.iter().flat_map(|it| it.to_le_bytes()).collect()),
        (10240, c.iter().flat_map(|it| it.to_le_bytes()).collect()),
        (19456, d.iter().flat_map(|it| it.to_le_bytes()).collect()),
        (28672, x.iter().flat_map(|it| it.to_le_bytes()).collect()),
        (33280, y.iter().flat_map(|it| it.to_le_bytes()).collect()),
        (37888, z.iter().flat_map(|it| it.to_le_bytes()).collect()),
        (47104, w.iter().flat_map(|it| it.to_le_bytes()).collect()),
    ]
    .map(|(at, bytes)| Data { at, bytes })
    .to_vec();
    let starts: [[u32; 2]; 3] =
        [[65_536, 91_136], [131_072, 262_272], [524_288, 1_114_112]];
    let long = [3200, 16_400, 65_600].map(|count| {
        [9, 7].map(|period| {
            let it = (0..count).map(|k: u32| f64::from(k % period) - 4.0);
            it.collect::<Vec<_>>()
        })
    });
    for (&at, values) in starts.iter().flatten().zip(long.iter().flatten()) {
        let bytes = values.iter().flat_map(|it| it.to_le_bytes()).collect();
        let at = u64::from(at);
        program.data.push(Data { at, bytes });
    }
    program.pages = 26;
    let mut machine = HostMachine::try_from(&program).unwrap();
    let mut machines: [&mut dyn Machine; 1] = [&mut machine];
    let compile = Compile {
        program: &program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    };
    LlvmFrontend.target(&(), compile).unwrap();
    let counts = [0, 1, 7, 8, 13, 31, 32, 33, 64, 65, 100, 128, 300, 1100];
    let pairs = counts.map(|n| (n, n)).into_iter();
    let pairs = pairs.chain([(200, 300), (300, 129), (65, 64)]);
    for (n, m, s) in pairs.flat_map(|(n, m)| [(n, m, 0), (n, m, 1)]) {
        let (s, z) = (s.min(n.min(m)), &z);
        let expected = [
            self::f32(__dot_f32(&a[s..n], &b[s..m])),
            self::f64(__dot_f64(&c[s..n], &d[s..m])),
            Value::I32(__dot_i32(&x[s..n], &y[s..m]).cast_unsigned()),
            Value::I64(__dot_i64(&z[s..n], &w[s..m]).cast_unsigned()),
        ];
        let at = [(1024, 5632), (10240, 19456), (28672, 33280), (37888, 47104)];
        let records = (0..4).zip(at).chain([(4, (1024, 5632))]);
        for (record, (pa, pb)) in records {
            let k = usize::try_from(record % 4).unwrap();
            // the slices start `s` elements past their bounds
            let skip = u32::try_from(s << (2 + k % 2)).unwrap();
            let counts = [n, m].map(|it| u32::try_from(it - s).unwrap());
            let arguments = [pa + skip, counts[0], pb + skip, counts[1]];
            let arguments = arguments.map(Value::I32);
            let mut values = [Value::I32(0)];
            machine.enter(record, &arguments, &mut values).unwrap();
            assert_eq!(values, [expected[k]], "{record} {n} {m} {s}");
        }
    }
    let pairs = starts.iter().zip(&long);
    for ((&[x, y], [c, d]), s) in pairs.flat_map(|it| [(it, 0), (it, 1)]) {
        let (c, d) = (&c[s..], &d[s..]);
        let skip = u32::try_from(8 * s).unwrap();
        let count = u32::try_from(c.len()).unwrap();
        let arguments = [x + skip, count, y + skip, count];
        let mut values = [Value::I32(0)];
        machine
            .enter(1, &arguments.map(Value::I32), &mut values)
            .unwrap();
        assert_eq!(values, [self::f64(__dot_f64(c, d))], "long {x} {s}");
    }
    let arguments = [1_703_000, 300, 4096, 300].map(Value::I32);
    let stop = machine.enter(0, &arguments, &mut [Value::I32(0)]);
    assert_eq!(*stop.unwrap_err().kind(), ErrorKind::Interrupted);
}

#[test]
fn test_machine_native_sum() {
    // The native code of the LLVM frontend spells each sum of the matrix set
    // as vector code with zero engines of the machine: the four element types
    // answer the bits of the fallbacks over values whose sums stay exact in
    // every order, over counts from zero through the runs of every chain and
    // their ends, long slices off a line among them, and a slice past the end
    // of linear memory traps.
    use ::polyasm_plugin_matrix::{__sum_f32, __sum_f64, __sum_i32, __sum_i64};

    let parameters: Vec<_> = (0..2).map(|k| self::at(k, Type::I32)).collect();
    let types = [Type::F32, Type::F64, Type::I32, Type::I64];
    let names = ["sum_f32", "sum_f64", "sum_i32", "sum_i64"];
    let records = (names.iter().zip(types))
        .map(|(name, ty)| {
            let trap = vec![Instruction::Trap];
            let mut record = self::record(parameters.clone(), vec![ty], trap);
            record.extension = Some(self::identity("matrix", name));
            record
        })
        .collect();
    let a: Vec<_> = (0..1100_u16).map(|k| f32::from(k % 9) - 4.0).collect();
    let c: Vec<_> = a.iter().copied().map(f64::from).collect();
    let x: Vec<_> =
        (0..1100_u32).map(|k| k.wrapping_mul(0x0123_4567)).collect();
    let x: Vec<_> = x.into_iter().map(u32::cast_signed).collect();
    let z: Vec<_> = x.iter().map(|&x| i64::from(x) << 21).collect();
    let mut program = self::program(records);
    program.data = [
        (1024, a.iter().flat_map(|it| it.to_le_bytes()).collect()),
        (8192, c.iter().flat_map(|it| it.to_le_bytes()).collect()),
        (20480, x.iter().flat_map(|it| it.to_le_bytes()).collect()),
        (28672, z.iter().flat_map(|it| it.to_le_bytes()).collect()),
    ]
    .map(|(at, bytes)| Data { at, bytes })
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
    let counts = [0, 1, 7, 8, 13, 31, 32, 33, 64, 65, 100, 128, 300, 1100];
    for (n, s) in counts.into_iter().flat_map(|n| [(n, 0), (n, n.min(1))]) {
        let expected = [
            self::f32(__sum_f32(&a[s..n])),
            self::f64(__sum_f64(&c[s..n])),
            Value::I32(__sum_i32(&x[s..n]).cast_unsigned()),
            Value::I64(__sum_i64(&z[s..n]).cast_unsigned()),
        ];
        let count = u32::try_from(n - s).unwrap();
        for (record, at) in (0..4).zip([1024, 8192, 20480, 28672]) {
            let k = usize::try_from(record).unwrap();
            // the slice starts `s` elements past its bound
            let skip = u32::try_from(s << (2 + k % 2)).unwrap();
            let mut values = [Value::I32(0)];
            let arguments = [at + skip, count].map(Value::I32);
            machine.enter(record, &arguments, &mut values).unwrap();
            assert_eq!(values, [expected[k]], "{record} {n} {s}");
        }
    }
    let arguments = [65_000, 300].map(Value::I32);
    let stop = machine.enter(0, &arguments, &mut [Value::I32(0)]);
    assert_eq!(*stop.unwrap_err().kind(), ErrorKind::Interrupted);
}

#[test]
fn test_machine_native_ordered_sum() {
    // The native code of the LLVM frontend sums the products of two arrays of
    // 64 binary64 values in their order and answers the bits Rust folds in
    // that order, which the sum of the same products in pairs misses, over
    // a constant base and over a base the call passes.
    let [n, i, eight, base, more, step, at] =
        [0, 1, 2, 3, 4, 5, 6].map(|k| self::at(k, Type::I32));
    let [sum, x, y, product] = [7, 8, 9, 10].map(|k| self::at(k, Type::F64));
    let (top, end) = (Label(0), Label(1));
    let load = |to, offset| Instruction::Load {
        to,
        access: self::access(at, offset, Bytes::Eight, false),
        signed: false,
    };
    let body = vec![
        self::constant(n, Value::I32(64)),
        self::constant(i, Value::I32(0)),
        self::constant(eight, Value::I32(8)),
        self::constant(base, Value::I32(1024)),
        self::constant(sum, self::f64(0.0)),
        Instruction::Label(top),
        Instruction::Compare {
            op: Compare::GeU,
            to: more,
            a: i,
            b: n,
        },
        Instruction::Branch {
            condition: more,
            to: end,
        },
        self::binary(Binary::Mul, step, i, eight),
        self::binary(Binary::Add, at, step, base),
        load(x, 0),
        load(y, 512),
        self::binary(Binary::Mul, product, x, y),
        self::binary(Binary::Add, sum, sum, product),
        self::constant(step, Value::I32(1)),
        self::binary(Binary::Add, i, i, step),
        Instruction::Jump(top),
        Instruction::Label(end),
        Instruction::Return(vec![sum]),
    ];
    let passed = body.iter().filter(
        |it| !matches!(it, Instruction::Const { to, .. } if *to == base),
    );
    let passed =
        self::record(vec![base], vec![Type::F64], passed.cloned().collect());
    let record = self::record(vec![], vec![Type::F64], body);
    let scales = [1.0, 1.0e16];
    let a: Vec<_> = (0..64_u8)
        .map(|k| (f64::from(k) - 31.5) * scales[usize::from(k % 2)])
        .collect();
    let b: Vec<_> = (0..64_u8).map(|k| 1.0 + f64::from(k) / 64.0).collect();
    let mut program = self::program(vec![record, passed]);
    program.data = [(1024, &a), (1536, &b)]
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
    let products: Vec<_> = a.iter().zip(&b).map(|(x, y)| x * y).collect();
    let ordered = products.iter().fold(0.0, |sum, it| sum + it);
    let pairs = products
        .chunks(2)
        .fold(0.0, |sum, it| sum + (it[0] + it[1]));
    assert_ne!(ordered.to_bits(), pairs.to_bits());
    let mut values = [Value::F64(0)];
    machine.enter(0, &[], &mut values).unwrap();
    assert_eq!(values, [self::f64(ordered)]);
    machine.enter(1, &[Value::I32(1024)], &mut values).unwrap();
    assert_eq!(values, [self::f64(ordered)]);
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
fn test_machine_vector_gather() {
    // The machine accelerates the gather of the vector set: each element it
    // writes holds the element of the values its index names, and an index
    // past the values traps.
    let from: Vec<u32> = (0..16_u32)
        .map(|k| 0x9e37_79b9_u32.wrapping_mul(k + 1))
        .collect();
    let indices: Vec<u32> = (0..8_u32).map(|k| (5 * k + 3) % 16).collect();
    let words = |values: &[u32]| -> Vec<u8> {
        values.iter().flat_map(|it| it.to_le_bytes()).collect()
    };
    let data = vec![Data {
        at: 64,
        bytes: [words(&from), words(&indices)].concat(),
    }];
    let arguments = [256, 8, 64, 16, 128, 8].map(Value::I32);
    let (_, memory) =
        self::laid("vector.gather_u32", &arguments, Vec::new(), data.clone())
            .unwrap();
    let gathered: Vec<u32> = (indices.iter())
        .map(|&k| from[usize::try_from(k).unwrap()])
        .collect();
    assert_eq!(memory[256..288], words(&gathered));
    let arguments = [256, 8, 64, 4, 128, 8].map(Value::I32);
    let past = self::laid("vector.gather_u32", &arguments, Vec::new(), data);
    assert!(past.is_err());
}

#[test]
fn test_machine_vector_gather_sum() {
    // The machine accelerates the summed gather of the vector set: it answers
    // the start plus, wrapping, the element of the values each index names,
    // and an index past the values traps.
    let from: Vec<u32> = (0..16_u32)
        .map(|k| 0x9e37_79b9_u32.wrapping_mul(k + 1))
        .collect();
    let indices: Vec<u32> = (0..8_u32).map(|k| (5 * k + 3) % 16).collect();
    let words = |values: &[u32]| -> Vec<u8> {
        values.iter().flat_map(|it| it.to_le_bytes()).collect()
    };
    let data = vec![Data {
        at: 64,
        bytes: [words(&from), words(&indices)].concat(),
    }];
    let arguments = [7, 64, 16, 128, 8].map(Value::I32);
    let (answer, _) = self::laid(
        "vector.gather_sum_u32",
        &arguments,
        vec![Type::I32],
        data.clone(),
    )
    .unwrap();
    let sum = (indices.iter()).fold(7_u32, |sum, &k| {
        sum.wrapping_add(from[usize::try_from(k).unwrap()])
    });
    assert_eq!(answer, [Value::I32(sum)]);
    let arguments = [7, 64, 4, 128, 8].map(Value::I32);
    let past =
        self::laid("vector.gather_sum_u32", &arguments, vec![Type::I32], data);
    assert!(past.is_err());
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
    use ::polyasm_plugin_vector::{__i32x4_add, __i32x4_gt_s};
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
    let sums: Vec<_> = lanes(__i32x4_add(x, y)).collect();
    assert_eq!(machine.memory()[3072..3088], sums);
    machine.enter(1, &arguments, &mut []).unwrap();
    let truths: Vec<_> = lanes(__i32x4_gt_s(x, y)).collect();
    assert_eq!(machine.memory()[3072..3088], truths);
}

#[test]
fn test_machine_native_vector_map() {
    // The native code of the LLVM frontend spells the map of binary32
    // elements of the vector set as vectors of one line over both slices,
    // the last one under the mask of the elements left: each operation over
    // counts from none to past two vectors, from an address on a line and off
    // it, answers as the fallback and leaves the bytes past the slice as they
    // stand, a slice past the end of linear memory traps, and the body, which
    // traps, never runs.
    use ::polyasm_plugin_vector::{__map_f32, Unary as Operation};
    let parameters = (0..5).map(|k| self::at(k, Type::I32)).collect();
    let trap = vec![Instruction::Trap];
    let mut record = self::record(parameters, Vec::new(), trap);
    record.extension = Some(self::identity("vector", "map_f32"));
    let mut program = self::program(vec![record]);
    let values: Vec<_> =
        (0..40_u16).map(|i| f32::from(i) * 0.75 - 9.5).collect();
    let bytes = values.iter().flat_map(|x| x.to_le_bytes()).collect();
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
    let word = |k: usize| Value::I32(u32::try_from(k).unwrap());
    let operations = [
        Operation::Abs,
        Operation::Neg,
        Operation::Sqrt,
        Operation::Ceil,
        Operation::Floor,
        Operation::Trunc,
        Operation::Nearest,
    ];
    let runs = [(0, 0), (0, 1), (1, 15), (0, 16), (3, 17), (1, 37)];
    for (op, operation) in operations.into_iter().enumerate() {
        for (start, count) in runs {
            let to = 4096 + 64 * op + 4 * start;
            let after = machine.memory()[to + 4 * count..][..64].to_vec();
            let arguments =
                [op, to, count, 1024 + 4 * start, count + 1].map(word);
            machine.enter(0, &arguments, &mut []).unwrap();
            let mut answers = vec![0.0; count];
            __map_f32(operation, &mut answers, &values[start..][..count]);
            let answers: Vec<_> =
                answers.iter().flat_map(|x| x.to_le_bytes()).collect();
            let memory = &machine.memory()[to..];
            assert_eq!(memory[..4 * count], answers, "{op} {start} {count}");
            assert_eq!(memory[4 * count..][..64], after, "{op} {count}");
        }
    }
    let arguments = [2, 65_530, 8, 1024, 8].map(word);
    let stop = machine.enter(0, &arguments, &mut []);
    assert_eq!(*stop.unwrap_err().kind(), ErrorKind::Interrupted);
}

#[test]
fn test_machine_native_gather_sum() {
    // The native code of the LLVM frontend spells the summed gather of the
    // vector set as the loop of the sum of gathered elements: the start plus,
    // wrapping, the element each index names over no indices, one, a few and
    // past the passes of four and of the single walk, and an index past the
    // values traps, while the body, which traps, never runs.
    use ::polyasm_plugin_vector::__gather_sum_u32;
    let parameters = (0..5).map(|k| self::at(k, Type::I32)).collect();
    let trap = vec![Instruction::Trap];
    let mut record = self::record(parameters, vec![Type::I32], trap);
    record.extension = Some(self::identity("vector", "gather_sum_u32"));
    let mut program = self::program(vec![record]);
    let count = 9000_u32;
    let from: Vec<u32> = (0..count)
        .map(|k| 0x9e37_79b9_u32.wrapping_mul(k + 1))
        .collect();
    let indices: Vec<u32> = (0..count).map(|k| (5 * k + 3) % count).collect();
    let bytes = [&from, &indices].into_iter().flatten();
    let bytes = bytes.flat_map(|it| it.to_le_bytes()).collect();
    (program.data, program.pages) = (vec![Data { at: 1024, bytes }], 2);
    let mut machine = HostMachine::try_from(&program).unwrap();
    let mut machines: [&mut dyn Machine; 1] = [&mut machine];
    let compile = Compile {
        program: &program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    };
    LlvmFrontend.target(&(), compile).unwrap();
    let at = 1024 + 4 * count;
    let mut values = [Value::I32(0)];
    for length in [0, 1, 3, 4, 7, 100, 8192, 9000] {
        let arguments = [7, 1024, count, at, length].map(Value::I32);
        machine.enter(0, &arguments, &mut values).unwrap();
        let indices = &indices[..usize::try_from(length).unwrap()];
        let sum = __gather_sum_u32(7, &from, indices);
        assert_eq!(values, [Value::I32(sum)], "{length}");
    }
    let arguments = [7, 1024, 4, at, 8].map(Value::I32);
    let stop = machine.enter(0, &arguments, &mut values);
    assert_eq!(*stop.unwrap_err().kind(), ErrorKind::Interrupted);
}

#[test]
fn test_machine_native_crc() {
    // The native code of the LLVM frontend spells the CRC-32 of the cipher
    // set as the function the byte loop of a table CRC calls: the state after
    // runs of bytes from none to past three vectors, from an address on a word
    // and off it, answers as the fallback, and a run past the end of linear
    // memory traps.
    use ::polyasm_plugin_cipher::__crc32;
    let [crc, at, count] = [0, 1, 2].map(|k| self::at(k, Type::I32));
    let parameters = vec![crc, at, count];
    let trap = vec![Instruction::Trap];
    let mut record = self::record(parameters, vec![Type::I32], trap);
    record.extension = Some(self::identity("cipher", "crc32"));
    let mut program = self::program(vec![record]);
    let bytes: Vec<u8> =
        (0..300_u16).map(|i| (i % 251).to_le_bytes()[0]).collect();
    program.data = vec![Data {
        at: 1024,
        bytes: bytes.clone(),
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
    let word = |k: usize| Value::I32(u32::try_from(k).unwrap());
    let mut values = [Value::I32(0)];
    let runs = [(0, 0), (0, 1), (0, 7), (3, 64), (1, 129), (0, 300)];
    for (start, length) in runs {
        let arguments =
            [Value::I32(u32::MAX), word(1024 + start), word(length)];
        machine.enter(0, &arguments, &mut values).unwrap();
        let state = __crc32(u32::MAX, &bytes[start..][..length]);
        assert_eq!(values, [Value::I32(state)], "{start} {length}");
    }
    let arguments = [0, 65_530, 8].map(word);
    let stop = machine.enter(0, &arguments, &mut values);
    assert_eq!(*stop.unwrap_err().kind(), ErrorKind::Interrupted);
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
