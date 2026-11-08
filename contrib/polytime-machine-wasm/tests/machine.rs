use ::polytime_backend_aot::AotBackend;
use ::polytime_backend_interpret::InterpretBackend;
use ::polytime_backend_jit::JitBackend;
use ::polytime_core::{
    Result,
    backend::{Backend, Compile},
    consts::PAGE,
    ir::{
        Access, Architecture, Atomic, Attributes, Binary, Bytes, Compare,
        Convert, Data, Families, Gemm, Import, Instruction, Label, Matrix,
        Program, Record, Register, Type, Unary, Value,
    },
    machine::{Capabilities, Emitter, Environment, Machine},
    plugin::Plugin,
};
use ::polytime_machine_wasm::WasmMachine;
use ::polytime_plugin_fuel::FuelPlugin;
use ::wasm_direct_core::{error::ErrorKind, primitive::SplitPrimitive};

/// A comparison and its spelling in Rust over `T`.
type Compared<T> = (Compare, fn(T, T) -> bool);

/// An operation on two values and its spelling in Rust over `T`.
type Spelled<T> = (Binary, fn(T, T) -> T);

#[test]
fn test_machine_capabilities() {
    // The machine spells every family, accelerates the bulk memory, array
    // and matrix families, and demands zero attributes.
    let capabilities = Capabilities {
        spells: Families::all(),
        accelerates: Families::MEMORY | Families::ARRAY | Families::MATRIX,
        demands: Attributes::empty(),
        architecture: Architecture::Wasm,
    };
    assert_eq!(WasmMachine::default().capabilities(), capabilities);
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
        let expected = narrow.map(|f| u64::from(f(x)));
        assert_eq!(self::unaries(&ops, Value::I32(x)), expected, "{x:#x}");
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
    for x in [0, 1, 0x8000_0000, 0xffff_ffff_ffff_fff0, 1 << 63] {
        let expected = wide.map(|f| f(x));
        assert_eq!(self::unaries(&ops, Value::I64(x)), expected, "{x:#x}");
    }
}

#[test]
fn test_machine_integer_compare() {
    let compares: [Compared<u32>; 10] = [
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
    for (a, b) in [(3, 0xffff_fff0), (5, 5), (0x8000_0000, 1)] {
        let expected = compares.map(|(_, f)| Value::I32(u32::from(f(a, b))));
        let answers = self::compares(&ops, [Value::I32(a), Value::I32(b)]);
        assert_eq!(answers, expected, "{a:#x} and {b:#x}");
        let (a, b) = (u64::from(a) << 32, u64::from(b) << 32);
        let answers = self::compares(&ops, [Value::I64(a), Value::I64(b)]);
        assert_eq!(answers, expected, "{a:#x} and {b:#x}");
    }
}

#[test]
fn test_machine_float() {
    let narrow: [Spelled<f32>; 7] = [
        (Binary::Add, |a, b| a + b),
        (Binary::Sub, |a, b| a - b),
        (Binary::Mul, |a, b| a * b),
        (Binary::Div, |a, b| a / b),
        (Binary::Min, f32::min),
        (Binary::Max, f32::max),
        (Binary::Copysign, f32::copysign),
    ];
    let ops = narrow.map(|(op, _)| op);
    for (a, b) in [(1.5_f32, -2.25_f32), (-0.75, 3.0), (100.0, 0.125)] {
        let values = [Value::F32(a.to_bits()), Value::F32(b.to_bits())];
        let expected = narrow.map(|(_, f)| Value::F32(f(a, b).to_bits()));
        assert_eq!(self::binaries(&ops, values), expected, "{a} and {b}");
    }
    let wide: [Spelled<f64>; 7] = [
        (Binary::Add, |a, b| a + b),
        (Binary::Sub, |a, b| a - b),
        (Binary::Mul, |a, b| a * b),
        (Binary::Div, |a, b| a / b),
        (Binary::Min, f64::min),
        (Binary::Max, f64::max),
        (Binary::Copysign, f64::copysign),
    ];
    for (a, b) in [(1.5_f64, -2.25_f64), (-0.75, 3.0), (1e300, 1e-300)] {
        let values = [Value::F64(a.to_bits()), Value::F64(b.to_bits())];
        let expected = wide.map(|(_, f)| Value::F64(f(a, b).to_bits()));
        assert_eq!(self::binaries(&ops, values), expected, "{a} and {b}");
    }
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
    for x in [2.5_f32, 3.5, 0.75, 1234.5] {
        let expected = narrow.map(|f| u64::from(f(x).to_bits()));
        let answers = self::unaries(&ops, Value::F32(x.to_bits()));
        assert_eq!(answers, expected, "{x}");
        let x = f64::from(x);
        let expected = wide.map(|f| f(x).to_bits());
        let answers = self::unaries(&ops, Value::F64(x.to_bits()));
        assert_eq!(answers, expected, "{x}");
    }
    let ops = [ops[0], ops[1], ops[3], ops[4], ops[5], ops[6]];
    for x in [-2.5_f32, -0.5] {
        let expected = [0, 1, 3, 4, 5, 6].map(|k| narrow[k](x).to_bits());
        let expected = expected.map(u64::from);
        let answers = self::unaries(&ops, Value::F32(x.to_bits()));
        assert_eq!(answers, expected, "{x}");
    }
    let narrow: [Compared<f32>; 6] = [
        (Compare::Eq, |a, b| a == b),
        (Compare::Ne, |a, b| a != b),
        (Compare::Lt, |a, b| a < b),
        (Compare::Gt, |a, b| a > b),
        (Compare::Le, |a, b| a <= b),
        (Compare::Ge, |a, b| a >= b),
    ];
    let ops = narrow.map(|(op, _)| op);
    for (a, b) in [(1.5_f32, 2.5_f32), (2.5, 2.5), (3.0, -1.0)] {
        let values = [Value::F32(a.to_bits()), Value::F32(b.to_bits())];
        let expected = narrow.map(|(_, f)| Value::I32(u32::from(f(a, b))));
        assert_eq!(self::compares(&ops, values), expected, "{a} and {b}");
        let (a, b) = (f64::from(a), f64::from(b));
        let values = [Value::F64(a.to_bits()), Value::F64(b.to_bits())];
        assert_eq!(self::compares(&ops, values), expected, "{a} and {b}");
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
        Value::F32(3.5_f32.to_bits()),
        Value::F32((-3.5_f32).to_bits()),
        Value::F64((-2.75_f64).to_bits()),
        Value::F64(3.0e9_f64.to_bits()),
        Value::F64(1e300_f64.to_bits()),
    ];
    let narrow = |x: u32| Value::I32(x);
    let wide = |x: i64| Value::I64(x.cast_unsigned());
    let single = |x: f32| Value::F32(x.to_bits());
    let double = |x: f64| Value::F64(x.to_bits());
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
        (Convert::FloatS, 2, single(-7.0)),
        (Convert::FloatU, 2, single(4_294_967_296.0)),
        (Convert::FloatS, 3, single(-7.0)),
        (Convert::FloatU, 4, single(18_446_744_073_709_551_616.0)),
        (Convert::FloatS, 2, double(-7.0)),
        (Convert::FloatU, 2, double(4_294_967_289.0)),
        (Convert::FloatS, 3, double(-7.0)),
        (Convert::FloatU, 4, double(18_446_744_073_709_551_616.0)),
        (Convert::Demote, 7, single(-2.75)),
        (Convert::Promote, 5, double(3.5)),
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
        let from =
            self::register(from, inputs[usize::try_from(from).unwrap()].ty());
        body.push(Instruction::Convert { op, to, from });
        values.push(to);
    }
    let expected = rows.map(|(.., expected)| expected);
    assert_eq!(self::answers(body, values), expected);
}

#[test]
fn test_machine_traps() {
    // Each body stops at its trap: division by zero and past the range, the
    // trap itself, an atomic access off its alignment, accesses past linear
    // memory, truncations past the range, a call through the table past the
    // records or of another type, and calls past the stack.
    let address = self::register(0, Type::I32);
    let load = |at: u32, offset: u64, atomic: bool| {
        vec![
            self::constant(address, Value::I32(at)),
            Instruction::Load {
                to: self::register(1, Type::I32),
                access: self::at(address, offset, Bytes::Four, atomic),
                signed: false,
            },
        ]
    };
    let truncate = |value: Value| {
        let from = self::register(0, value.ty());
        vec![
            self::constant(from, value),
            Instruction::Convert {
                op: Convert::TruncS,
                to: self::register(1, Type::I32),
                from,
            },
        ]
    };
    let indirect = |callee: Value, arguments: Vec<Register>| {
        let callee_register = self::register(0, callee.ty());
        let mut body = vec![self::constant(callee_register, callee)];
        for &argument in &arguments {
            body.push(self::constant(argument, Value::I32(1)));
        }
        body.push(Instruction::CallIndirect {
            callee: callee_register,
            arguments,
            results: Vec::new(),
        });
        body
    };
    let page = u32::try_from(PAGE).unwrap();
    let cases = [
        self::divide(Binary::DivS, Value::I32(5), Value::I32(0)),
        self::divide(Binary::DivU, Value::I64(5), Value::I64(0)),
        self::divide(Binary::RemS, Value::I32(5), Value::I32(0)),
        self::divide(Binary::RemU, Value::I64(5), Value::I64(0)),
        self::divide(Binary::DivS, Value::I32(1 << 31), Value::I32(u32::MAX)),
        self::divide(Binary::DivS, Value::I64(1 << 63), Value::I64(u64::MAX)),
        vec![Instruction::Trap],
        load(2, 0, true),
        load(page - 2, 0, false),
        load(u32::MAX, 0, false),
        load(0, 1 << 33, false),
        truncate(Value::F32(f32::NAN.to_bits())),
        truncate(Value::F64(3.0e9_f64.to_bits())),
        indirect(Value::I32(5), Vec::new()),
        indirect(Value::I64(1 << 40), Vec::new()),
        indirect(Value::I32(0), vec![self::register(1, Type::I32)]),
        vec![Instruction::Call {
            record: 0,
            arguments: Vec::new(),
            results: Vec::new(),
        }],
    ];
    for body in cases {
        let program = self::returning(body.clone(), Vec::new());
        let (_, answers) = self::enter(&program, &[]);
        let stop = answers.unwrap_err();
        assert_eq!(*stop.kind(), ErrorKind::Interrupted, "{body:?}");
    }
}

#[test]
fn test_machine_memory() {
    // Every width loads and stores at its offset, a narrow load widens with
    // its sign or with zero bits, and linear memory grows by pages up to the
    // limit of 32-bit addresses.
    let address = self::register(0, Type::I32);
    let word = self::register(1, Type::I64);
    let narrow = self::register(2, Type::I32);
    let mut body = vec![
        self::constant(address, Value::I32(64)),
        self::constant(word, Value::I64(0xfedc_ba98_7654_3210)),
        self::constant(narrow, Value::I32(0xabcd_1234)),
        Instruction::Store {
            from: word,
            access: self::at(address, 0, Bytes::Eight, false),
        },
        Instruction::Store {
            from: narrow,
            access: self::at(address, 16, Bytes::Two, false),
        },
        Instruction::Store {
            from: word,
            access: self::at(address, 26, Bytes::One, false),
        },
        Instruction::Store {
            from: word,
            access: self::at(address, 36, Bytes::Four, false),
        },
    ];
    let loads = [
        (Type::I32, Bytes::One, false, 0, Value::I32(0x10)),
        (Type::I32, Bytes::One, true, 6, Value::I32(0xffff_ffdc)),
        (Type::I32, Bytes::Two, false, 4, Value::I32(0xba98)),
        (Type::I32, Bytes::Two, true, 6, Value::I32(0xffff_fedc)),
        (Type::I32, Bytes::Four, false, 0, Value::I32(0x7654_3210)),
        (Type::I64, Bytes::One, true, 7, Value::I64(u64::MAX - 1)),
        (Type::I64, Bytes::One, false, 7, Value::I64(0xfe)),
        (
            Type::I64,
            Bytes::Two,
            true,
            6,
            Value::I64(0xffff_ffff_ffff_fedc),
        ),
        (Type::I64, Bytes::Four, false, 4, Value::I64(0xfedc_ba98)),
        (
            Type::I64,
            Bytes::Four,
            true,
            4,
            Value::I64(0xffff_ffff_fedc_ba98),
        ),
        (
            Type::I64,
            Bytes::Eight,
            false,
            0,
            Value::I64(0xfedc_ba98_7654_3210),
        ),
        (Type::F32, Bytes::Four, false, 0, Value::F32(0x7654_3210)),
        (
            Type::F64,
            Bytes::Eight,
            false,
            0,
            Value::F64(0xfedc_ba98_7654_3210),
        ),
    ];
    let mut values = Vec::new();
    for (index, (ty, bytes, signed, offset, _)) in (3..).zip(loads) {
        let to = self::register(index, ty);
        let access = self::at(address, offset, bytes, false);
        body.push(Instruction::Load { to, access, signed });
        values.push(to);
    }
    let [before, size, grown, beyond] =
        [20, 21, 22, 23].map(|index| self::register(index, Type::I32));
    let pages = self::register(25, Type::I32);
    body.extend([
        self::constant(pages, Value::I32(2)),
        Instruction::MemoryGrow { to: before, pages },
        Instruction::MemorySize { to: size },
        self::constant(pages, Value::I32(70_000)),
        Instruction::MemoryGrow { to: beyond, pages },
        Instruction::MemorySize { to: grown },
    ]);
    values.extend([before, size, grown, beyond]);
    let (memory, answers) = self::over(Vec::new(), body, values);
    let mut expected: Vec<Value> = loads.iter().map(|row| row.4).collect();
    expected.extend([1, 3, 3, u32::MAX].map(Value::I32));
    assert_eq!(answers, expected);
    assert_eq!(memory.len(), 3 * usize::try_from(PAGE).unwrap());
    assert_eq!(memory[80..82], [0x34, 0x12]);
    assert_eq!(memory[90..92], [0x10, 0x00]);
    assert_eq!(memory[100..104], [0x10, 0x32, 0x54, 0x76]);
}

#[test]
fn test_machine_globals() {
    // The globals of the guest hold every write from one entry to the next,
    // and the environment answers them.
    let globals = vec![
        Value::I32(5),
        Value::I64(7),
        Value::F32(1.5_f32.to_bits()),
        Value::F64(2.5_f64.to_bits()),
    ];
    let [narrow, wide, single, double, one] = [
        (0, Type::I32),
        (1, Type::I64),
        (2, Type::F32),
        (3, Type::F64),
        (4, Type::I32),
    ]
    .map(|(index, ty)| self::register(index, ty));
    let body = vec![
        Instruction::GlobalGet {
            to: narrow,
            global: 0,
        },
        self::constant(one, Value::I32(1)),
        self::binary(Binary::Add, narrow, one),
        Instruction::GlobalSet {
            global: 0,
            from: narrow,
        },
        Instruction::GlobalGet {
            to: wide,
            global: 1,
        },
        Instruction::GlobalGet {
            to: single,
            global: 2,
        },
        Instruction::GlobalSet {
            global: 3,
            from: double,
        },
        Instruction::Return(vec![narrow, wide, single]),
    ];
    let record =
        self::record(vec![double], vec![Type::I32, Type::I64, Type::F32], body);
    let program = Program {
        globals: globals.clone(),
        ..self::program(vec![record])
    };
    let mut machine = WasmMachine::default();
    self::compile(&program, &mut machine).unwrap();
    assert_eq!(machine.globals(), globals.as_slice());
    let mut results = vec![Value::I32(0); 3];
    for turn in 1_u32..=2 {
        let argument = Value::F64(f64::from(turn).to_bits());
        machine.enter(0, &[argument], &mut results).unwrap();
        let narrow = Value::I32(5 + turn);
        assert_eq!(results, [narrow, globals[1], globals[2]]);
        let expected = [narrow, globals[1], globals[2], argument];
        assert_eq!(machine.globals(), expected);
    }
    let read = Instruction::GlobalGet {
        to: self::register(0, Type::I32),
        global: 4,
    };
    let program = Program {
        globals,
        ..self::returning(vec![read], Vec::new())
    };
    let stop = self::compile(&program, &mut WasmMachine::default());
    assert_eq!(*stop.unwrap_err().kind(), ErrorKind::InvalidData);
}

#[test]
fn test_machine_atomics() {
    // Each read-modify-write answers the value it read at every width, the
    // compare-exchange writes where memory holds the expected value, an
    // atomic load widens with its sign where asked, and an atomic float
    // travels through the integer of its width.
    let address = self::register(0, Type::I32);
    let mut body = vec![self::constant(address, Value::I32(8))];
    let mut values = Vec::new();
    let rows = [
        (Atomic::Add, Value::I32(5), 0, Bytes::Four),
        (Atomic::Sub, Value::I32(3), 0, Bytes::Four),
        (Atomic::Or, Value::I32(0xff), 0, Bytes::Four),
        (Atomic::And, Value::I32(0x0f), 0, Bytes::Four),
        (Atomic::Xor, Value::I32(0x03), 0, Bytes::Four),
        (Atomic::Swap, Value::I32(0x100), 0, Bytes::Four),
        (Atomic::Add, Value::I64(1 << 40), 8, Bytes::Eight),
        (Atomic::Add, Value::I32(0x1ff), 16, Bytes::One),
        (Atomic::Or, Value::I64(0x80), 17, Bytes::One),
        (Atomic::Sub, Value::I64(1), 18, Bytes::Two),
        (Atomic::Xor, Value::I64(0xffff_ffff), 20, Bytes::Four),
    ];
    for (index, (op, value, offset, bytes)) in (1..).step_by(2).zip(rows) {
        let operand = self::register(index, value.ty());
        let to = self::register(index + 1, value.ty());
        body.push(self::constant(operand, value));
        body.push(Instruction::Atomic {
            op,
            to,
            access: self::at(address, offset, bytes, true),
            value: operand,
        });
        values.push(to);
    }
    let [expected, replacement, missed, first, second, held, signed] =
        [40, 41, 42, 43, 44, 45, 46]
            .map(|index| self::register(index, Type::I32));
    let [float, read] = [47, 48].map(|index| self::register(index, Type::F64));
    let word = |offset: u64| self::at(address, offset, Bytes::Four, true);
    body.extend([
        self::constant(expected, Value::I32(0x100)),
        self::constant(replacement, Value::I32(0x200)),
        self::constant(missed, Value::I32(0x7)),
        Instruction::Exchange {
            to: first,
            access: word(0),
            expected,
            replacement,
        },
        Instruction::Exchange {
            to: second,
            access: word(0),
            expected: missed,
            replacement: expected,
        },
        Instruction::Fence,
        Instruction::Load {
            to: held,
            access: word(0),
            signed: false,
        },
        Instruction::Load {
            to: signed,
            access: self::at(address, 28, Bytes::One, true),
            signed: true,
        },
        self::constant(float, Value::F64(2.5_f64.to_bits())),
        Instruction::Store {
            from: float,
            access: self::at(address, 32, Bytes::Eight, true),
        },
        Instruction::Load {
            to: read,
            access: self::at(address, 32, Bytes::Eight, true),
            signed: false,
        },
    ]);
    values.extend([first, second, held, signed, read]);
    let mut data = vec![0; 48];
    data[36] = 0x81;
    let (memory, answers) = self::agree(data, body, values);
    let expected = [
        Value::I32(0),
        Value::I32(5),
        Value::I32(2),
        Value::I32(0xff),
        Value::I32(0x0f),
        Value::I32(0x0c),
        Value::I64(0),
        Value::I32(0),
        Value::I64(0),
        Value::I64(0),
        Value::I64(0),
        Value::I32(0x100),
        Value::I32(0x200),
        Value::I32(0x200),
        Value::I32(0xffff_ff81),
        Value::F64(2.5_f64.to_bits()),
    ];
    assert_eq!(answers, expected);
    assert_eq!(memory[8..12], [0x00, 0x02, 0x00, 0x00]);
    assert_eq!(memory[16..24], (1_u64 << 40).to_le_bytes());
    assert_eq!(
        memory[24..32],
        [0xff, 0x80, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]
    );
    assert_eq!(memory[40..48], 2.5_f64.to_le_bytes());
}

#[test]
fn test_machine_calls() {
    // A record calls records by ordinal and through the table, of either
    // width, with several answers, and calls itself.
    let [
        left,
        right,
        sum,
        difference,
        narrow,
        through,
        other,
        again,
        also,
    ] = [0, 1, 2, 3, 4, 5, 6, 7, 8]
        .map(|index| self::register(index, Type::I32));
    let [n, product, wide] =
        [9, 10, 11].map(|index| self::register(index, Type::I64));
    let entry = vec![
        self::constant(left, Value::I32(7)),
        self::constant(right, Value::I32(3)),
        Instruction::Call {
            record: 1,
            arguments: vec![left, right],
            results: vec![sum, difference],
        },
        self::constant(n, Value::I64(5)),
        Instruction::Call {
            record: 2,
            arguments: vec![n],
            results: vec![product],
        },
        self::constant(narrow, Value::I32(1)),
        Instruction::CallIndirect {
            callee: narrow,
            arguments: vec![left, right],
            results: vec![through, other],
        },
        self::constant(wide, Value::I64(1)),
        Instruction::CallIndirect {
            callee: wide,
            arguments: vec![right, left],
            results: vec![again, also],
        },
        Instruction::Return(vec![
            sum, difference, product, through, other, again, also,
        ]),
    ];
    let kept = self::register(2, Type::I32);
    let pair = vec![
        Instruction::Move {
            to: kept,
            from: left,
        },
        self::binary(Binary::Add, left, right),
        Instruction::Binary {
            op: Binary::Sub,
            to: right,
            a: kept,
            b: right,
        },
        Instruction::Return(vec![left, right]),
    ];
    let [n, one, less, below, answer] =
        [0, 1, 2, 3, 4].map(|index| self::register(index, Type::I64));
    let zero = self::register(5, Type::I32);
    let factorial = vec![
        Instruction::Unary {
            op: Unary::Eqz,
            to: zero,
            from: n,
        },
        self::constant(one, Value::I64(1)),
        Instruction::Branch {
            condition: zero,
            to: Label(0),
        },
        Instruction::Binary {
            op: Binary::Sub,
            to: less,
            a: n,
            b: one,
        },
        Instruction::Call {
            record: 2,
            arguments: vec![less],
            results: vec![below],
        },
        Instruction::Binary {
            op: Binary::Mul,
            to: answer,
            a: n,
            b: below,
        },
        Instruction::Return(vec![answer]),
        Instruction::Label(Label(0)),
        Instruction::Return(vec![one]),
    ];
    let results = [
        Type::I32,
        Type::I32,
        Type::I64,
        Type::I32,
        Type::I32,
        Type::I32,
        Type::I32,
    ];
    let program = self::program(vec![
        self::record(Vec::new(), results.to_vec(), entry),
        self::record(vec![left, right], vec![Type::I32; 2], pair),
        self::record(vec![n], vec![Type::I64], factorial),
    ]);
    let (_, answers) = self::enter(&program, &[]);
    let expected = [
        Value::I32(10),
        Value::I32(4),
        Value::I64(120),
        Value::I32(10),
        Value::I32(4),
        Value::I32(10),
        Value::I32((-4_i32).cast_unsigned()),
    ];
    assert_eq!(answers.unwrap(), expected);
}

#[test]
fn test_machine_control() {
    // Transfers to later labels leave their blocks, transfers to earlier
    // labels pass the dispatch loop, and a switch picks its target by an
    // index of either width, an index past the targets picking the default.
    let n = self::register(0, Type::I32);
    let [sum, k, one, flag, picked, wide, chosen] = [
        (1, Type::I32),
        (2, Type::I32),
        (3, Type::I32),
        (4, Type::I32),
        (5, Type::I32),
        (6, Type::I64),
        (7, Type::I32),
    ]
    .map(|(index, ty)| self::register(index, ty));
    let [other, twice] = [8, 9].map(|index| self::register(index, Type::I32));
    let set = |to: Register, value: u32| self::constant(to, Value::I32(value));
    let body = vec![
        set(sum, 0),
        set(k, 0),
        set(one, 1),
        // a loop with its exit ahead and its jump back
        Instruction::Label(Label(1)),
        Instruction::Compare {
            op: Compare::GtS,
            to: flag,
            a: k,
            b: n,
        },
        Instruction::Branch {
            condition: flag,
            to: Label(2),
        },
        self::binary(Binary::Add, sum, k),
        self::binary(Binary::Add, k, one),
        Instruction::Jump(Label(1)),
        Instruction::Label(Label(2)),
        Instruction::Switch {
            index: n,
            targets: vec![Label(3), Label(4), Label(5)],
            default: Label(6),
        },
        Instruction::Label(Label(3)),
        set(picked, 10),
        Instruction::Jump(Label(7)),
        Instruction::Label(Label(4)),
        set(picked, 20),
        Instruction::Jump(Label(7)),
        Instruction::Label(Label(5)),
        set(picked, 30),
        Instruction::Jump(Label(7)),
        Instruction::Label(Label(6)),
        set(picked, 40),
        Instruction::Label(Label(7)),
        // a select over a 64-bit condition
        Instruction::Convert {
            op: Convert::ExtendU,
            to: wide,
            from: n,
        },
        set(other, 2),
        Instruction::Select {
            to: chosen,
            condition: wide,
            then: one,
            otherwise: other,
        },
        // a loop whose branch back holds its condition
        set(twice, 0),
        Instruction::Label(Label(8)),
        self::binary(Binary::Add, twice, one),
        Instruction::Compare {
            op: Compare::LtS,
            to: flag,
            a: twice,
            b: n,
        },
        Instruction::Branch {
            condition: flag,
            to: Label(8),
        },
        Instruction::Return(vec![sum, picked, chosen, twice]),
    ];
    let record = self::record(vec![n], vec![Type::I32; 4], body);
    let program = self::program(vec![record]);
    let mut machine = WasmMachine::default();
    self::compile(&program, &mut machine).unwrap();
    for (argument, picked) in [(0, 10), (1, 20), (2, 30), (3, 40), (100, 40)] {
        let mut results = vec![Value::I32(0); 4];
        let arguments = [Value::I32(argument)];
        machine.enter(0, &arguments, &mut results).unwrap();
        let sum = argument * (argument + 1) / 2;
        let chosen = if argument == 0 { 2 } else { 1 };
        let expected = [sum, picked, chosen, argument.max(1)].map(Value::I32);
        assert_eq!(results, expected, "{argument}");
    }
    let index = self::register(0, Type::I64);
    let answer = self::register(1, Type::I32);
    let body = vec![
        Instruction::Switch {
            index,
            targets: vec![Label(0), Label(1)],
            default: Label(2),
        },
        Instruction::Label(Label(0)),
        set(answer, 1),
        Instruction::Return(vec![answer]),
        Instruction::Label(Label(1)),
        set(answer, 2),
        Instruction::Return(vec![answer]),
        Instruction::Label(Label(2)),
        set(answer, 3),
        Instruction::Return(vec![answer]),
    ];
    let record = self::record(vec![index], vec![Type::I32], body);
    let program = self::program(vec![record]);
    let mut machine = WasmMachine::default();
    self::compile(&program, &mut machine).unwrap();
    for (argument, expected) in [(0, 1), (1, 2), (2, 3), (1 << 40, 3)] {
        let mut results = [Value::I32(0)];
        machine
            .enter(0, &[Value::I64(argument)], &mut results)
            .unwrap();
        assert_eq!(results, [Value::I32(expected)], "{argument}");
    }
    // a switch whose default lands on an earlier label
    let [n, k, one, more] =
        [0, 1, 2, 3].map(|index| self::register(index, Type::I32));
    let body = vec![
        set(k, 0),
        set(one, 1),
        Instruction::Label(Label(0)),
        self::binary(Binary::Add, k, one),
        Instruction::Compare {
            op: Compare::LtU,
            to: more,
            a: k,
            b: n,
        },
        Instruction::Switch {
            index: more,
            targets: vec![Label(1)],
            default: Label(0),
        },
        Instruction::Label(Label(1)),
        Instruction::Return(vec![k]),
    ];
    let record = self::record(vec![n], vec![Type::I32], body);
    let program = self::program(vec![record]);
    let mut machine = WasmMachine::default();
    self::compile(&program, &mut machine).unwrap();
    for argument in [0, 1, 7] {
        let mut results = [Value::I32(0)];
        machine
            .enter(0, &[Value::I32(argument)], &mut results)
            .unwrap();
        assert_eq!(results, [Value::I32(argument.max(1))], "{argument}");
    }
}

#[test]
fn test_machine_bulk() {
    // A copy keeps the bytes of overlapping ranges in both directions, and a
    // fill writes the low byte of its value, as the default bodies do.
    let data: Vec<u8> = (0..=255).collect();
    let [to, from, length, value] =
        [0, 1, 2, 3].map(|index| self::register(index, Type::I32));
    let set = |to: Register, value: u32| self::constant(to, Value::I32(value));
    let body = vec![
        set(to, 8),
        set(from, 0),
        set(length, 32),
        Instruction::MemoryCopy { to, from, length },
        set(to, 100),
        set(from, 110),
        set(length, 20),
        Instruction::MemoryCopy { to, from, length },
        set(to, 200),
        set(value, 0x1ab),
        set(length, 17),
        Instruction::MemoryFill { to, value, length },
    ];
    let (memory, _) = self::agree(data.clone(), body, Vec::new());
    let mut expected = data;
    expected.copy_within(0..32, 8);
    expected.copy_within(110..130, 100);
    expected[200..217].fill(0xab);
    assert_eq!(memory[..256], expected);
}

#[test]
fn test_machine_arrays() {
    // Each array instruction answers what the interpreted backend answers
    // from its default body: over vectors and the remaining elements, and
    // over spans whose writes reach later reads.
    let mut body = Vec::new();
    // the operands take the names from 1000 on, above every other register
    let mut names = 1000;
    let mut word = |body: &mut Vec<Instruction>, value: u32| {
        names += 1;
        let to = self::register(names, Type::I32);
        body.push(self::constant(to, Value::I32(value)));
        to
    };
    let maps = [
        (Unary::Neg, Type::F32, 4096, 0, 13),
        (Unary::Sqrt, Type::F32, 4160, 256, 9),
        (Unary::Nearest, Type::F64, 4224, 512, 7),
        (Unary::Abs, Type::F32, 4, 0, 11),
        (Unary::Floor, Type::F64, 512, 512, 5),
        (Unary::Popcnt, Type::I32, 4352, 1024, 10),
        (Unary::Eqz, Type::I64, 4416, 1280, 6),
        (Unary::Clz, Type::I64, 4480, 1280, 5),
    ];
    for (op, element, to, from, count) in maps {
        let [to, from, count] = [to, from, count].map(|v| word(&mut body, v));
        body.push(Instruction::Map {
            op,
            element,
            to,
            from,
            count,
        });
    }
    let zips = [
        (Binary::Add, Type::F32, 4600, 0, 256, 11),
        (Binary::Div, Type::F64, 4700, 512, 520, 5),
        (Binary::Min, Type::F32, 4800, 0, 256, 8),
        (Binary::Max, Type::F64, 4900, 512, 600, 3),
        (Binary::Copysign, Type::F32, 5000, 256, 0, 6),
        (Binary::Mul, Type::I64, 5100, 1280, 1300, 7),
        (Binary::Xor, Type::I32, 5200, 1024, 1060, 9),
        (Binary::Shl, Type::I32, 5300, 1024, 1100, 5),
        (Binary::Sub, Type::F32, 260, 256, 0, 12),
        (Binary::Add, Type::I32, 1024, 1024, 1028, 10),
        (Binary::Add, Type::I32, 1032, 1024, 1028, 10),
    ];
    for (op, element, to, a, b, count) in zips {
        let [to, a, b, count] = [to, a, b, count].map(|v| word(&mut body, v));
        body.push(Instruction::Zip {
            op,
            element,
            to,
            a,
            b,
            count,
        });
    }
    let mut values = Vec::new();
    let folds = [
        (Binary::Add, Value::F32(0.5_f32.to_bits()), 0, 13),
        (Binary::Mul, Value::I64(3), 1280, 6),
        (Binary::Max, Value::F64((-1000.0_f64).to_bits()), 512, 9),
        (Binary::Xor, Value::I32(0x55), 1024, 7),
    ];
    for (index, (op, start, from, count)) in (100..).zip(folds) {
        let to = self::register(index, start.ty());
        body.push(self::constant(to, start));
        let [from, count] = [from, count].map(|v| word(&mut body, v));
        body.push(Instruction::Reduce {
            op,
            to,
            from,
            count,
        });
        values.push(to);
    }
    let dots = [
        (Value::F32(0.25_f32.to_bits()), 0, 256, 15),
        (Value::I32(7), 1024, 1100, 9),
        (Value::F64(0), 512, 600, 6),
    ];
    for (index, (start, a, b, count)) in (110..).zip(dots) {
        let to = self::register(index, start.ty());
        body.push(self::constant(to, start));
        let [a, b, count] = [a, b, count].map(|v| word(&mut body, v));
        body.push(Instruction::Dot { to, a, b, count });
        values.push(to);
    }
    let axpys = [
        (Value::F32(1.5_f32.to_bits()), 0, 256, 13),
        (Value::F64((-0.5_f64).to_bits()), 512, 600, 7),
        (Value::I64(3), 1280, 1300, 5),
        (Value::I32((-2_i32).cast_unsigned()), 1024, 1040, 10),
        (Value::F32(2.0_f32.to_bits()), 0, 8, 9),
    ];
    for (index, (scale, x, y, count)) in (120..).zip(axpys) {
        let alpha = self::register(index, scale.ty());
        body.push(self::constant(alpha, scale));
        let [x, y, count] = [x, y, count].map(|v| word(&mut body, v));
        body.push(Instruction::Axpy { alpha, x, y, count });
    }
    let softmaxes = [
        (Type::F32, 7000, 0, 13),
        (Type::F64, 7200, 512, 5),
        (Type::F32, 256, 256, 6),
    ];
    for (element, to, from, count) in softmaxes {
        let [to, from, count] = [to, from, count].map(|v| word(&mut body, v));
        body.push(Instruction::Softmax {
            element,
            to,
            from,
            count,
        });
    }
    let (_, answers) = self::agree(self::data(), body, values);
    assert_eq!(answers.len(), 7);
}

#[test]
fn test_machine_gemm() {
    // Each product answers what the interpreted backend answers from the
    // default body, over vectors of columns and the remaining columns, and
    // over a product that writes over its own operand.
    let mut body = Vec::new();
    // the operands take the names from 1000 on, above every other register
    let mut names = 1000;
    let mut word = |body: &mut Vec<Instruction>, value: u32| {
        names += 1;
        let to = self::register(names, Type::I32);
        body.push(self::constant(to, Value::I32(value)));
        to
    };
    let products = [
        (Type::F32, [3, 7, 5], [(0, 5), (256, 9), (8192, 8)]),
        (Type::F64, [2, 3, 4], [(512, 4), (600, 3), (8400, 3)]),
        (Type::I32, [4, 6, 5], [(1024, 5), (1100, 6), (8600, 6)]),
        (Type::I64, [2, 5, 3], [(1280, 3), (1350, 5), (8800, 5)]),
        (Type::F32, [1, 8, 0], [(0, 1), (256, 8), (9500, 8)]),
        (Type::F32, [2, 4, 3], [(0, 3), (256, 4), (4, 4)]),
    ];
    for (element, [rows, columns, depth], matrices) in products {
        let [rows, columns, depth] =
            [rows, columns, depth].map(|v| word(&mut body, v));
        let [a, b, c] = matrices.map(|(address, stride)| Matrix {
            address: word(&mut body, address),
            stride: word(&mut body, stride),
        });
        body.push(Instruction::Gemm(Gemm {
            element,
            rows,
            columns,
            depth,
            a,
            b,
            c,
        }));
    }
    let (memory, _) = self::agree(self::data(), body, Vec::new());
    let cell =
        |at: usize| f32::from_le_bytes(memory[at..at + 4].try_into().unwrap());
    // c[0][0] sums the products of row 0 of a and column 0 of b in order
    let expected = (0..5).fold(0.0, |sum, k| {
        sum + self::single(k) * self::single(64 + 9 * k)
    });
    assert_eq!(cell(8192).to_bits(), expected.to_bits());
}

#[test]
fn test_machine_exp() {
    // `Exp` answers the base instructions of its default body bit for bit.
    let narrow = [-200.0_f32, -3.5, -0.5, 0.0, 0.7, 1.0, 10.25, 88.5, 100.0];
    let wide = [-800.0_f64, -3.5, 0.0, 0.7, 1.0, 10.25, 700.0, 800.0];
    let mut body = Vec::new();
    let mut values = Vec::new();
    let inputs = narrow
        .iter()
        .map(|x| Value::F32(x.to_bits()))
        .chain(wide.iter().map(|x| Value::F64(x.to_bits())));
    for (index, value) in (0..).step_by(2).zip(inputs) {
        let from = self::register(index, value.ty());
        let to = self::register(index + 1, value.ty());
        body.push(self::constant(from, value));
        body.push(Instruction::Exp { to, from });
        values.push(to);
    }
    let (_, answers) = self::agree(Vec::new(), body, values);
    assert_eq!(answers[3], Value::F32(1.0_f32.to_bits()));
    assert_eq!(answers[narrow.len() + 2], Value::F64(1.0_f64.to_bits()));
}

#[test]
fn test_machine_wide() {
    // A program of 64-bit addresses takes linear memory of 64-bit
    // addresses, where its 32-bit addresses widen with zero bits.
    let [at, to, from, length, count, pages, size] =
        [0, 1, 2, 3, 4, 5, 6].map(|index| self::register(index, Type::I64));
    let narrow = self::register(7, Type::I32);
    let [word, loaded, shrunk] =
        [8, 9, 10].map(|index| self::register(index, Type::I32));
    let [long, read, before] =
        [11, 12, 13].map(|index| self::register(index, Type::I64));
    let set = |to: Register, value: u64| self::constant(to, Value::I64(value));
    let body = vec![
        set(at, 64),
        self::constant(word, Value::I32(0x1234_5678)),
        Instruction::Store {
            from: word,
            access: self::at(at, 4, Bytes::Four, false),
        },
        Instruction::Load {
            to: loaded,
            access: self::at(at, 4, Bytes::Four, false),
            signed: false,
        },
        self::constant(narrow, Value::I32(96)),
        set(long, 0x0102_0304_0506_0708),
        Instruction::Store {
            from: long,
            access: self::at(narrow, 0, Bytes::Eight, false),
        },
        Instruction::Load {
            to: read,
            access: self::at(narrow, 0, Bytes::Eight, false),
            signed: false,
        },
        set(to, 200),
        set(from, 64),
        set(length, 16),
        Instruction::MemoryCopy { to, from, length },
        set(to, 300),
        set(from, 96),
        set(count, 2),
        Instruction::Zip {
            op: Binary::Add,
            element: Type::I32,
            to,
            a: from,
            b: at,
            count,
        },
        set(pages, 1),
        Instruction::MemoryGrow { to: before, pages },
        Instruction::MemorySize { to: size },
        Instruction::MemorySize { to: shrunk },
    ];
    let values = vec![loaded, read, before, size, shrunk];
    let (memory, answers) = self::agree(Vec::new(), body, values);
    let expected = [
        Value::I32(0x1234_5678),
        Value::I64(0x0102_0304_0506_0708),
        Value::I64(1),
        Value::I64(2),
        Value::I32(2),
    ];
    assert_eq!(answers, expected);
    assert_eq!(memory[204..208], [0x78, 0x56, 0x34, 0x12]);
    assert_eq!(memory[300..304], [0x08, 0x07, 0x06, 0x05]);
    assert_eq!(memory[304..308], [0x7c, 0x59, 0x36, 0x13]);
    let far = vec![
        set(at, 1 << 33),
        Instruction::Load {
            to: loaded,
            access: self::at(at, 0, Bytes::Four, false),
            signed: false,
        },
    ];
    let (_, answers) = self::enter(&self::returning(far, Vec::new()), &[]);
    assert_eq!(*answers.unwrap_err().kind(), ErrorKind::Interrupted);
}

#[test]
fn test_machine_environment() {
    // The machine lays linear memory, its data and the globals of a program,
    // and linear memory grows by pages.
    let program = Program {
        pages: 2,
        data: vec![Data {
            at: 3,
            bytes: vec![1, 2, 3],
        }],
        globals: vec![Value::I32(7), Value::F64(1.5_f64.to_bits())],
        ..Program::default()
    };
    let page = usize::try_from(PAGE).unwrap();
    let mut machine = WasmMachine::try_from(&program).unwrap();
    assert_eq!(machine.memory().len(), 2 * page);
    assert_eq!(machine.memory()[..7], [0, 0, 0, 1, 2, 3, 0]);
    assert_eq!(machine.globals(), program.globals.as_slice());
    assert_eq!(machine.grow(1), Some(2));
    assert_eq!(machine.memory().len(), 3 * page);
    assert_eq!(machine.grow(1 << 20), None);
    let stop = machine.enter(0, &[], &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Unsupported);
    let mut machine = WasmMachine::default();
    assert!(machine.memory().is_empty());
    assert_eq!(machine.grow(1), None);
    assert!(machine.globals().is_empty());
    let past = Program {
        data: vec![Data {
            at: 2 * PAGE - 1,
            bytes: vec![1, 2],
        }],
        ..program.clone()
    };
    let stop = WasmMachine::try_from(&past).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
    let huge = Program {
        pages: u64::MAX,
        ..program
    };
    let stop = WasmMachine::try_from(&huge).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::OutOfMemory);
}

#[test]
fn test_machine_jit() {
    // Each record compiles at its entry just in time, linear memory holds
    // its bytes from one entry to the next, and a call of a record the
    // machine has yet to compile stops the run.
    let address = self::register(0, Type::I32);
    let value = self::register(1, Type::I64);
    let access = self::at(address, 0, Bytes::Eight, false);
    let keep = vec![
        self::constant(address, Value::I32(16)),
        Instruction::Store {
            from: value,
            access,
        },
        Instruction::Return(Vec::new()),
    ];
    let load = vec![
        self::constant(address, Value::I32(16)),
        Instruction::Load {
            to: value,
            access,
            signed: false,
        },
        Instruction::Return(vec![value]),
    ];
    let call = vec![Instruction::Call {
        record: 3,
        arguments: Vec::new(),
        results: Vec::new(),
    }];
    let program = Program {
        entry: None,
        ..self::program(vec![
            self::record(vec![value], Vec::new(), keep),
            self::record(Vec::new(), vec![Type::I64], load),
            self::record(Vec::new(), Vec::new(), call),
            self::record(Vec::new(), Vec::new(), Vec::new()),
        ])
    };
    let mut machine = WasmMachine::default();
    let runs = [
        (0, vec![Value::I64(77)], Ok(vec![])),
        (1, vec![], Ok(vec![Value::I64(77)])),
        (2, vec![], Err(ErrorKind::Unsupported)),
    ];
    for (entry, arguments, expected) in runs {
        let program = Program {
            entry: Some(entry),
            ..program.clone()
        };
        let mut machines: [&mut dyn Machine; 1] = [&mut machine];
        let laid = JitBackend.compile(Compile {
            program: &program,
            guard: &(),
            placement: &(),
            machines: &mut machines,
        });
        assert!(
            laid.unwrap()
                .is_some_and(|(index, bytes)| index == 0 && bytes > 0)
        );
        let size = expected.as_ref().map_or(0, Vec::len);
        let mut results = vec![Value::I64(0); size];
        let entered = machine.enter(entry, &arguments, &mut results);
        let answered = entered.map(|()| results).map_err(|stop| *stop.kind());
        assert_eq!(answered, expected, "{entry}");
    }
    let stop = machine.enter(3, &[], &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Unsupported);
}

#[test]
fn test_machine_fuel() {
    // The machine runs a loop as it stands, and the fuel plugin bounds an
    // endless one, its global holding the fuel left.
    let body = vec![Instruction::Label(Label(0)), Instruction::Jump(Label(0))];
    let record = self::record(Vec::new(), Vec::new(), body);
    let mut program = self::program(vec![record]);
    let mut machine = WasmMachine::default();
    let offers = [machine.capabilities()];
    FuelPlugin::from(Some(1000))
        .transform(&mut program, &offers)
        .unwrap();
    self::compile(&program, &mut machine).unwrap();
    let stop = machine.enter(0, &[], &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Interrupted);
    assert!(matches!(machine.globals(), [Value::I64(fuel)] if *fuel < 1000));
}

#[test]
fn test_machine_emitter() {
    // Fresh names start above the names of the record, and the record runs
    // the instructions written through the emitter.
    let parameter = self::register(9, Type::I64);
    let record = self::record(vec![parameter], vec![Type::I64], Vec::new());
    let program = self::program(vec![record]);
    let mut machine = WasmMachine::default();
    machine.open(&program, 0).unwrap();
    let to = machine.register(Type::I64);
    assert_eq!(to, self::register(10, Type::I64));
    assert_eq!(machine.label(), Label(10));
    machine.emit_const(to, Value::I64(5)).unwrap();
    machine.emit_binary(Binary::Add, to, to, parameter).unwrap();
    machine.emit_return(&[to]).unwrap();
    assert!(machine.close().unwrap() > 0);
    let mut results = [Value::I64(0)];
    machine.enter(0, &[Value::I64(4)], &mut results).unwrap();
    assert_eq!(results, [Value::I64(9)]);
}

#[test]
fn test_machine_open_close() {
    // A close needs an open record, an open needs a record of the program,
    // and a record past the end of its body answers zeros.
    let results = vec![Type::I32, Type::F64];
    let record = self::record(Vec::new(), results, Vec::new());
    let program = self::program(vec![record]);
    let mut machine = WasmMachine::default();
    let stop = machine.close().unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
    let stop = machine.open(&program, 1).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
    machine.open(&program, 0).unwrap();
    assert!(machine.close().unwrap() > 0);
    assert_eq!(machine.memory().len(), usize::try_from(PAGE).unwrap());
    let mut results = [Value::I64(1); 2];
    machine.enter(0, &[], &mut results).unwrap();
    assert_eq!(results, [Value::I32(0), Value::F64(0)]);
}

#[test]
fn test_machine_module() {
    // The machine answers the bytes of its module: the empty module before
    // any program, and the same module from one entry to the next.
    let empty = Vec::<u8>::from(&WasmMachine::default());
    assert_eq!(empty, b"\0asm\x01\0\0\0");
    let to = self::register(0, Type::I32);
    let body = vec![self::constant(to, Value::I32(42))];
    let program = self::returning(body, vec![to]);
    let mut machine = WasmMachine::default();
    self::compile(&program, &mut machine).unwrap();
    let module = Vec::<u8>::from(&machine);
    assert!(module.starts_with(&empty) && module.len() > empty.len());
    for _ in 0..2 {
        let mut results = [Value::I32(0)];
        machine.enter(0, &[], &mut results).unwrap();
        assert_eq!(results, [Value::I32(42)]);
        assert_eq!(Vec::<u8>::from(&machine), module);
    }
}

#[test]
fn test_machine_invalid() {
    // An instruction outside the types of its registers, a call outside the
    // program and a transfer to a label outside the record stop the
    // compilation, and a module the engine reads as ill typed stops the
    // entry.
    let [narrow, wide, single, double] = [
        (0, Type::I32),
        (1, Type::I64),
        (2, Type::F32),
        (3, Type::F64),
    ]
    .map(|(index, ty)| self::register(index, ty));
    let unary = |op, to, from| Instruction::Unary { op, to, from };
    let rows = [
        (unary(Unary::Clz, single, single), ErrorKind::InvalidData),
        (unary(Unary::Sqrt, narrow, narrow), ErrorKind::InvalidData),
        (
            unary(Unary::Extend32S, narrow, narrow),
            ErrorKind::InvalidData,
        ),
        (
            Instruction::Binary {
                op: Binary::Div,
                to: narrow,
                a: narrow,
                b: narrow,
            },
            ErrorKind::InvalidData,
        ),
        (
            Instruction::Compare {
                op: Compare::Lt,
                to: narrow,
                a: wide,
                b: wide,
            },
            ErrorKind::InvalidData,
        ),
        (
            Instruction::Convert {
                op: Convert::Wrap,
                to: narrow,
                from: narrow,
            },
            ErrorKind::InvalidData,
        ),
        (
            Instruction::Load {
                to: narrow,
                access: self::at(narrow, 0, Bytes::Eight, false),
                signed: false,
            },
            ErrorKind::InvalidData,
        ),
        (
            Instruction::Atomic {
                op: Atomic::Add,
                to: single,
                access: self::at(narrow, 0, Bytes::Four, true),
                value: single,
            },
            ErrorKind::InvalidData,
        ),
        (
            Instruction::Exchange {
                to: double,
                access: self::at(narrow, 0, Bytes::Eight, true),
                expected: double,
                replacement: double,
            },
            ErrorKind::InvalidData,
        ),
        (
            Instruction::GlobalGet {
                to: narrow,
                global: 0,
            },
            ErrorKind::InvalidData,
        ),
        (
            Instruction::Map {
                op: Unary::Sqrt,
                element: Type::I32,
                to: narrow,
                from: narrow,
                count: narrow,
            },
            ErrorKind::InvalidData,
        ),
        (
            Instruction::Zip {
                op: Binary::Shl,
                element: Type::F32,
                to: narrow,
                a: narrow,
                b: narrow,
                count: narrow,
            },
            ErrorKind::InvalidData,
        ),
        (
            Instruction::Softmax {
                element: Type::I32,
                to: narrow,
                from: narrow,
                count: narrow,
            },
            ErrorKind::InvalidData,
        ),
        (Instruction::Jump(Label(9)), ErrorKind::InvalidData),
        (
            Instruction::Call {
                record: 5,
                arguments: Vec::new(),
                results: Vec::new(),
            },
            ErrorKind::InvalidInput,
        ),
        (
            Instruction::Host {
                import: 0,
                arguments: Vec::new(),
                results: Vec::new(),
            },
            ErrorKind::InvalidInput,
        ),
    ];
    for (row, kind) in rows {
        let program = self::returning(vec![row.clone()], Vec::new());
        let stop = self::compile(&program, &mut WasmMachine::default());
        assert_eq!(*stop.unwrap_err().kind(), kind, "{row:?}");
    }
    let body = vec![
        self::constant(narrow, Value::I32(1)),
        Instruction::Move {
            to: wide,
            from: narrow,
        },
        Instruction::Return(vec![wide]),
    ];
    let program =
        self::program(vec![self::record(Vec::new(), vec![Type::I32], body)]);
    let (_, answers) = self::enter(&program, &[]);
    assert_eq!(*answers.unwrap_err().kind(), ErrorKind::InvalidData);
}

#[test]
fn test_machine_unsupported() {
    // An import of the program lies outside the machine, and so does a
    // record the machine has yet to compile.
    let argument = self::register(0, Type::I32);
    let body = vec![
        self::constant(argument, Value::I32(1)),
        Instruction::Host {
            import: 0,
            arguments: vec![argument],
            results: Vec::new(),
        },
    ];
    let program = Program {
        imports: vec![Import {
            name: "print".into(),
            parameters: vec![Type::I32],
            results: Vec::new(),
        }],
        ..self::returning(body, Vec::new())
    };
    let (mut machine, answers) = self::enter(&program, &[]);
    assert_eq!(*answers.unwrap_err().kind(), ErrorKind::Unsupported);
    let stop = machine.enter(1, &[], &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Unsupported);
    let stop = WasmMachine::default().enter(0, &[], &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Unsupported);
}

/// Answers the access of `bytes` at `address` plus `offset`.
fn at(address: Register, offset: u64, bytes: Bytes, atomic: bool) -> Access {
    Access {
        address,
        offset,
        bytes,
        atomic,
    }
}

/// Runs the entry of `body` over linear memory that holds `data` from
/// address 0, compiled ahead of time on one machine and stepped by the
/// interpreted backend on the guest state of another, and answers linear
/// memory and the values the entry returns from `values` once both runs
/// agree.
fn agree(
    data: Vec<u8>,
    body: Vec<Instruction>,
    values: Vec<Register>,
) -> (Vec<u8>, Vec<Value>) {
    let mut program = self::returning(body, values);
    program.data = vec![Data { at: 0, bytes: data }];
    let (mut machine, answers) = self::enter(&program, &[]);
    let (memory, answers) = (machine.memory().to_vec(), answers.unwrap());
    let mut stepping = WasmMachine::try_from(&program).unwrap();
    let mut machines: [&mut dyn Machine; 1] = [&mut stepping];
    let stepped = InterpretBackend.compile(Compile {
        program: &program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    });
    assert_eq!(answers, stepped.unwrap().unwrap());
    let stepped = stepping.memory();
    let differ = memory.iter().zip(&*stepped).position(|(x, y)| x != y);
    assert_eq!((differ, memory.len()), (None, stepped.len()));
    (memory, answers)
}

/// Answers the values the entry of `body` returns from `values`.
fn answers(body: Vec<Instruction>, values: Vec<Register>) -> Vec<Value> {
    let (_, answers) = self::enter(&self::returning(body, values), &[]);
    answers.unwrap()
}

/// Answers `op` over `to` and `b` into `to`.
fn binary(op: Binary, to: Register, b: Register) -> Instruction {
    Instruction::Binary { op, to, a: to, b }
}

/// Answers the values that `ops` over `a` and `b` answer.
fn binaries(ops: &[Binary], [a, b]: [Value; 2]) -> Vec<Value> {
    let [x, y] = [0, 1].map(|index| self::register(index, a.ty()));
    let mut body = vec![self::constant(x, a), self::constant(y, b)];
    let mut values = Vec::new();
    for (index, &op) in (2..).zip(ops) {
        let to = self::register(index, a.ty());
        body.push(Instruction::Binary { op, to, a: x, b: y });
        values.push(to);
    }
    self::answers(body, values)
}

/// Answers the bits of `value`.
fn bits(value: Value) -> u64 {
    match value {
        Value::I32(bits) | Value::F32(bits) => u64::from(bits),
        Value::I64(bits) | Value::F64(bits) => bits,
    }
}

/// Answers the values that the comparisons `ops` over `a` and `b` answer.
fn compares(ops: &[Compare], [a, b]: [Value; 2]) -> Vec<Value> {
    let [x, y] = [0, 1].map(|index| self::register(index, a.ty()));
    let mut body = vec![self::constant(x, a), self::constant(y, b)];
    let mut values = Vec::new();
    for (index, &op) in (2..).zip(ops) {
        let to = self::register(index, Type::I32);
        body.push(Instruction::Compare { op, to, a: x, b: y });
        values.push(to);
    }
    self::answers(body, values)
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

/// Answers the bytes of linear memory the array and matrix programs read:
/// 64 floats of 32 bits from address 0, 64 more of them above zero from 256,
/// 64 floats of 64 bits from 512, and 64 integers of 32 bits from 1024 and
/// of 64 bits from 1280.
fn data() -> Vec<u8> {
    let mut data = Vec::new();
    for k in 0..64 {
        data.extend(self::single(k).to_le_bytes());
    }
    for k in 64..128 {
        data.extend(self::single(k).to_le_bytes());
    }
    for k in 0..64 {
        let x = f64::from(k - 30) * 1.25 + 0.0625;
        data.extend(x.to_le_bytes());
    }
    for k in 0..64_u32 {
        data.extend(k.wrapping_mul(0x9e37_79b9).to_le_bytes());
    }
    for k in 0..64_u64 {
        data.extend((k * k * 0x0123_4567_89ab).to_le_bytes());
    }
    data
}

/// Answers the body that writes `op` over `a` and `b` into register 2.
fn divide(op: Binary, a: Value, b: Value) -> Vec<Instruction> {
    let [x, y, z] = [0, 1, 2].map(|index| self::register(index, a.ty()));
    vec![
        self::constant(x, a),
        self::constant(y, b),
        Instruction::Binary {
            op,
            to: z,
            a: x,
            b: y,
        },
    ]
}

/// Compiles `program` ahead of time on a fresh machine, enters its entry
/// with `arguments`, and answers the machine and the values it returns.
fn enter(
    program: &Program,
    arguments: &[Value],
) -> (WasmMachine, Result<Vec<Value>>) {
    let mut machine = WasmMachine::default();
    self::compile(program, &mut machine).unwrap();
    let entry = program.entry.unwrap();
    let record = &program.records[usize::try_from(entry).unwrap()];
    let mut results = vec![Value::I64(0); record.results.len()];
    let entered = machine.enter(entry, arguments, &mut results);
    (machine, entered.map(|()| results))
}

/// Runs the entry of `body` over linear memory that holds `data` from address
/// 0, and answers linear memory and the values it returns from `values`.
fn over(
    data: Vec<u8>,
    body: Vec<Instruction>,
    values: Vec<Register>,
) -> (Vec<u8>, Vec<Value>) {
    let mut program = self::returning(body, values);
    program.data = vec![Data { at: 0, bytes: data }];
    let (mut machine, answers) = self::enter(&program, &[]);
    (machine.memory().to_vec(), answers.unwrap())
}

/// Answers the program of `records` over one page of linear memory, the
/// first record the entry.
fn program(records: Vec<Record>) -> Program {
    Program {
        entry: Some(0),
        records,
        pages: 1,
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
fn returning(mut body: Vec<Instruction>, values: Vec<Register>) -> Program {
    let results = values.iter().map(|each| each.ty).collect();
    body.push(Instruction::Return(values));
    self::program(vec![self::record(Vec::new(), results, body)])
}

/// Answers float `k` of the data: below 64 the floats around zero, and from
/// 64 the floats above zero.
fn single(k: usize) -> f32 {
    let x = f32::from(u16::try_from(k % 64).unwrap()) - 20.0;
    let x = x * 0.75 + 0.125;
    if k < 64 { x } else { x.abs() + 0.5 }
}

/// Answers the bits of the values that `ops` over `x` answer, `Eqz` into a
/// 32-bit register.
fn unaries(ops: &[Unary], x: Value) -> Vec<u64> {
    let from = self::register(0, x.ty());
    let mut body = vec![self::constant(from, x)];
    let mut values = Vec::new();
    for (index, &op) in (1..).zip(ops) {
        let ty = if op == Unary::Eqz { Type::I32 } else { x.ty() };
        let to = self::register(index, ty);
        body.push(Instruction::Unary { op, to, from });
        values.push(to);
    }
    self::answers(body, values)
        .into_iter()
        .map(self::bits)
        .collect()
}
