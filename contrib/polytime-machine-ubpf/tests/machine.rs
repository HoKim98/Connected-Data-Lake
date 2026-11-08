use ::polytime_backend_aot::AotBackend;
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
    machine::{Capabilities, Environment, Machine},
    plugin::Plugin,
};
use ::polytime_machine_ebpf::EbpfMachine;
use ::polytime_machine_ubpf::UbpfMachine;
use ::polytime_plugin_fuel::FuelPlugin;
use ::wasm_direct_core::{error::ErrorKind, primitive::SplitPrimitive};

/// A comparison and its spelling in Rust over 32-bit values.
type Compared = (Compare, fn(u32, u32) -> bool);

/// An operation on two values and its spelling in Rust over `T`.
type Spelled<T> = (Binary, fn(T, T) -> T);

#[test]
fn test_machine_capabilities() {
    // The machine spells what the eBPF Machine spells and demands zero
    // attributes, its run keeping every access inside the guest state.
    let spells = Families::ATOMIC
        | Families::DIVIDE
        | Families::GROW
        | Families::MEMORY
        | Families::ARRAY
        | Families::MATRIX;
    let capabilities = Capabilities {
        spells,
        accelerates: Families::empty(),
        demands: Attributes::empty(),
        architecture: Architecture::Ebpf,
    };
    assert_eq!(UbpfMachine::default().capabilities(), capabilities);
    assert_eq!(EbpfMachine::default().capabilities().spells, spells);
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
fn test_machine_convert() {
    // Each answer takes the type its register holds, floats among them.
    let wide = self::register(0, Type::I64);
    let narrow = self::register(1, Type::I32);
    let double = self::register(2, Type::F64);
    let [wrapped, signed, unsigned, float, bits] = [
        (3, Type::I32),
        (4, Type::I64),
        (5, Type::I64),
        (6, Type::F64),
        (7, Type::I64),
    ]
    .map(|(index, ty)| self::register(index, ty));
    let convert = |op, to, from| Instruction::Convert { op, to, from };
    let body = vec![
        self::constant(wide, Value::I64(0x1234_5678_9abc_def0)),
        self::constant(narrow, Value::I32(0x8000_0001)),
        self::constant(double, Value::F64(1.5_f64.to_bits())),
        convert(Convert::Wrap, wrapped, wide),
        convert(Convert::ExtendS, signed, narrow),
        convert(Convert::ExtendU, unsigned, narrow),
        convert(Convert::Reinterpret, float, wide),
        convert(Convert::Reinterpret, bits, double),
    ];
    let values = vec![wrapped, signed, unsigned, float, bits];
    let expected = [
        Value::I32(0x9abc_def0),
        Value::I64(0xffff_ffff_8000_0001),
        Value::I64(0x8000_0001),
        Value::F64(0x1234_5678_9abc_def0),
        Value::I64(1.5_f64.to_bits()),
    ];
    assert_eq!(self::answers(body, values), expected);
}

#[test]
fn test_machine_traps() {
    // Each body stops at its trap, the access past linear memory and the
    // atomic access off its alignment among them.
    let address = self::register(0, Type::I32);
    let load = |at: u32, atomic: bool| {
        vec![
            self::constant(address, Value::I32(at)),
            Instruction::Load {
                to: self::register(1, Type::I32),
                access: self::at(address, 0, Bytes::Four, atomic),
                signed: false,
            },
        ]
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
        load(2, true),
        load(page - 2, false),
        load(u32::MAX, false),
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
        let answers = self::answers(self::divide(Binary::RemS, a, b), vec![to]);
        assert_eq!(self::bits(answers[0]), 0);
    }
    // A trap inside a callee stops its caller, and the next run starts
    // afresh.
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
    let mut machine = UbpfMachine::default();
    self::compile(&program, &mut machine).unwrap();
    let mut results = [Value::I64(0)];
    let stop = machine
        .enter(0, &[Value::I64(1)], &mut results)
        .unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Interrupted);
    machine.enter(0, &[Value::I64(0)], &mut results).unwrap();
    assert_eq!(results, [Value::I64(7)]);
}

#[test]
fn test_machine_memory() {
    // Linear memory holds the data of the program, every width of load and
    // store reaches it, and its size stays at one page.
    let base = self::register(0, Type::I32);
    let loads = [
        (Type::I32, 0, Bytes::One, false),
        (Type::I32, 0, Bytes::One, true),
        (Type::I32, 0, Bytes::Two, true),
        (Type::I32, 0, Bytes::Four, false),
        (Type::I64, 0, Bytes::Two, false),
        (Type::I64, 4, Bytes::Four, true),
        (Type::I64, 0, Bytes::Eight, false),
    ];
    let mut body = vec![self::constant(base, Value::I32(8))];
    let mut values = Vec::new();
    for (index, (ty, offset, bytes, signed)) in (1..).zip(loads) {
        let to = self::register(index, ty);
        let access = self::at(base, offset, bytes, false);
        body.push(Instruction::Load { to, access, signed });
        values.push(to);
    }
    let [wide, narrow] = [(20, Type::I64), (21, Type::I32)]
        .map(|(index, ty)| self::register(index, ty));
    body.extend([
        self::constant(wide, Value::I64(0x1122_3344_5566_7788)),
        self::constant(narrow, Value::I32(0xaabb_ccdd)),
        Instruction::Store {
            from: wide,
            access: self::at(base, 16, Bytes::Eight, false),
        },
        Instruction::Store {
            from: narrow,
            access: self::at(base, 32, Bytes::Two, false),
        },
        Instruction::Store {
            from: narrow,
            access: self::at(base, 35, Bytes::One, false),
        },
    ]);
    let [size, zero, one, kept, grown] =
        [22, 23, 24, 25, 26].map(|index| self::register(index, Type::I32));
    body.extend([
        Instruction::MemorySize { to: size },
        self::constant(zero, Value::I32(0)),
        self::constant(one, Value::I32(1)),
        Instruction::MemoryGrow {
            to: kept,
            pages: zero,
        },
        Instruction::MemoryGrow {
            to: grown,
            pages: one,
        },
    ]);
    values.extend([size, kept, grown]);
    let data = vec![0x80, 0xff, 0x01, 0x02, 0x03, 0x04, 0x05, 0x86];
    let mut program = self::returning(body, values);
    program.data = vec![Data { at: 8, bytes: data }];
    let (mut machine, answers) = self::enter(&program, &[]);
    let expected = [
        Value::I32(0x80),
        Value::I32(0xffff_ff80),
        Value::I32(0xffff_ff80),
        Value::I32(0x0201_ff80),
        Value::I64(0xff80),
        Value::I64(0xffff_ffff_8605_0403),
        Value::I64(0x8605_0403_0201_ff80),
        Value::I32(1),
        Value::I32(1),
        Value::I32(u32::MAX),
    ];
    assert_eq!(answers.unwrap(), expected);
    let memory = machine.memory();
    assert_eq!(memory.len(), usize::try_from(PAGE).unwrap());
    assert_eq!(memory[24..32], 0x1122_3344_5566_7788_u64.to_le_bytes());
    assert_eq!(memory[40..44], [0xdd, 0xcc, 0, 0xdd]);
    assert_eq!(machine.grow(1), None);
}

#[test]
fn test_machine_globals() {
    // The globals hold their values across runs, each in its own type.
    let narrow = self::register(0, Type::I32);
    let wide = self::register(1, Type::I64);
    let large = self::register(2, Type::I64);
    let body = vec![
        Instruction::GlobalGet {
            to: narrow,
            global: 0,
        },
        Instruction::GlobalGet {
            to: wide,
            global: 1,
        },
        Instruction::Binary {
            op: Binary::Add,
            to: narrow,
            a: narrow,
            b: narrow,
        },
        Instruction::GlobalSet {
            global: 0,
            from: narrow,
        },
        self::constant(large, Value::I64(1 << 40)),
        Instruction::GlobalSet {
            global: 1,
            from: large,
        },
    ];
    let mut program = self::returning(body, vec![narrow, wide]);
    program.globals = vec![Value::I32(7), Value::I64(5)];
    let mut machine = UbpfMachine::default();
    self::compile(&program, &mut machine).unwrap();
    let mut results = [Value::I64(0); 2];
    machine.enter(0, &[], &mut results).unwrap();
    assert_eq!(results, [Value::I32(14), Value::I64(5)]);
    assert_eq!(machine.globals(), [Value::I32(14), Value::I64(1 << 40)]);
    machine.enter(0, &[], &mut results).unwrap();
    assert_eq!(results, [Value::I32(28), Value::I64(1 << 40)]);
    assert_eq!(machine.globals(), [Value::I32(28), Value::I64(1 << 40)]);
}

#[test]
fn test_machine_atomics() {
    // Each read-modify-write answers the value it read, an exchange writes
    // its replacement where memory holds the value it expects, and atomic
    // loads and stores reach memory whole.
    let base = self::register(0, Type::I32);
    let wide = |index| self::register(index, Type::I64);
    let narrow = |index| self::register(index, Type::I32);
    let atomic = |op, to, bytes: Bytes, value| {
        let offset = if bytes == Bytes::Eight { 0 } else { 8 };
        Instruction::Atomic {
            op,
            to,
            access: self::at(base, offset, bytes, true),
            value,
        }
    };
    let exchange = |to, expected, replacement| Instruction::Exchange {
        to,
        access: self::at(base, 0, Bytes::Eight, true),
        expected,
        replacement,
    };
    let body = vec![
        self::constant(base, Value::I32(0)),
        self::constant(wide(1), Value::I64(5)),
        self::constant(wide(2), Value::I64(3)),
        self::constant(wide(3), Value::I64(12)),
        self::constant(wide(4), Value::I64(99)),
        self::constant(narrow(5), Value::I32(0x3c)),
        self::constant(narrow(6), Value::I32(0x0f)),
        self::constant(narrow(7), Value::I32(0x55)),
        atomic(Atomic::Add, wide(10), Bytes::Eight, wide(1)),
        atomic(Atomic::Sub, wide(11), Bytes::Eight, wide(2)),
        atomic(Atomic::And, narrow(12), Bytes::Four, narrow(5)),
        atomic(Atomic::Or, narrow(13), Bytes::Four, narrow(6)),
        atomic(Atomic::Xor, narrow(14), Bytes::Four, narrow(7)),
        atomic(Atomic::Swap, narrow(15), Bytes::Four, narrow(6)),
        exchange(wide(16), wide(3), wide(4)),
        exchange(wide(17), wide(3), wide(1)),
        Instruction::Fence,
        Instruction::Load {
            to: wide(18),
            access: self::at(base, 0, Bytes::Eight, true),
            signed: false,
        },
        Instruction::Store {
            from: narrow(7),
            access: self::at(base, 16, Bytes::Four, true),
        },
    ];
    let values = [10, 11, 16, 17, 18].map(wide);
    let flags = [12, 13, 14, 15].map(narrow);
    let mut program =
        self::returning(body, [values.as_slice(), &flags].concat());
    let data = [10_u64.to_le_bytes(), 0xf0_u64.to_le_bytes()];
    program.data = vec![Data {
        at: 0,
        bytes: data.as_flattened().to_vec(),
    }];
    let (mut machine, answers) = self::enter(&program, &[]);
    let expected = [
        Value::I64(10),
        Value::I64(15),
        Value::I64(12),
        Value::I64(99),
        Value::I64(99),
        Value::I32(0xf0),
        Value::I32(0x30),
        Value::I32(0x3f),
        Value::I32(0x6a),
    ];
    assert_eq!(answers.unwrap(), expected);
    let memory = machine.memory();
    assert_eq!(memory[..8], 99_u64.to_le_bytes());
    assert_eq!(memory[8..12], 0x0f_u32.to_le_bytes());
    assert_eq!(memory[16..20], 0x55_u32.to_le_bytes());
}

#[test]
fn test_machine_calls() {
    // Calls pass values through the exchange area in both directions, each
    // record spans the code bytes of the eBPF Machine, and a run spans eight
    // frames.
    let wide = |index| self::register(index, Type::I64);
    let entry = vec![
        self::constant(wide(1), Value::I64(10)),
        self::constant(wide(2), Value::I64(3)),
        Instruction::Call {
            record: 1,
            arguments: vec![wide(0), wide(1), wide(2)],
            results: vec![wide(3), wide(4)],
        },
        Instruction::Return(vec![wide(3), wide(4)]),
    ];
    let middle = vec![
        Instruction::Call {
            record: 2,
            arguments: vec![wide(0), wide(1)],
            results: vec![wide(3)],
        },
        self::binary(Binary::Add, wide(3), wide(2)),
        self::binary(Binary::Sub, wide(1), wide(2)),
        Instruction::Return(vec![wide(3), wide(1)]),
    ];
    let leaf = vec![
        self::binary(Binary::Mul, wide(0), wide(1)),
        Instruction::Return(vec![wide(0)]),
    ];
    let program = self::program(vec![
        self::record(vec![wide(0)], vec![Type::I64; 2], entry),
        self::record(
            vec![wide(0), wide(1), wide(2)],
            vec![Type::I64; 2],
            middle,
        ),
        self::record(vec![wide(0), wide(1)], vec![Type::I64], leaf),
    ]);
    let (_, answers) = self::enter(&program, &[Value::I64(4)]);
    assert_eq!(answers.unwrap(), [Value::I64(43), Value::I64(7)]);
    let laid = self::compile(&program, &mut UbpfMachine::default());
    let words = self::compile(&program, &mut EbpfMachine::default());
    assert_eq!(laid.unwrap(), words.unwrap());
    // Record 1 answers n through n nested calls of itself.
    let flag = self::register(2, Type::I32);
    let count = vec![
        self::constant(wide(1), Value::I64(1)),
        Instruction::Unary {
            op: Unary::Eqz,
            to: flag,
            from: wide(0),
        },
        Instruction::Branch {
            condition: flag,
            to: Label(0),
        },
        Instruction::Binary {
            op: Binary::Sub,
            to: wide(3),
            a: wide(0),
            b: wide(1),
        },
        Instruction::Call {
            record: 1,
            arguments: vec![wide(3)],
            results: vec![wide(3)],
        },
        self::binary(Binary::Add, wide(3), wide(1)),
        Instruction::Return(vec![wide(3)]),
        Instruction::Label(Label(0)),
        Instruction::Return(vec![wide(0)]),
    ];
    let entry = vec![
        Instruction::Call {
            record: 1,
            arguments: vec![wide(0)],
            results: vec![wide(1)],
        },
        Instruction::Return(vec![wide(1)]),
    ];
    let program = self::program(vec![
        self::record(vec![wide(0)], vec![Type::I64], entry),
        self::record(vec![wide(0)], vec![Type::I64], count),
    ]);
    let mut machine = UbpfMachine::default();
    self::compile(&program, &mut machine).unwrap();
    let mut results = [Value::I64(0)];
    machine.enter(0, &[Value::I64(6)], &mut results).unwrap();
    assert_eq!(results, [Value::I64(6)]);
    let stop = machine
        .enter(0, &[Value::I64(7)], &mut results)
        .unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Interrupted);
}

#[test]
fn test_machine_control() {
    // A switch picks a constant, a loop sums 1 to 10, and a select picks
    // between the two.
    let narrow = |index| self::register(index, Type::I32);
    let [index, picked, sum, left, one, done, chosen] =
        [0, 1, 2, 3, 4, 5, 6].map(narrow);
    let body = vec![
        Instruction::Switch {
            index,
            targets: vec![Label(0), Label(1)],
            default: Label(2),
        },
        Instruction::Label(Label(0)),
        self::constant(picked, Value::I32(100)),
        Instruction::Jump(Label(3)),
        Instruction::Label(Label(1)),
        self::constant(picked, Value::I32(200)),
        Instruction::Jump(Label(3)),
        Instruction::Label(Label(2)),
        self::constant(picked, Value::I32(300)),
        Instruction::Label(Label(3)),
        self::constant(sum, Value::I32(0)),
        self::constant(left, Value::I32(10)),
        self::constant(one, Value::I32(1)),
        Instruction::Label(Label(4)),
        Instruction::Unary {
            op: Unary::Eqz,
            to: done,
            from: left,
        },
        Instruction::Branch {
            condition: done,
            to: Label(5),
        },
        self::binary(Binary::Add, sum, left),
        self::binary(Binary::Sub, left, one),
        Instruction::Jump(Label(4)),
        Instruction::Label(Label(5)),
        Instruction::Select {
            to: chosen,
            condition: index,
            then: picked,
            otherwise: sum,
        },
        Instruction::Return(vec![picked, sum, chosen]),
    ];
    let record = self::record(vec![index], vec![Type::I32; 3], body);
    let program = self::program(vec![record]);
    for (k, picked) in [(0, 100), (1, 200), (5, 300)] {
        let chosen = if k == 0 { 55 } else { picked };
        let (_, answers) = self::enter(&program, &[Value::I32(k)]);
        let expected = [picked, 55, chosen].map(Value::I32);
        assert_eq!(answers.unwrap(), expected, "{k}");
    }
}

#[test]
fn test_machine_bulk() {
    // A copy into a range above its overlapping source runs from its last
    // byte, a copy below runs from its first, and a fill writes the low byte
    // of its value.
    let narrow = |index| self::register(index, Type::I32);
    let address = |index, at| self::constant(narrow(index), Value::I32(at));
    let body = vec![
        address(0, 4),
        address(1, 0),
        address(2, 8),
        Instruction::MemoryCopy {
            to: narrow(0),
            from: narrow(1),
            length: narrow(2),
        },
        address(3, 16),
        address(4, 18),
        address(5, 4),
        Instruction::MemoryCopy {
            to: narrow(3),
            from: narrow(4),
            length: narrow(5),
        },
        address(6, 32),
        address(7, 0x1ab),
        address(8, 5),
        Instruction::MemoryFill {
            to: narrow(6),
            value: narrow(7),
            length: narrow(8),
        },
    ];
    let (memory, _) = self::over((1..=24).collect(), body, Vec::new());
    let mut expected: Vec<u8> = (1..=24).collect();
    expected.copy_within(0..8, 4);
    expected.copy_within(18..22, 16);
    expected.extend([0; 8]);
    expected.extend([0xab; 5]);
    assert_eq!(memory[..37], expected);
}

#[test]
fn test_machine_arrays() {
    // Each operation over arrays runs through the base instructions of its
    // default body.
    let narrow = |index| self::register(index, Type::I32);
    let address = |index, at| self::constant(narrow(index), Value::I32(at));
    let data = self::bytes(&[1, 2, 3, 4, 10, 20, 30, 40]);
    let body = vec![
        address(0, 32),
        address(1, 0),
        address(2, 4),
        Instruction::Map {
            op: Unary::Popcnt,
            element: Type::I32,
            to: narrow(0),
            from: narrow(1),
            count: narrow(2),
        },
    ];
    let (memory, _) = self::over(data.clone(), body, Vec::new());
    assert_eq!(self::lanes(&memory[32..48]), [1, 1, 2, 1]);
    let body = vec![
        address(0, 32),
        address(1, 0),
        address(2, 16),
        address(3, 4),
        Instruction::Zip {
            op: Binary::Mul,
            element: Type::I32,
            to: narrow(0),
            a: narrow(1),
            b: narrow(2),
            count: narrow(3),
        },
    ];
    let (memory, _) = self::over(data.clone(), body, Vec::new());
    assert_eq!(self::lanes(&memory[32..48]), [10, 40, 90, 160]);
    let body = vec![
        address(0, 100),
        address(1, 16),
        address(2, 4),
        Instruction::Reduce {
            op: Binary::Add,
            to: narrow(0),
            from: narrow(1),
            count: narrow(2),
        },
        address(3, 1),
        address(4, 0),
        Instruction::Dot {
            to: narrow(3),
            a: narrow(4),
            b: narrow(1),
            count: narrow(2),
        },
        address(5, 3),
        Instruction::Axpy {
            alpha: narrow(5),
            x: narrow(4),
            y: narrow(1),
            count: narrow(2),
        },
    ];
    let (memory, answers) =
        self::over(data.clone(), body, vec![narrow(0), narrow(3)]);
    assert_eq!(answers, [Value::I32(200), Value::I32(301)]);
    assert_eq!(self::lanes(&memory[16..32]), [13, 26, 39, 52]);
    let matrix = |address, stride| Matrix {
        address: narrow(address),
        stride: narrow(stride),
    };
    let body = vec![
        address(0, 2),
        address(1, 2),
        address(2, 3),
        address(3, 64),
        address(4, 3),
        address(5, 96),
        address(6, 2),
        address(7, 128),
        Instruction::Gemm(Gemm {
            element: Type::I32,
            rows: narrow(0),
            columns: narrow(1),
            depth: narrow(2),
            a: matrix(3, 4),
            b: matrix(5, 6),
            c: matrix(7, 6),
        }),
    ];
    let mut data = vec![0; 64];
    data.extend(self::bytes(&[1, 2, 3, 4, 5, 6, 0, 0, 7, 8, 9, 10, 11, 12]));
    let (memory, _) = self::over(data, body, Vec::new());
    assert_eq!(self::lanes(&memory[128..144]), [58, 64, 139, 154]);
}

#[test]
fn test_machine_context() {
    // The entry takes its one argument as the context in r1, zero where the
    // caller passes none.
    let context = self::register(0, Type::I64);
    let body = vec![Instruction::Return(vec![context])];
    let record = self::record(vec![context], vec![Type::I64], body);
    let program = self::program(vec![record]);
    let mut machine = UbpfMachine::default();
    self::compile(&program, &mut machine).unwrap();
    let mut results = [Value::I64(1)];
    machine.enter(0, &[Value::I64(42)], &mut results).unwrap();
    assert_eq!(results, [Value::I64(42)]);
    machine.enter(0, &[], &mut results).unwrap();
    assert_eq!(results, [Value::I64(0)]);
    let two = [Value::I64(1), Value::I64(2)];
    let stop = machine.enter(0, &two, &mut results).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
    let stop = machine.enter(1, &[], &mut results).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Unsupported);
}

#[test]
fn test_machine_environment() {
    let mut machine = UbpfMachine::default();
    assert!(machine.memory().is_empty());
    assert_eq!(machine.grow(1), None);
    assert!(machine.globals().is_empty());
    let stop = machine.host(0, &[], &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Unsupported);
    let stop = machine.enter(0, &[], &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Unsupported);
    // A machine built from a program holds its memory, data and globals.
    let mut program = Program {
        pages: 2,
        globals: vec![Value::I32(3)],
        data: vec![Data {
            at: PAGE,
            bytes: vec![7, 8],
        }],
        ..Program::default()
    };
    let mut machine = UbpfMachine::try_from(&program).unwrap();
    let page = usize::try_from(PAGE).unwrap();
    assert_eq!(machine.memory().len(), 2 * page);
    assert_eq!(machine.memory()[page..page + 3], [7, 8, 0]);
    assert_eq!(machine.globals(), [Value::I32(3)]);
    program.data[0].at = 2 * PAGE - 1;
    let stop = UbpfMachine::try_from(&program).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
    program.pages = u64::MAX;
    let stop = UbpfMachine::try_from(&program).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::OutOfMemory);
}

#[test]
fn test_machine_jit() {
    // Each record compiles at its entry just in time, and linear memory holds
    // its bytes from one entry to the next.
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
    let program = Program {
        entry: None,
        ..self::program(vec![
            self::record(vec![value], Vec::new(), keep),
            self::record(Vec::new(), vec![Type::I64], load),
        ])
    };
    let mut machine = UbpfMachine::default();
    let runs = [
        (0, vec![Value::I64(77)], vec![]),
        (1, vec![], vec![Value::I64(77)]),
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
        let mut results = vec![Value::I64(0); expected.len()];
        machine.enter(entry, &arguments, &mut results).unwrap();
        assert_eq!(results, expected);
    }
    let stop = machine.enter(0, &[Value::I64(1)], &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Unsupported);
}

#[test]
fn test_machine_fuel() {
    // The machine runs a loop as it stands, and the fuel plugin bounds an
    // endless one, its global holding the fuel left.
    let body = vec![Instruction::Label(Label(0)), Instruction::Jump(Label(0))];
    let record = self::record(Vec::new(), Vec::new(), body);
    let mut program = self::program(vec![record]);
    let mut machine = UbpfMachine::default();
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
    // The machine hands each method to the eBPF Machine: fresh names start
    // above the names of the record, and the code spans the same bytes.
    let parameter = self::register(9, Type::I64);
    let record = self::record(vec![parameter], vec![Type::I64], Vec::new());
    let program = self::program(vec![record]);
    let (mut ubpf, mut ebpf) = (UbpfMachine::default(), EbpfMachine::default());
    let machines: [&mut dyn Machine; 2] = [&mut ubpf, &mut ebpf];
    let mut spans = Vec::new();
    for machine in machines {
        machine.open(&program, 0).unwrap();
        let to = machine.register(Type::I64);
        assert_eq!(to, self::register(10, Type::I64));
        assert_eq!(machine.label(), Label(10));
        machine.emit_const(to, Value::I64(5)).unwrap();
        machine.emit_binary(Binary::Add, to, to, parameter).unwrap();
        machine.emit_return(&[to]).unwrap();
        spans.push(machine.close().unwrap());
    }
    assert_eq!(spans[0], spans[1]);
    let mut results = [Value::I64(0)];
    ubpf.enter(0, &[Value::I64(4)], &mut results).unwrap();
    assert_eq!(results, [Value::I64(9)]);
}

#[test]
fn test_machine_open_close() {
    let program =
        self::program(vec![self::record(Vec::new(), Vec::new(), Vec::new())]);
    let mut machine = UbpfMachine::default();
    let stop = machine.close().unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
    let stop = machine.open(&program, 1).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
    machine.open(&program, 0).unwrap();
    assert!(machine.close().unwrap() > 0);
    assert_eq!(machine.memory().len(), usize::try_from(PAGE).unwrap());
}

#[test]
fn test_machine_unsupported() {
    // Floats, imports and calls through a register lie outside eBPF, and the
    // compilation stops there.
    let float = self::register(0, Type::F32);
    let narrow = self::register(1, Type::I32);
    let rows = [
        Instruction::Binary {
            op: Binary::Add,
            to: float,
            a: float,
            b: float,
        },
        Instruction::Exp {
            to: float,
            from: float,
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
    ];
    for row in rows {
        let record = self::record(Vec::new(), Vec::new(), vec![row]);
        let program = self::program(vec![record]);
        let stop = self::compile(&program, &mut UbpfMachine::default());
        assert_eq!(*stop.unwrap_err().kind(), ErrorKind::Unsupported);
    }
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

/// Answers the little-endian bytes of `lanes`.
fn bytes(lanes: &[u32]) -> Vec<u8> {
    lanes.iter().flat_map(|lane| lane.to_le_bytes()).collect()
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
) -> (UbpfMachine, Result<Vec<Value>>) {
    let mut machine = UbpfMachine::default();
    self::compile(program, &mut machine).unwrap();
    let entry = program.entry.unwrap();
    let record = &program.records[usize::try_from(entry).unwrap()];
    let mut results = vec![Value::I64(0); record.results.len()];
    let entered = machine.enter(entry, arguments, &mut results);
    (machine, entered.map(|()| results))
}

/// Answers the 32-bit lanes of `bytes`.
fn lanes(bytes: &[u8]) -> Vec<u32> {
    let (lanes, _) = bytes.as_chunks::<4>();
    lanes.iter().map(|lane| u32::from_le_bytes(*lane)).collect()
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
