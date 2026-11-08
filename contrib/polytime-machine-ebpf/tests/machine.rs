use ::polytime_backend_aot::AotBackend;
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
};
use ::polytime_machine_ebpf::EbpfMachine;
use ::wasm_direct_core::{error::ErrorKind, primitive::SplitPrimitive};

/// A comparison and its spelling in Rust over 32-bit values.
type Compared = (Compare, fn(u32, u32) -> bool);

/// An operation on two values and its spelling in Rust over `T`.
type Spelled<T> = (Binary, fn(T, T) -> T);

#[test]
fn test_machine_capabilities() {
    let spells = Families::ATOMIC
        | Families::DIVIDE
        | Families::GROW
        | Families::MEMORY
        | Families::ARRAY
        | Families::MATRIX;
    let capabilities = Capabilities {
        spells,
        accelerates: Families::empty(),
        demands: Attributes::BOUNDED_MEMORY | Attributes::BOUNDED_LOOPS,
        architecture: Architecture::Ebpf,
    };
    assert_eq!(EbpfMachine::default().capabilities(), capabilities);
}

#[test]
fn test_machine_words() {
    // The entry of zero values: the prologue lays the exchange area of one
    // word and the address of linear memory, and the return answers zero.
    let body = vec![Instruction::Return(Vec::new())];
    let program = self::program(vec![self::record(0, 0, body)]);
    let mut machine = EbpfMachine::default();
    let laid = self::compile(&program, &mut machine).unwrap();
    let words = [
        // r1 = r10; r1 += -16; *(u64 *)(r1 + 0) = 0
        [0xbf, 0xa1, 0, 0, 0, 0, 0, 0],
        [0x07, 0x01, 0, 0, 0xf0, 0xff, 0xff, 0xff],
        [0x7a, 0x01, 0, 0, 0, 0, 0, 0],
        // *(u64 *)(r10 - 8) = r1; r6 = the value of map 0
        [0x7b, 0x1a, 0xf8, 0xff, 0, 0, 0, 0],
        [0x18, 0x66, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 0],
        // r1 = *(u64 *)(r10 - 8); r0 = 0; exit
        [0x79, 0xa1, 0xf8, 0xff, 0, 0, 0, 0],
        [0xb7, 0, 0, 0, 0, 0, 0, 0],
        [0x95, 0, 0, 0, 0, 0, 0, 0],
    ];
    assert_eq!(laid, [Some((0, 72))]);
    assert_eq!(Vec::<u8>::try_from(&machine).unwrap(), words.as_flattened());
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
        let values = [Value::I32(a), Value::I32(b)];
        let expected = narrow.map(|(_, f)| u64::from(f(a, b)));
        let stored = self::binaries(Type::I32, &ops, values);
        assert_eq!(stored, expected, "{a:#x} and {b:#x}");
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
    let pairs = [
        (0xffff_ffff_ffff_fff0, 3),
        (7, 0xffff_ffff_ffff_fffe),
        (0x8000_0000_0000_0000, 65),
        (0x0123_4567_89ab_cdef, 0x7fff_ffff),
    ];
    for (a, b) in pairs {
        let ops = wide.map(|(op, _)| op);
        let values = [Value::I64(a), Value::I64(b)];
        let expected = wide.map(|(_, f)| f(a, b));
        let stored = self::binaries(Type::I64, &ops, values);
        assert_eq!(stored, expected, "{a:#x} and {b:#x}");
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
        let stored = self::unaries(Type::I32, &ops, Value::I32(x));
        let expected = narrow.map(|f| u64::from(f(x)));
        assert_eq!(stored, expected, "{x:#x}");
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
        let stored = self::unaries(Type::I64, &ops, Value::I64(x));
        let expected = wide.map(|f| f(x));
        assert_eq!(stored, expected, "{x:#x}");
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
        let expected = compares.map(|(_, f)| u64::from(f(a, b)));
        let values = [Value::I32(a), Value::I32(b)];
        let stored = self::compares(Type::I32, &ops, values);
        assert_eq!(stored, expected, "{a:#x} and {b:#x}");
        let (a, b) = (u64::from(a) << 32, u64::from(b) << 32);
        let values = [Value::I64(a), Value::I64(b)];
        let stored = self::compares(Type::I64, &ops, values);
        assert_eq!(stored, expected, "{a:#x} and {b:#x}");
    }
}

#[test]
fn test_machine_convert() {
    let wide = self::register(0, Type::I64);
    let small = self::register(1, Type::I32);
    let mut body = vec![
        self::constant(wide, Value::I64(0x1234_5678_9abc_def0)),
        self::constant(small, Value::I32(0x8000_0001)),
    ];
    let ops = [Convert::Wrap, Convert::ExtendS, Convert::ExtendU];
    for (k, op) in (0..).zip(ops) {
        let (to, from) = match op {
            Convert::Wrap => (self::register(2 + k, Type::I32), wide),
            _ => (self::register(2 + k, Type::I64), small),
        };
        body.push(Instruction::Convert { op, to, from });
        body.extend(self::keep(k, to));
    }
    let expected = [0x9abc_def0, 0xffff_ffff_8000_0001, 0x8000_0001];
    assert_eq!(self::stored(body, 3), expected);
}

#[test]
fn test_machine_traps() {
    // Each body stops at its trap: the entry answers zero, and the store
    // past the trap leaves word 0 at zero.
    let address = self::register(0, Type::I32);
    let misaligned = vec![
        self::constant(address, Value::I32(2)),
        Instruction::Load {
            to: self::register(1, Type::I32),
            access: self::at(address, 0, Bytes::Four, true),
            signed: false,
        },
    ];
    let cases = [
        self::divide(Binary::DivS, Value::I32(5), Value::I32(0)),
        self::divide(Binary::DivU, Value::I64(5), Value::I64(0)),
        self::divide(Binary::RemS, Value::I32(5), Value::I32(0)),
        self::divide(Binary::RemU, Value::I64(5), Value::I64(0)),
        self::divide(Binary::DivS, Value::I32(1 << 31), Value::I32(u32::MAX)),
        self::divide(Binary::DivS, Value::I64(1 << 63), Value::I64(u64::MAX)),
        vec![Instruction::Trap],
        misaligned,
    ];
    let marker = self::register(5, Type::I64);
    for mut body in cases {
        body.push(self::constant(marker, Value::I64(7)));
        body.extend(self::keep(0, marker));
        let program = self::program(vec![self::entry(body)]);
        let (answer, memory, _) = self::run(&program, 0).unwrap();
        assert_eq!((answer, self::words(&memory[..8])), (0, vec![0]));
    }
    // The remainder of the least value by -1 answers zero and runs on.
    let pairs = [
        (Value::I32(1 << 31), Value::I32(u32::MAX)),
        (Value::I64(1 << 63), Value::I64(u64::MAX)),
    ];
    for (a, b) in pairs {
        let mut body = self::divide(Binary::RemS, a, b);
        body.push(self::constant(marker, Value::I64(7)));
        body.extend(self::keep(1, marker));
        assert_eq!(self::stored(body, 2), [0, 7]);
    }
    // A trap inside a callee stops its caller as well.
    let call = Instruction::Call {
        record: 1,
        arguments: Vec::new(),
        results: Vec::new(),
    };
    let mut body = vec![call, self::constant(marker, Value::I64(7))];
    body.extend(self::keep(0, marker));
    let callee = self::record(0, 0, vec![Instruction::Trap]);
    let program = self::program(vec![self::entry(body), callee]);
    let (answer, memory, _) = self::run(&program, 0).unwrap();
    assert_eq!((answer, self::words(&memory[..8])), (0, vec![0]));
}

#[test]
fn test_machine_memory() {
    let base = self::register(0, Type::I32);
    let mut body = vec![self::constant(base, Value::I32(1024))];
    let loads = [
        (Type::I32, Bytes::One, true, 0xffff_ff80),
        (Type::I32, Bytes::One, false, 0x80),
        (Type::I32, Bytes::Two, true, 0xffff_ff80),
        (Type::I64, Bytes::Two, true, 0xffff_ffff_ffff_ff80),
        (Type::I64, Bytes::Four, true, 0xffff_ffff_807f_ff80),
        (Type::I64, Bytes::Four, false, 0x807f_ff80),
        (Type::I64, Bytes::Eight, false, 0x8403_0201_807f_ff80),
    ];
    for (k, (ty, bytes, signed, _)) in (0..).zip(loads) {
        let to = self::register(1 + k, ty);
        let access = self::at(base, 0, bytes, false);
        body.push(Instruction::Load { to, access, signed });
        body.extend(self::keep(k, to));
    }
    // A store and a load past the offsets one word spells, and a byte
    // stored over the data.
    let value = self::register(10, Type::I64);
    body.push(self::constant(value, Value::I64(0x1122_3344_5566_7788)));
    let far = self::at(base, 40_000, Bytes::Two, false);
    body.push(Instruction::Store {
        from: value,
        access: far,
    });
    let back = self::register(11, Type::I64);
    let access = self::at(base, 40_000, Bytes::Eight, false);
    body.push(Instruction::Load {
        to: back,
        access,
        signed: false,
    });
    body.extend(self::keep(7, back));
    let access = self::at(base, 1, Bytes::One, false);
    body.push(Instruction::Store {
        from: value,
        access,
    });
    // The size of linear memory, which keeps its size.
    let [size, zero, grown] =
        [12, 13, 14].map(|i| self::register(i, Type::I32));
    let [one, wide] = [15, 16].map(|i| self::register(i, Type::I64));
    body.extend([
        Instruction::MemorySize { to: size },
        self::constant(zero, Value::I32(0)),
        Instruction::MemoryGrow {
            to: grown,
            pages: zero,
        },
        self::constant(one, Value::I64(1)),
        Instruction::MemoryGrow {
            to: wide,
            pages: one,
        },
        Instruction::MemoryGrow {
            to: zero,
            pages: one,
        },
    ]);
    for (k, each) in (8..).zip([size, grown, wide, zero]) {
        body.extend(self::keep(k, each));
    }
    let bytes = vec![0x80, 0xff, 0x7f, 0x80, 0x01, 0x02, 0x03, 0x84];
    let mut program = self::program(vec![self::entry(body)]);
    program.data = vec![Data { at: 1024, bytes }];
    let (answer, memory, _) = self::run(&program, 0).unwrap();
    let mut expected = loads.map(|(.., value)| value).to_vec();
    expected.extend([0x7788, 1, 1, u64::MAX, 0xffff_ffff]);
    assert_eq!((answer, self::words(&memory[..96])), (1, expected));
    assert_eq!(memory[1024..1028], [0x80, 0x88, 0x7f, 0x80]);
}

#[test]
fn test_machine_bulk() {
    // MemoryFill and MemoryCopy step through the byte loops of their default
    // bodies, an overlapping copy in either direction.
    let [to, value, length, from] =
        [0, 1, 2, 3].map(|index| self::register(index, Type::I32));
    let body = vec![
        self::constant(to, Value::I32(32)),
        self::constant(value, Value::I32(0x1ff)),
        self::constant(length, Value::I32(4)),
        Instruction::MemoryFill { to, value, length },
        self::constant(to, Value::I32(2)),
        self::constant(from, Value::I32(0)),
        self::constant(length, Value::I32(8)),
        Instruction::MemoryCopy { to, from, length },
        self::constant(to, Value::I32(64)),
        self::constant(from, Value::I32(66)),
        self::constant(length, Value::I32(6)),
        Instruction::MemoryCopy { to, from, length },
    ];
    let mut program = self::program(vec![self::entry(body)]);
    program.data = vec![
        Data {
            at: 0,
            bytes: b"0123456789".to_vec(),
        },
        Data {
            at: 64,
            bytes: b"ABCDEFGH".to_vec(),
        },
    ];
    let (answer, memory, _) = self::run(&program, 0).unwrap();
    assert_eq!(answer, 1);
    assert_eq!(&memory[..10], b"0101234567");
    assert_eq!(memory[32..37], [0xff, 0xff, 0xff, 0xff, 0]);
    assert_eq!(&memory[64..72], b"CDEFGHGH");
}

#[test]
fn test_machine_arrays() {
    // The complex instructions over integers step through the base
    // instructions of their default bodies, one program each.
    let r = |index| self::register(index, Type::I32);
    let [to, a, b, count, alpha] = [0, 1, 2, 3, 4].map(r);
    let lay = |at, values: [u32; 4]| Data {
        at,
        bytes: values.iter().flat_map(|each| each.to_le_bytes()).collect(),
    };
    let data = vec![lay(0, [1, 2, 3, 4]), lay(16, [10, 20, 30, 40])];
    let head = |at| {
        vec![
            self::constant(to, Value::I32(at)),
            self::constant(a, Value::I32(0)),
            self::constant(b, Value::I32(16)),
            self::constant(count, Value::I32(4)),
            self::constant(alpha, Value::I32(2)),
        ]
    };
    let map = Instruction::Map {
        op: Unary::Popcnt,
        element: Type::I32,
        to,
        from: b,
        count,
    };
    let zip = Instruction::Zip {
        op: Binary::Sub,
        element: Type::I32,
        to,
        a: b,
        b: a,
        count,
    };
    let axpy = Instruction::Axpy {
        alpha,
        x: a,
        y: b,
        count,
    };
    // Axpy writes y in place, and Map and Zip write from address 32.
    let cases = [
        (map, 32, [2, 2, 4, 2]),
        (zip, 32, [9, 18, 27, 36]),
        (axpy, 16, [12, 24, 36, 48]),
    ];
    for (instruction, at, expected) in cases {
        let mut body = head(32);
        body.push(instruction);
        let mut program = self::program(vec![self::entry(body)]);
        program.data.clone_from(&data);
        let (answer, memory, _) = self::run(&program, 0).unwrap();
        let values: Vec<u32> = memory[at..at + 16]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|each| u32::from_le_bytes(*each))
            .collect();
        assert_eq!((answer, values), (1, expected.to_vec()));
    }
    // Reduce folds from its start and Dot adds into it.
    let reduce = Instruction::Reduce {
        op: Binary::Add,
        to: alpha,
        from: a,
        count,
    };
    let dot = Instruction::Dot {
        to: alpha,
        a,
        b,
        count,
    };
    for (instruction, expected) in [(reduce, 12), (dot, 302)] {
        let mut body = head(32);
        body.push(instruction);
        body.extend(self::keep(0, alpha));
        let mut program = self::program(vec![self::entry(body)]);
        program.data.clone_from(&data);
        let (answer, memory, _) = self::run(&program, 0).unwrap();
        assert_eq!((answer, self::words(&memory[..8])), (1, vec![expected]));
    }
    // c = a · b over two by two matrices of rows two elements apart.
    let [rows, stride, left, right] = [5, 6, 7, 8].map(r);
    let matrix = |address| Matrix { address, stride };
    let gemm = Instruction::Gemm(Gemm {
        element: Type::I32,
        rows,
        columns: rows,
        depth: rows,
        a: matrix(left),
        b: matrix(right),
        c: matrix(to),
    });
    let body = vec![
        self::constant(rows, Value::I32(2)),
        self::constant(stride, Value::I32(2)),
        self::constant(left, Value::I32(0)),
        self::constant(right, Value::I32(64)),
        self::constant(to, Value::I32(96)),
        gemm,
    ];
    let mut program = self::program(vec![self::entry(body)]);
    program.data = vec![lay(0, [1, 2, 3, 4]), lay(64, [5, 6, 7, 8])];
    let (answer, memory, _) = self::run(&program, 0).unwrap();
    let product: Vec<u8> = [19_u32, 22, 43, 50]
        .iter()
        .flat_map(|each| each.to_le_bytes())
        .collect();
    assert_eq!((answer, &memory[96..112]), (1, product.as_slice()));
}

#[test]
fn test_machine_atomics() {
    // Each atomic operation answers the value it read and writes its result,
    // and a compare and exchange writes where memory holds the expected
    // value.
    let [wide, narrow] = [0, 1].map(|index| self::register(index, Type::I32));
    let mut body = vec![
        self::constant(wide, Value::I32(128)),
        self::constant(narrow, Value::I32(136)),
    ];
    let long = self::at(wide, 0, Bytes::Eight, true);
    let short = self::at(narrow, 0, Bytes::Four, true);
    let operations = [
        (Atomic::Add, 5),
        (Atomic::Sub, 3),
        (Atomic::And, 0x0f),
        (Atomic::Or, 0x30),
        (Atomic::Xor, 0xff),
        (Atomic::Swap, 7),
    ];
    let mut k = 0;
    for (op, operand) in operations {
        let (value, to) =
            (self::register(2, Type::I64), self::register(3, Type::I64));
        body.push(self::constant(value, Value::I64(operand)));
        body.push(Instruction::Atomic {
            op,
            to,
            access: long,
            value,
        });
        body.extend(self::keep(k, to));
        k += 1;
    }
    let exchanges = [(7, 9), (7, 11)];
    for (expected, replacement) in exchanges {
        let [x, y, to] =
            [4, 5, 6].map(|index| self::register(index, Type::I64));
        body.extend([
            self::constant(x, Value::I64(expected)),
            self::constant(y, Value::I64(replacement)),
            Instruction::Exchange {
                to,
                access: long,
                expected: x,
                replacement: y,
            },
        ]);
        body.extend(self::keep(k, to));
        k += 1;
    }
    let [value, to, back] =
        [7, 8, 9].map(|index| self::register(index, Type::I32));
    body.extend([
        Instruction::Fence,
        self::constant(value, Value::I32(0xdead_beef)),
        Instruction::Atomic {
            op: Atomic::Add,
            to,
            access: short,
            value,
        },
        Instruction::Store {
            from: value,
            access: short,
        },
        Instruction::Load {
            to: back,
            access: short,
            signed: false,
        },
    ]);
    body.extend(self::keep(k, to));
    body.extend(self::keep(k + 1, back));
    let mut program = self::program(vec![self::entry(body)]);
    let bytes = [100_u64.to_le_bytes(), 0xf0_u64.to_le_bytes()];
    program.data = vec![Data {
        at: 128,
        bytes: bytes.as_flattened().to_vec(),
    }];
    let (answer, memory, _) = self::run(&program, 0).unwrap();
    let expected = vec![100, 105, 102, 6, 0x36, 0xc9, 7, 9, 0xf0, 0xdead_beef];
    assert_eq!((answer, self::words(&memory[..80])), (1, expected));
    assert_eq!(self::words(&memory[128..144]), [9, 0xdead_beef]);
}

#[test]
fn test_machine_globals() {
    let [narrow, wide, set, back] = [
        (0, Type::I32),
        (1, Type::I64),
        (2, Type::I64),
        (3, Type::I64),
    ]
    .map(|(index, ty)| self::register(index, ty));
    let mut body = vec![
        Instruction::GlobalGet {
            to: narrow,
            global: 0,
        },
        Instruction::GlobalGet {
            to: wide,
            global: 1,
        },
        self::constant(set, Value::I64(99)),
        Instruction::GlobalSet {
            global: 1,
            from: set,
        },
        Instruction::GlobalGet {
            to: back,
            global: 1,
        },
    ];
    for (k, each) in (0..).zip([narrow, wide, back]) {
        body.extend(self::keep(k, each));
    }
    let mut program = self::program(vec![self::entry(body)]);
    let half = 0.5_f64.to_bits();
    program.globals =
        vec![Value::I32(7), Value::I64(1 << 40), Value::F64(half)];
    let (answer, memory, globals) = self::run(&program, 0).unwrap();
    assert_eq!(
        (answer, self::words(&memory[..24])),
        (1, vec![7, 1 << 40, 99])
    );
    assert_eq!(self::words(&globals), [7, 99, half]);
}

#[test]
fn test_machine_calls() {
    // A call passes six values and answers three through the exchange area,
    // past the five argument registers of eBPF, and a callee calls on.
    let ty = Type::I64;
    let values: Vec<Register> =
        (0..6).map(|index| self::register(index, ty)).collect();
    let [sum, product, difference, nested] =
        [6, 7, 8, 9].map(|index| self::register(index, ty));
    let mut body: Vec<Instruction> = (1..)
        .zip(&values)
        .map(|(k, &each)| self::constant(each, Value::I64(10 * k)))
        .collect();
    body.push(Instruction::Call {
        record: 1,
        arguments: values.clone(),
        results: vec![sum, product, difference],
    });
    body.push(Instruction::Call {
        record: 3,
        arguments: vec![values[0]],
        results: vec![nested],
    });
    for (k, each) in (0..).zip([sum, product, difference, nested]) {
        body.extend(self::keep(k, each));
    }
    let [s, p, d] = [6, 7, 8].map(|index| self::register(index, ty));
    let three = Record {
        name: "three".into(),
        parameters: values.clone(),
        results: vec![ty; 3],
        body: vec![
            Instruction::Binary {
                op: Binary::Add,
                to: s,
                a: values[0],
                b: values[1],
            },
            Instruction::Binary {
                op: Binary::Mul,
                to: p,
                a: values[2],
                b: values[3],
            },
            Instruction::Binary {
                op: Binary::Sub,
                to: d,
                a: values[4],
                b: values[5],
            },
            Instruction::Return(vec![s, p, d]),
        ],
    };
    let x = values[0];
    let one = Record {
        name: "one".into(),
        parameters: vec![x],
        results: vec![ty],
        body: vec![
            Instruction::Call {
                record: 1,
                arguments: vec![x; 6],
                results: vec![s, p, d],
            },
            Instruction::Binary {
                op: Binary::Add,
                to: s,
                a: s,
                b: p,
            },
            Instruction::Return(vec![s]),
        ],
    };
    let unreached = self::record(0, 0, vec![Instruction::Trap]);
    let program = self::program(vec![self::entry(body), three, unreached, one]);
    let mut machine = EbpfMachine::default();
    let laid = self::compile(&program, &mut machine).unwrap();
    let bytes: Vec<usize> = laid.iter().map(|each| each.unwrap().1).collect();
    // The link holds the entry and the records its calls reach.
    let code = Vec::<u8>::try_from(&machine).unwrap();
    assert_eq!(code.len(), bytes[0] + bytes[1] + bytes[3]);
    let (answer, memory, _) = self::run(&program, 0).unwrap();
    let expected = vec![30, 1200, 10_u64.wrapping_sub(20), 120];
    assert_eq!((answer, self::words(&memory[..32])), (1, expected));
}

#[test]
fn test_machine_link() {
    // A link starts at the entry and reaches every record through this
    // machine.
    let call = Instruction::Call {
        record: 1,
        arguments: Vec::new(),
        results: Vec::new(),
    };
    let callee = self::record(0, 0, vec![Instruction::Return(Vec::new())]);
    let mut program = self::program(vec![self::entry(vec![call]), callee]);
    let mut machine = EbpfMachine::default();
    machine.open(&program, 0).unwrap();
    for each in &program.records[0].body {
        machine.emit(each).unwrap();
    }
    machine.close().unwrap();
    let stop = Vec::<u8>::try_from(&machine).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
    program.entry = None;
    let mut machine = EbpfMachine::default();
    self::compile(&program, &mut machine).unwrap();
    let stop = Vec::<u8>::try_from(&machine).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
}

#[test]
fn test_machine_control() {
    // A loop sums 1 to 10, a switch lands on its target or its default, and
    // a select picks either value.
    let [n, sum, one, flag] =
        [0, 1, 2, 3].map(|index| self::register(index, Type::I32));
    let mut body = vec![
        self::constant(n, Value::I32(10)),
        self::constant(sum, Value::I32(0)),
        self::constant(one, Value::I32(1)),
        Instruction::Label(Label(0)),
        Instruction::Unary {
            op: Unary::Eqz,
            to: flag,
            from: n,
        },
        Instruction::Branch {
            condition: flag,
            to: Label(1),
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
        Instruction::Jump(Label(0)),
        Instruction::Label(Label(1)),
    ];
    body.extend(self::keep(0, sum));
    let [index, value] = [4, 5].map(|index| self::register(index, Type::I32));
    for (k, choice) in (1..).zip([0, 1, 2, 7]) {
        let [first, second, default, end] =
            [0, 1, 2, 3].map(|each| Label(4 * k + each));
        body.extend([
            self::constant(index, Value::I32(choice)),
            Instruction::Switch {
                index,
                targets: vec![first, second],
                default,
            },
            Instruction::Label(first),
            self::constant(value, Value::I32(100)),
            Instruction::Jump(end),
            Instruction::Label(second),
            self::constant(value, Value::I32(101)),
            Instruction::Jump(end),
            Instruction::Label(default),
            self::constant(value, Value::I32(102)),
            Instruction::Label(end),
        ]);
        body.extend(self::keep(k, value));
    }
    let [then, otherwise, picked] =
        [6, 7, 8].map(|index| self::register(index, Type::I64));
    body.extend([
        self::constant(then, Value::I64(1 << 40)),
        self::constant(otherwise, Value::I64(3)),
    ]);
    for (k, condition) in (5..).zip([0, 9]) {
        body.extend([
            self::constant(flag, Value::I32(condition)),
            Instruction::Select {
                to: picked,
                condition: flag,
                then,
                otherwise,
            },
        ]);
        body.extend(self::keep(k, picked));
    }
    let expected = [55, 100, 101, 102, 102, 3, 1 << 40];
    assert_eq!(self::stored(body, 7), expected);
}

#[test]
fn test_machine_tails() {
    // Past the end of its body a record answers zero, and the words past a
    // return up to the next label stay out of the record.
    let value = self::register(0, Type::I64);
    let call = Instruction::Call {
        record: 1,
        arguments: vec![value],
        results: vec![value],
    };
    let mut body = vec![self::constant(value, Value::I64(99)), call];
    body.extend(self::keep(0, value));
    let open = Record {
        name: "open".into(),
        parameters: vec![value],
        results: vec![Type::I64],
        body: Vec::new(),
    };
    let program = self::program(vec![self::entry(body), open]);
    let (answer, memory, _) = self::run(&program, 0).unwrap();
    assert_eq!((answer, self::words(&memory[..8])), (1, vec![0]));
    let back = Instruction::Return(Vec::new());
    let past = self::constant(value, Value::I64(1));
    let lead = vec![past.clone(), back.clone()];
    let trail = vec![past.clone(), back, past.clone(), past];
    let mut program = self::program(vec![
        self::record(0, 0, lead),
        self::record(0, 0, trail),
    ]);
    program.entry = None;
    let mut machine = EbpfMachine::default();
    let laid = self::compile(&program, &mut machine).unwrap();
    assert_eq!(laid[0], laid[1]);
}

#[test]
fn test_machine_context() {
    // The entry takes the context of the kernel as its first parameter and
    // zero in every other one.
    let [context, other] = [0, 1].map(|index| self::register(index, Type::I64));
    let mut body = self::keep(0, context).to_vec();
    body.extend(self::keep(1, other));
    let mut entry = self::entry(body);
    entry.parameters = vec![context, other];
    let program = self::program(vec![entry]);
    let (answer, memory, _) = self::run(&program, 0x1234).unwrap();
    assert_eq!((answer, self::words(&memory[..16])), (1, vec![0x1234, 0]));
}

#[test]
fn test_machine_unsupported() {
    let [x, y] = [0, 1].map(|index| self::register(index, Type::F32));
    let [a, b] = [2, 3].map(|index| self::register(index, Type::I32));
    let narrow = self::at(a, 0, Bytes::Two, true);
    let call = Instruction::CallIndirect {
        callee: a,
        arguments: Vec::new(),
        results: Vec::new(),
    };
    let host = Instruction::Host {
        import: 0,
        arguments: Vec::new(),
        results: Vec::new(),
    };
    let crowd: Vec<Instruction> = (0..70)
        .map(|index| {
            self::constant(self::register(index, Type::I32), Value::I32(0))
        })
        .collect();
    let cases = [
        (
            vec![self::binary(Binary::Add, x, y)],
            ErrorKind::Unsupported,
        ),
        (
            vec![Instruction::Exp { to: x, from: y }],
            ErrorKind::Unsupported,
        ),
        (vec![host], ErrorKind::Unsupported),
        (vec![call], ErrorKind::Unsupported),
        (
            vec![Instruction::Convert {
                op: Convert::TruncS,
                to: a,
                from: x,
            }],
            ErrorKind::Unsupported,
        ),
        (
            vec![Instruction::Atomic {
                op: Atomic::Add,
                to: a,
                access: narrow,
                value: b,
            }],
            ErrorKind::Unsupported,
        ),
        (
            vec![Instruction::Unary {
                op: Unary::Abs,
                to: a,
                from: b,
            }],
            ErrorKind::InvalidData,
        ),
        (
            vec![Instruction::Compare {
                op: Compare::Lt,
                to: a,
                a,
                b,
            }],
            ErrorKind::InvalidData,
        ),
        (
            vec![self::binary(Binary::Min, a, b)],
            ErrorKind::InvalidData,
        ),
        (
            vec![Instruction::GlobalGet { to: a, global: 0 }],
            ErrorKind::InvalidData,
        ),
        (vec![Instruction::Jump(Label(9))], ErrorKind::InvalidData),
        (crowd, ErrorKind::InvalidInput),
    ];
    for (body, kind) in cases {
        let program = self::program(vec![self::entry(body)]);
        let stop = self::compile(&program, &mut EbpfMachine::default());
        let stop = stop.unwrap_err();
        assert_eq!(*stop.kind(), kind);
    }
}

#[test]
fn test_machine_open_close() {
    let parameter = self::register(9, Type::I32);
    let body = vec![
        Instruction::Label(Label(4)),
        Instruction::Return(Vec::new()),
    ];
    let mut record = self::record(0, 0, body);
    record.parameters = vec![parameter];
    let program = self::program(vec![record]);
    let mut machine = EbpfMachine::default();
    let stop = machine.close().unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
    let stop = machine.open(&program, 1).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
    machine.open(&program, 0).unwrap();
    let ty = Type::I64;
    assert_eq!(machine.register(ty), Register { index: 10, ty });
    assert_eq!(machine.label(), Label(10));
    assert_eq!(machine.label(), Label(11));
    assert!(machine.close().unwrap() > 0);
    let stop = machine.close().unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
}

#[test]
fn test_machine_environment() {
    let mut machine = EbpfMachine::default();
    assert!(machine.memory().is_empty());
    assert_eq!(machine.grow(1), None);
    assert!(machine.globals().is_empty());
    let stop = machine.host(0, &[], &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Unsupported);
    let stop = machine.enter(0, &[], &mut []).unwrap_err();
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

/// Answers `op` over `a` and `b` into `a`.
fn binary(op: Binary, a: Register, b: Register) -> Instruction {
    Instruction::Binary { op, to: a, a, b }
}

/// Answers the eight-byte words that `ops` over `a` and `b` of `ty` store.
fn binaries(ty: Type, ops: &[Binary], [a, b]: [Value; 2]) -> Vec<u64> {
    let [x, y] = [0, 1].map(|index| self::register(index, ty));
    let mut body = vec![self::constant(x, a), self::constant(y, b)];
    for (k, &op) in (0..).zip(ops) {
        let to = self::register(2 + k, ty);
        body.push(Instruction::Binary { op, to, a: x, b: y });
        body.extend(self::keep(k, to));
    }
    self::stored(body, ops.len())
}

/// Answers the bits of `value`.
fn bits(value: Value) -> u64 {
    match value {
        Value::I32(bits) | Value::F32(bits) => u64::from(bits),
        Value::I64(bits) | Value::F64(bits) => bits,
    }
}

/// Compiles `program` ahead of time on `machine` under the unit guard and the
/// unit placement, and answers the artifact.
fn compile(
    program: &Program,
    machine: &mut EbpfMachine,
) -> Result<Vec<Option<(usize, usize)>>> {
    let mut machines: [&mut dyn Machine; 1] = [machine];
    AotBackend.compile(Compile {
        program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    })
}

/// Answers the eight-byte words that the comparisons `ops` over `a` and `b`
/// of `ty` store.
fn compares(ty: Type, ops: &[Compare], [a, b]: [Value; 2]) -> Vec<u64> {
    let [x, y] = [0, 1].map(|index| self::register(index, ty));
    let mut body = vec![self::constant(x, a), self::constant(y, b)];
    for (k, &op) in (0..).zip(ops) {
        let to = self::register(2 + k, Type::I32);
        body.push(Instruction::Compare { op, to, a: x, b: y });
        body.extend(self::keep(k, to));
    }
    self::stored(body, ops.len())
}

/// Answers the constant `value` into `to`.
fn constant(to: Register, value: Value) -> Instruction {
    Instruction::Const { to, value }
}

/// Answers the body that keeps `op` over `a` and `b` in word 0.
fn divide(op: Binary, a: Value, b: Value) -> Vec<Instruction> {
    let [x, y, z] = [0, 1, 2].map(|index| self::register(index, a.ty()));
    let mut body = vec![
        self::constant(x, a),
        self::constant(y, b),
        Instruction::Binary {
            op,
            to: z,
            a: x,
            b: y,
        },
    ];
    body.extend(self::keep(0, z));
    body
}

/// Answers the entry record of `body`, which then returns one.
fn entry(mut body: Vec<Instruction>) -> Record {
    let one = self::register(61, Type::I64);
    body.push(self::constant(one, Value::I64(1)));
    body.push(Instruction::Return(vec![one]));
    self::record(0, 1, body)
}

/// Answers the store of the eight bytes of `from` into word `k` of linear
/// memory, through the address register 60.
fn keep(k: u32, from: Register) -> [Instruction; 2] {
    let address = self::register(60, Type::I32);
    let access = self::at(address, 0, Bytes::Eight, false);
    [
        self::constant(address, Value::I32(8 * k)),
        Instruction::Store { from, access },
    ]
}

/// Answers the program of `records`, the first the entry, over one page of
/// linear memory.
fn program(records: Vec<Record>) -> Program {
    Program {
        entry: Some(0),
        records,
        pages: 1,
        ..Program::default()
    }
}

/// Answers the `size` bytes at `address` of a run: bit 40 and above name the
/// stack, linear memory or the globals.
fn place<'a>(
    places: &'a mut [&mut [u8]; 3],
    address: u64,
    size: usize,
) -> &'a mut [u8] {
    let place = usize::try_from(address >> 40).unwrap() - 1;
    let at = usize::try_from(address & ((1 << 40) - 1)).unwrap();
    &mut places[place][at..at + size]
}

/// Answers the `size` bytes at `address` of a run as a value.
fn read(places: &mut [&mut [u8]; 3], address: u64, size: usize) -> u64 {
    let mut bytes = [0; 8];
    bytes[..size].copy_from_slice(self::place(places, address, size));
    u64::from_le_bytes(bytes)
}

/// Answers a record of `parameters` and `results` 64-bit values, numbered
/// from 50, over `body`.
fn record(parameters: u32, results: usize, body: Vec<Instruction>) -> Record {
    let parameters = 50..50 + parameters;
    Record {
        name: "record".into(),
        parameters: parameters
            .map(|index| self::register(index, Type::I64))
            .collect(),
        results: vec![Type::I64; results],
        body,
    }
}

/// Answers the register of `index` holding `ty`.
fn register(index: u32, ty: Type) -> Register {
    Register { index, ty }
}

/// Compiles and links `program`, then steps its entry over the linear memory
/// and the globals it lays, with `context` in `r1`; answers `r0`, linear
/// memory and the globals.
fn run(program: &Program, context: u64) -> Result<(u64, Vec<u8>, Vec<u8>)> {
    let mut machine = EbpfMachine::default();
    self::compile(program, &mut machine)?;
    let code = Vec::<u8>::try_from(&machine)?;
    let mut memory = vec![0; usize::try_from(program.pages * PAGE).unwrap()];
    for data in &program.data {
        let at = usize::try_from(data.at).unwrap();
        memory[at..at + data.bytes.len()].copy_from_slice(&data.bytes);
    }
    let globals = program.globals.iter();
    let mut globals: Vec<u8> = globals
        .flat_map(|each| self::bits(*each).to_le_bytes())
        .collect();
    let answer = self::step(&code, &mut memory, &mut globals, context);
    Ok((answer, memory, globals))
}

/// Steps `code` from its first word as the kernel runs eBPF, with `context`
/// in `r1`, and answers `r0` of the entry. Every frame spans 512 bytes of the
/// stack, map 0 holds `memory` and map 1 holds `globals`.
fn step(
    code: &[u8],
    memory: &mut [u8],
    globals: &mut [u8],
    context: u64,
) -> u64 {
    let (words, rest) = code.as_chunks::<8>();
    assert!(rest.is_empty());
    let mut stack = vec![0; 8 * 512];
    let mut places = [stack.as_mut_slice(), memory, globals];
    let (mut r, mut calls, mut pc) = ([0_u64; 11], Vec::new(), 0);
    (r[1], r[10]) = (context, (1 << 40) + 8 * 512);
    for _ in 0..1 << 24 {
        let [code, names, o0, o1, i0, i1, i2, i3] = words[pc];
        pc += 1;
        let (to, from) = (usize::from(names & 15), usize::from(names >> 4));
        let off = i16::from_le_bytes([o0, o1]);
        let imm = i32::from_le_bytes([i0, i1, i2, i3]);
        let at = |base: u64| base.wrapping_add_signed(off.into());
        let size = [4, 2, 1, 8][usize::from((code >> 3) & 3)];
        let (class, op) = (code & 7, code & 0xf0);
        let narrow = class == 4 || class == 6;
        let b = match code & 8 {
            0 => i64::from(imm).cast_unsigned(),
            _ => r[from],
        };
        let unsigned =
            |x: u64| if narrow { u64::from(x.low_half()) } else { x };
        let signed = |x: u64| {
            if narrow {
                i64::from(x.low_half().cast_signed())
            } else {
                x.cast_signed()
            }
        };
        let (ua, ub, sa, sb) =
            (unsigned(r[to]), unsigned(b), signed(r[to]), signed(b));
        match class {
            0 => {
                let [.., j0, j1, j2, j3] = words[pc];
                pc += 1;
                let high = u64::from(u32::from_le_bytes([j0, j1, j2, j3]));
                let low = u64::from(imm.cast_unsigned());
                r[to] = match from {
                    0 => (high << 32) | low,
                    _ => ((low + 2) << 40) + high,
                };
            }
            1 => r[to] = self::read(&mut places, at(r[from]), size),
            2 => {
                let value = i64::from(imm).cast_unsigned();
                self::write(&mut places, at(r[to]), size, value);
            }
            3 if code & 0xe0 == 0xc0 => {
                let address = at(r[to]);
                let old = self::read(&mut places, address, size);
                let mask = u64::MAX >> (64 - 8 * size);
                let new = match imm & !1 {
                    0x00 => old.wrapping_add(r[from]),
                    0x40 => old | r[from],
                    0x50 => old & r[from],
                    0xa0 => old ^ r[from],
                    0xe0 => r[from],
                    0xf0 if old == r[0] & mask => r[from],
                    0xf0 => old,
                    _ => unreachable!("atomic {imm:#x}"),
                };
                self::write(&mut places, address, size, new & mask);
                match imm {
                    0xf1 => r[0] = old,
                    _ if imm & 1 == 1 => r[from] = old,
                    _ => {}
                }
            }
            3 => self::write(&mut places, at(r[to]), size, r[from]),
            4 | 7 => {
                let value = match op {
                    0x00 => ua.wrapping_add(ub),
                    0x10 => ua.wrapping_sub(ub),
                    0x20 => ua.wrapping_mul(ub),
                    0x30 if off == 1 => match sb {
                        0 => 0,
                        _ => sa.wrapping_div(sb).cast_unsigned(),
                    },
                    0x30 => ua.checked_div(ub).unwrap_or(0),
                    0x40 => ua | ub,
                    0x50 => ua & ub,
                    0x60 => ua << (ub & 63),
                    0x70 => ua >> (ub & 63),
                    0x80 => ua.wrapping_neg(),
                    0x90 if off == 1 => match sb {
                        0 => ua,
                        _ => sa.wrapping_rem(sb).cast_unsigned(),
                    },
                    0x90 => ua.checked_rem(ub).unwrap_or(ua),
                    0xa0 => ua ^ ub,
                    0xb0 if off == 0 => ub,
                    0xb0 => {
                        let shift = 64 - u32::from(off.cast_unsigned());
                        ((b << shift).cast_signed() >> shift).cast_unsigned()
                    }
                    0xc0 => (sa >> (ub & 63)).cast_unsigned(),
                    _ => unreachable!("operation {code:#x}"),
                };
                r[to] = unsigned(value);
            }
            5 | 6 => match op {
                0x80 => {
                    calls.push((pc, [r[6], r[7], r[8], r[9], r[10]]));
                    r[10] -= 512;
                    let span = isize::try_from(imm).unwrap();
                    pc = pc.checked_add_signed(span).unwrap();
                }
                0x90 => match calls.pop() {
                    None => return r[0],
                    Some((back, saved)) => {
                        pc = back;
                        r[6..].copy_from_slice(&saved);
                    }
                },
                _ => {
                    let taken = match op {
                        0x00 => true,
                        0x10 => ua == ub,
                        0x20 => ua > ub,
                        0x30 => ua >= ub,
                        0x40 => ua & ub != 0,
                        0x50 => ua != ub,
                        0x60 => sa > sb,
                        0x70 => sa >= sb,
                        0xa0 => ua < ub,
                        0xb0 => ua <= ub,
                        0xc0 => sa < sb,
                        0xd0 => sa <= sb,
                        _ => unreachable!("transfer {code:#x}"),
                    };
                    if taken {
                        pc = pc.checked_add_signed(off.into()).unwrap();
                    }
                }
            },
            _ => unreachable!("class {code:#x}"),
        }
    }
    panic!("the run passes its steps")
}

/// Runs the entry of `body` to its return of one and answers the first
/// `count` eight-byte words of linear memory.
fn stored(body: Vec<Instruction>, count: usize) -> Vec<u64> {
    let program = self::program(vec![self::entry(body)]);
    let (answer, memory, _) = self::run(&program, 0).unwrap();
    assert_eq!(answer, 1);
    self::words(&memory[..8 * count])
}

/// Answers the eight-byte words that `ops` over `x` of `ty` store, `Eqz`
/// into a 32-bit register.
fn unaries(ty: Type, ops: &[Unary], x: Value) -> Vec<u64> {
    let from = self::register(0, ty);
    let mut body = vec![self::constant(from, x)];
    for (k, &op) in (0..).zip(ops) {
        let ty = if op == Unary::Eqz { Type::I32 } else { ty };
        let to = self::register(1 + k, ty);
        body.push(Instruction::Unary { op, to, from });
        body.extend(self::keep(k, to));
    }
    self::stored(body, ops.len())
}

/// Answers the eight-byte words of `bytes`.
fn words(bytes: &[u8]) -> Vec<u64> {
    let (words, _) = bytes.as_chunks::<8>();
    words.iter().map(|each| u64::from_le_bytes(*each)).collect()
}

/// Writes the `size` low bytes of `value` at `address` of a run.
fn write(places: &mut [&mut [u8]; 3], address: u64, size: usize, value: u64) {
    let bytes = value.to_le_bytes();
    self::place(places, address, size).copy_from_slice(&bytes[..size]);
}
