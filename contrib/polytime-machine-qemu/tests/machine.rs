use ::polytime_backend_aot::AotBackend;
use ::polytime_core::{
    Result,
    backend::{Backend, Compile},
    ir::{
        Access, Architecture, Atomic, Attributes, Binary, Bytes, Compare,
        Convert, Data, Families, Gemm, Instruction, Label, Matrix, Program,
        Record, Register, Type, Unary, Value,
    },
    machine::{Capabilities, Environment, Machine},
    placement::Placement,
};
use ::polytime_machine_dpu::DpuMachine;
use ::polytime_machine_qemu::QemuMachine;
use ::wasm_direct_core::{error::ErrorKind, primitive::SplitPrimitive};

/// The placement that keeps every record on the first machine, record 3
/// aside, which it leaves to the stepping form.
struct Leaves;

impl Placement for Leaves {
    fn name(&self) -> &str {
        "leaves"
    }

    fn machine_for(
        &self,
        _program: &Program,
        record: u32,
        _established: Attributes,
        _offers: &[Capabilities],
    ) -> Option<usize> {
        (record != 3).then_some(0)
    }
}

#[test]
fn test_machine_capabilities() {
    // The machine spells every family apart from imports, accelerates zero
    // families and demands bounded memory and bounded loops, as the DPU
    // Machine does, and holds zero bytes of memory and zero globals by
    // default.
    let capabilities = Capabilities {
        spells: Families::all().difference(Families::HOST),
        accelerates: Families::empty(),
        demands: Attributes::BOUNDED_MEMORY | Attributes::BOUNDED_LOOPS,
        architecture: Architecture::Dpu,
    };
    let mut machine = QemuMachine::default();
    assert_eq!(machine.capabilities(), capabilities);
    assert_eq!(DpuMachine::default().capabilities(), capabilities);
    let named = QemuMachine::from("/usr/bin/qemu-system-aarch64");
    assert_eq!(named.capabilities(), capabilities);
    assert!(machine.memory().is_empty());
    assert!(machine.globals().is_empty());
}

#[test]
fn test_machine_lengths() {
    // Each record spans the bytes of its A64 function in the DPU Machine.
    let program = self::calls();
    let mut machine = QemuMachine::default();
    let laid = self::compile(&program, &mut machine, &()).unwrap();
    let mut dpu = DpuMachine::default();
    assert_eq!(laid, self::compile(&program, &mut dpu, &()).unwrap());
    let mut bytes = laid.iter().flatten().map(|&(_, bytes)| bytes);
    assert!(bytes.all(|each| each > 0 && each % 4 == 0));
}

#[test]
fn test_machine_arithmetic() {
    // Integer, comparison, selection, float and conversion rows answer on the
    // board as the DPU Machine simulates them, the integer and float rows
    // with their WebAssembly meaning.
    let [a, b] = [0, 1].map(|index| self::register(index, Type::I64));
    let [x, y] = [2, 3].map(|index| self::register(index, Type::F64));
    let wide = |index| self::register(index, Type::I64);
    let double = |index| self::register(index, Type::F64);
    let (less, single) =
        (self::register(10, Type::I32), self::register(17, Type::F32));
    let body = vec![
        self::binary(Binary::Add, wide(4), a, b),
        self::binary(Binary::Mul, wide(5), a, b),
        self::binary(Binary::DivS, wide(6), a, b),
        self::binary(Binary::RemU, wide(7), a, b),
        self::binary(Binary::Rotr, wide(8), a, b),
        Instruction::Unary {
            op: Unary::Popcnt,
            to: wide(9),
            from: a,
        },
        Instruction::Compare {
            op: Compare::LtS,
            to: less,
            a,
            b,
        },
        Instruction::Select {
            to: wide(11),
            condition: less,
            then: a,
            otherwise: b,
        },
        self::binary(Binary::Mul, double(12), x, y),
        self::binary(Binary::Div, double(13), x, y),
        Instruction::Unary {
            op: Unary::Sqrt,
            to: double(14),
            from: x,
        },
        Instruction::Convert {
            op: Convert::TruncSatS,
            to: wide(15),
            from: x,
        },
        Instruction::Convert {
            op: Convert::FloatS,
            to: double(16),
            from: a,
        },
        Instruction::Convert {
            op: Convert::Demote,
            to: single,
            from: y,
        },
    ];
    let values = vec![
        wide(4),
        wide(5),
        wide(6),
        wide(7),
        wide(8),
        wide(9),
        less,
        wide(11),
        double(12),
        double(13),
        double(14),
        wide(15),
        double(16),
        single,
    ];
    let program = self::transition(vec![a, b, x, y], body, values);
    let (mut machine, mut dpu) = self::laid(&program);
    let cases: [(i64, i64, f64, f64); 4] = [
        (-7, 3, 2.25, 0.5),
        (1 << 40, -5, 9.75, 3.0),
        (0x0123_4567_89ab_cdef, 13, 1e300, 1e-300),
        (i64::MIN, 65, 16.0, -0.0),
    ];
    for (a, b, x, y) in cases {
        let (ua, ub) = (a.cast_unsigned(), b.cast_unsigned());
        let arguments = [
            Value::I64(ua),
            Value::I64(ub),
            self::double(x),
            self::double(y),
        ];
        let Some(answers) = self::run(&mut machine, 0, &arguments, 14) else {
            return;
        };
        let answers = answers.unwrap();
        let simulated = self::run(&mut dpu, 0, &arguments, 14).unwrap();
        assert_eq!(answers, simulated.unwrap(), "{a} and {b}");
        let meaning = [
            Value::I64(ua.wrapping_add(ub)),
            Value::I64(ua.wrapping_mul(ub)),
            Value::I64(a.wrapping_div(b).cast_unsigned()),
            Value::I64(ua % ub),
            Value::I64(ua.rotate_right(ub.low_half())),
            Value::I64(u64::from(ua.count_ones())),
            Value::I32(u32::from(a < b)),
            Value::I64(a.min(b).cast_unsigned()),
            self::double(x * y),
            self::double(x / y),
            self::double(x.sqrt()),
        ];
        assert_eq!(answers[..11], meaning, "{a} and {b}");
    }
}

#[test]
fn test_machine_calls() {
    // Direct, computed and recursive calls answer on the board from every
    // record they enter.
    let (mut machine, mut dpu) = self::laid(&self::calls());
    let cases = [(0, 7, 26), (1, 4, 12), (2, 10, 15), (3, 10, 3_628_800)];
    for (record, x, answer) in cases {
        let arguments = [Value::I64(x)];
        let Some(answers) = self::run(&mut machine, record, &arguments, 1)
        else {
            return;
        };
        assert_eq!(answers.unwrap(), [Value::I64(answer)], "record {record}");
        let simulated = self::run(&mut dpu, record, &arguments, 1).unwrap();
        assert_eq!(simulated.unwrap(), [Value::I64(answer)], "{record}");
    }
}

#[test]
fn test_machine_memory() {
    // Loads off their alignment, stores, atomic additions, globals, the size
    // of memory and bulk fills and copies reach linear memory and the globals
    // of the board, which carry from one entry to the next as the DPU
    // Machine carries them.
    let narrow = |index| self::register(index, Type::I32);
    let wide = |index| self::register(index, Type::I64);
    let base = narrow(0);
    let at = |offset, bytes| Access {
        address: base,
        offset,
        bytes,
        atomic: false,
    };
    let body = vec![
        Instruction::Load {
            to: wide(1),
            access: at(1, Bytes::Eight),
            signed: false,
        },
        Instruction::Store {
            from: wide(1),
            access: at(100, Bytes::Eight),
        },
        self::constant(wide(2), Value::I64(7)),
        Instruction::Atomic {
            op: Atomic::Add,
            to: wide(3),
            access: at(200, Bytes::Eight),
            value: wide(2),
        },
        Instruction::GlobalGet {
            to: narrow(4),
            global: 0,
        },
        self::constant(narrow(5), Value::I32(10)),
        self::binary(Binary::Add, narrow(4), narrow(4), narrow(5)),
        Instruction::GlobalSet {
            global: 0,
            from: narrow(4),
        },
        Instruction::MemorySize { to: narrow(6) },
        self::constant(narrow(7), Value::I32(300)),
        self::constant(narrow(8), Value::I32(0xab)),
        self::constant(narrow(9), Value::I32(16)),
        Instruction::MemoryFill {
            to: narrow(7),
            value: narrow(8),
            length: narrow(9),
        },
        self::constant(narrow(7), Value::I32(400)),
        Instruction::MemoryCopy {
            to: narrow(7),
            from: base,
            length: narrow(9),
        },
    ];
    let values = vec![wide(1), wide(3), narrow(6)];
    let mut program = self::transition(vec![base], body, values);
    program.pages = 1;
    program.globals = vec![Value::I32(5), self::double(1.5)];
    program.data = vec![Data {
        at: 0,
        bytes: (1..=16).collect(),
    }];
    let (mut machine, mut dpu) = self::laid(&program);
    let loaded = u64::from_le_bytes([2, 3, 4, 5, 6, 7, 8, 9]);
    for (turn, old) in [(1, 0), (2, 7)] {
        let arguments = [Value::I32(0)];
        let Some(answers) = self::run(&mut machine, 0, &arguments, 3) else {
            return;
        };
        let answers = answers.unwrap();
        let read = [Value::I64(loaded), Value::I64(old), Value::I32(1)];
        assert_eq!(answers, read, "turn {turn}");
        let simulated = self::run(&mut dpu, 0, &arguments, 3).unwrap();
        assert_eq!(answers, simulated.unwrap(), "turn {turn}");
        assert_eq!(machine.memory(), dpu.memory(), "turn {turn}");
        assert_eq!(machine.globals(), dpu.globals(), "turn {turn}");
        let global = Value::I32(5 + 10 * turn);
        assert_eq!(machine.globals(), [global, self::double(1.5)]);
    }
    let memory = machine.memory();
    assert_eq!(memory.len(), 65536);
    assert_eq!(memory[100..108], loaded.to_le_bytes());
    assert_eq!(memory[200..208], 14_u64.to_le_bytes());
    assert_eq!(memory[300..316], [0xab; 16]);
    assert_eq!(memory[..16], memory[400..416]);
}

#[test]
fn test_machine_stops() {
    // A trap, a zero divisor and a call of a record outside the machine stop
    // the run with `Interrupted` and keep the globals the run writes; a
    // record outside the machine and an emulator out of reach stop the entry.
    let (a, b) = (self::register(0, Type::I32), self::register(1, Type::I32));
    let trap = vec![
        self::constant(a, Value::I32(9)),
        Instruction::GlobalSet { global: 0, from: a },
        Instruction::Trap,
    ];
    let divide = vec![
        self::binary(Binary::DivS, a, a, b),
        Instruction::Return(vec![a]),
    ];
    let call = vec![
        Instruction::Call {
            record: 3,
            arguments: vec![],
            results: vec![a],
        },
        Instruction::Return(vec![a]),
    ];
    let answer = vec![
        self::constant(a, Value::I32(1)),
        Instruction::Return(vec![a]),
    ];
    let mut program = self::program(vec![
        self::record(vec![], vec![], trap),
        self::record(vec![a, b], vec![Type::I32], divide),
        self::record(vec![], vec![Type::I32], call),
        self::record(vec![], vec![Type::I32], answer),
    ]);
    program.globals = vec![Value::I32(0)];
    let mut machine = QemuMachine::default();
    self::compile(&program, &mut machine, &Leaves).unwrap();
    for record in [3, 4] {
        let stop = self::run(&mut machine, record, &[], 1).unwrap();
        assert_eq!(*stop.unwrap_err().kind(), ErrorKind::Unsupported);
    }
    let pair = [Value::I32(7), Value::I32(2)];
    let mut absent = QemuMachine::from("/polytime/qemu-system-aarch64");
    self::compile(&program, &mut absent, &Leaves).unwrap();
    let stop = absent.enter(1, &pair, &mut [Value::I32(0)]).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::NotFound);
    let Some(stop) = self::run(&mut machine, 0, &[], 0) else {
        return;
    };
    assert_eq!(*stop.unwrap_err().kind(), ErrorKind::Interrupted);
    assert_eq!(machine.globals(), [Value::I32(9)]);
    let zero = [Value::I32(7), Value::I32(0)];
    let stop = self::run(&mut machine, 1, &zero, 1).unwrap();
    assert_eq!(*stop.unwrap_err().kind(), ErrorKind::Interrupted);
    let answers = self::run(&mut machine, 1, &pair, 1).unwrap();
    assert_eq!(answers.unwrap(), [Value::I32(3)]);
    let stop = self::run(&mut machine, 2, &[], 1).unwrap();
    assert_eq!(*stop.unwrap_err().kind(), ErrorKind::Interrupted);
}

#[test]
fn test_machine_default_bodies() {
    // The complex rows write their default bodies, and the board answers
    // them bit for bit as the DPU Machine simulates them: the product of two
    // matrices, a dot product, a fold, an element sum, normalized
    // exponentials and a scaled addition over 32-bit floats.
    let narrow = |index| self::register(index, Type::I32);
    let single = |index| self::register(index, Type::F32);
    let [a, b, c, soft, sum, two, four] = [0, 1, 2, 3, 4, 5, 6].map(narrow);
    let places = [0, 16, 32, 48, 64, 2, 4].map(Value::I32);
    let mut body: Vec<Instruction> = (0..)
        .zip(places)
        .map(|(index, value)| self::constant(narrow(index), value))
        .collect();
    let floats = [(7, 0.0), (8, 0.0), (9, 2.0)];
    body.extend(floats.map(|(index, x)| {
        self::constant(single(index), Value::F32(f32::to_bits(x)))
    }));
    let matrix = |address| Matrix {
        address,
        stride: two,
    };
    body.extend([
        Instruction::Gemm(Gemm {
            element: Type::F32,
            rows: two,
            columns: two,
            depth: two,
            a: matrix(a),
            b: matrix(b),
            c: matrix(c),
        }),
        Instruction::Dot {
            to: single(7),
            a,
            b,
            count: four,
        },
        Instruction::Reduce {
            op: Binary::Max,
            to: single(8),
            from: b,
            count: four,
        },
        Instruction::Zip {
            op: Binary::Add,
            element: Type::F32,
            to: sum,
            a,
            b,
            count: four,
        },
        Instruction::Softmax {
            element: Type::F32,
            to: soft,
            from: a,
            count: four,
        },
        Instruction::Axpy {
            alpha: single(9),
            x: a,
            y: b,
            count: four,
        },
    ]);
    let mut program =
        self::transition(vec![], body, vec![single(7), single(8)]);
    program.pages = 1;
    let elements = [1.0_f32, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0];
    let bytes = elements.iter().flat_map(|x| x.to_le_bytes()).collect();
    program.data = vec![Data { at: 0, bytes }];
    let (mut machine, mut dpu) = self::laid(&program);
    let Some(answers) = self::run(&mut machine, 0, &[], 2) else {
        return;
    };
    let answers = answers.unwrap();
    let simulated = self::run(&mut dpu, 0, &[], 2).unwrap();
    assert_eq!(answers, simulated.unwrap());
    assert_eq!(answers, [70.0_f32, 8.0].map(|x| Value::F32(x.to_bits())));
    assert_eq!(machine.memory(), dpu.memory());
    let memory = self::floats(machine.memory());
    assert_eq!(memory[4..8], [7.0, 10.0, 13.0, 16.0]);
    assert_eq!(memory[8..12], [19.0, 22.0, 43.0, 50.0]);
    assert_eq!(memory[16..20], [6.0, 8.0, 10.0, 12.0]);
    let total: f32 = memory[12..16].iter().sum();
    assert!((total - 1.0).abs() < 1e-6, "{total}");
}

/// Answers the instruction writing `op` over `a` and `b` into `to`.
fn binary(op: Binary, to: Register, a: Register, b: Register) -> Instruction {
    Instruction::Binary { op, to, a, b }
}

/// Answers the program of four records over one 64-bit parameter: the entry
/// calls record 1 and then, through a register, record 2; record 1 triples
/// its parameter, record 2 adds five to it, and record 3 answers its
/// factorial through calls of itself.
fn calls() -> Program {
    let wide = |index| self::register(index, Type::I64);
    let narrow = |index| self::register(index, Type::I32);
    let x = wide(0);
    let entry = vec![
        Instruction::Call {
            record: 1,
            arguments: vec![x],
            results: vec![wide(1)],
        },
        self::constant(narrow(2), Value::I32(2)),
        Instruction::CallIndirect {
            callee: narrow(2),
            arguments: vec![wide(1)],
            results: vec![wide(3)],
        },
        Instruction::Return(vec![wide(3)]),
    ];
    let triple = vec![
        self::constant(wide(1), Value::I64(3)),
        self::binary(Binary::Mul, wide(1), x, wide(1)),
        Instruction::Return(vec![wide(1)]),
    ];
    let add = vec![
        self::constant(wide(1), Value::I64(5)),
        self::binary(Binary::Add, wide(1), x, wide(1)),
        Instruction::Return(vec![wide(1)]),
    ];
    let factorial = vec![
        Instruction::Unary {
            op: Unary::Eqz,
            to: narrow(1),
            from: x,
        },
        Instruction::Branch {
            condition: narrow(1),
            to: Label(0),
        },
        self::constant(wide(2), Value::I64(1)),
        self::binary(Binary::Sub, wide(3), x, wide(2)),
        Instruction::Call {
            record: 3,
            arguments: vec![wide(3)],
            results: vec![wide(4)],
        },
        self::binary(Binary::Mul, wide(4), x, wide(4)),
        Instruction::Return(vec![wide(4)]),
        Instruction::Label(Label(0)),
        self::constant(wide(2), Value::I64(1)),
        Instruction::Return(vec![wide(2)]),
    ];
    let bodies = [entry, triple, add, factorial];
    let records =
        bodies.map(|body| self::record(vec![x], vec![Type::I64], body));
    self::program(records.into())
}

/// Compiles `program` ahead of time on `machine` under the unit guard and
/// `placement`.
fn compile(
    program: &Program,
    machine: &mut dyn Machine,
    placement: &dyn Placement,
) -> Result<Vec<Option<(usize, usize)>>> {
    let mut machines = [machine];
    AotBackend.compile(Compile {
        program,
        guard: &(),
        placement,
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

/// Answers the 32-bit floats of `bytes`.
fn floats(bytes: &[u8]) -> Vec<f32> {
    let (words, _) = bytes.as_chunks::<4>();
    words.iter().map(|&word| f32::from_le_bytes(word)).collect()
}

/// Compiles `program` ahead of time on a fresh QEMU Machine and a fresh DPU
/// Machine, and answers both.
fn laid(program: &Program) -> (QemuMachine, DpuMachine) {
    let (mut machine, mut dpu) =
        (QemuMachine::default(), DpuMachine::default());
    self::compile(program, &mut machine, &()).unwrap();
    self::compile(program, &mut dpu, &()).unwrap();
    (machine, dpu)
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

/// Enters `record` of `machine` with `arguments` and answers the `count`
/// values it returns, or `None` on a host whose emulator stays out of reach,
/// which boots zero boards.
fn run(
    machine: &mut dyn Machine,
    record: u32,
    arguments: &[Value],
    count: usize,
) -> Option<Result<Vec<Value>>> {
    let mut results = vec![Value::I64(0); count];
    match machine.enter(record, arguments, &mut results) {
        Err(stop) if *stop.kind() == ErrorKind::NotFound => None,
        entered => Some(entered.map(|()| results)),
    }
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
