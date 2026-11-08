use ::polytime_backend_aot::AotBackend;
use ::polytime_core::{
    Result,
    backend::{Backend, Compile},
    ir::{
        Access, Architecture, Attributes, Binary, Bytes, Data, Families,
        Instruction, Program, Record, Register, Type, Value,
    },
    machine::{Capabilities, Environment, Machine},
};
use ::polytime_machine_ebpf::EbpfMachine;
use ::polytime_machine_linux::LinuxMachine;
use ::wasm_direct_core::error::ErrorKind;

#[test]
fn machine_capabilities() {
    // The machine spells the integer base, atomics, division, the size of
    // memory and the complex families over integers, accelerates zero
    // families, and demands bounded memory and bounded loops, as the eBPF
    // Machine does, and holds zero bytes of memory and zero globals.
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
    let mut machine = LinuxMachine::default();
    assert_eq!(machine.capabilities(), capabilities);
    assert_eq!(EbpfMachine::default().capabilities(), capabilities);
    assert!(machine.memory().is_empty());
    assert!(machine.globals().is_empty());
}

#[test]
fn machine_emission() {
    // Each record spans the words of its eBPF function, the lengths the eBPF
    // Machine writes, every record a whole count of eight-byte words.
    let program = self::calls();
    let mut machine = LinuxMachine::default();
    let laid = self::compile(&program, &mut machine).unwrap();
    let mut ebpf = EbpfMachine::default();
    assert_eq!(laid, self::compile(&program, &mut ebpf).unwrap());
    let mut spans = laid.iter().flatten().map(|&(_, bytes)| bytes);
    assert!(spans.all(|each| each > 0 && each % 8 == 0));
}

#[test]
fn machine_state() {
    // Compiling lays linear memory with its data and the globals, which the
    // machine carries as the guest state the loaded program reaches.
    let base = self::register(0, Type::I32);
    let value = self::register(1, Type::I64);
    let body = vec![
        Instruction::Load {
            to: value,
            access: Access {
                address: base,
                offset: 0,
                bytes: Bytes::Eight,
                atomic: false,
            },
            signed: false,
        },
        Instruction::Return(vec![value]),
    ];
    let mut program = self::transition(vec![base], body);
    program.pages = 1;
    program.globals = vec![Value::I64(5)];
    program.data = vec![Data {
        at: 0,
        bytes: (1..=16).collect(),
    }];
    let mut machine = LinuxMachine::default();
    self::compile(&program, &mut machine).unwrap();
    assert_eq!(machine.memory().len(), 65536);
    assert_eq!(machine.memory()[..16], (1..=16).collect::<Vec<u8>>());
    assert_eq!(machine.globals(), [Value::I64(5)]);
}

#[test]
fn machine_entry() {
    // A record outside the entry stops with `Unsupported`, and so does an
    // entry before any record opens.
    let register = self::register(0, Type::I64);
    let body = vec![
        self::constant(register, Value::I64(42)),
        Instruction::Return(vec![register]),
    ];
    let program = self::transition(vec![], body);
    let mut machine = LinuxMachine::default();
    let stop = machine.enter(0, &[], &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Unsupported);
    self::compile(&program, &mut machine).unwrap();
    let stop = machine.enter(7, &[], &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Unsupported);
}

#[test]
fn machine_answer() {
    // The entry returns its constant through the kernel program-run boundary,
    // which answers it in `r0`.
    let register = self::register(0, Type::I64);
    let body = vec![
        self::constant(register, Value::I64(42)),
        Instruction::Return(vec![register]),
    ];
    let program = self::transition(vec![register], body);
    let mut machine = LinuxMachine::default();
    self::compile(&program, &mut machine).unwrap();
    let Some(answers) = self::run(&mut machine, 0, &[], 1) else {
        return;
    };
    assert_eq!(answers.unwrap(), [Value::I64(42)]);
}

#[test]
fn machine_globals() {
    // The entry reads a global, adds to it and writes it back; the kernel
    // reads the globals back from their map, and the entry answers the sum.
    let global = self::register(0, Type::I32);
    let ten = self::register(1, Type::I32);
    let body = vec![
        Instruction::GlobalGet {
            to: global,
            global: 0,
        },
        self::constant(ten, Value::I32(10)),
        self::binary(Binary::Add, global, global, ten),
        Instruction::GlobalSet {
            global: 0,
            from: global,
        },
        Instruction::Return(vec![global]),
    ];
    let mut program = self::transition(vec![global], body);
    program.globals = vec![Value::I32(5)];
    let mut machine = LinuxMachine::default();
    self::compile(&program, &mut machine).unwrap();
    let Some(answers) = self::run(&mut machine, 0, &[], 1) else {
        return;
    };
    assert_eq!(answers.unwrap(), [Value::I32(15)]);
    assert_eq!(machine.globals(), [Value::I32(15)]);
}

/// Answers the instruction writing `op` over `a` and `b` into `to`.
fn binary(op: Binary, to: Register, a: Register, b: Register) -> Instruction {
    Instruction::Binary { op, to, a, b }
}

/// Answers a program of two records over one 64-bit parameter: the entry
/// calls record 1 and returns its answer, and record 1 adds five to its
/// parameter.
fn calls() -> Program {
    let x = self::register(0, Type::I64);
    let answer = self::register(1, Type::I64);
    let five = self::register(2, Type::I64);
    let entry = vec![
        Instruction::Call {
            record: 1,
            arguments: vec![x],
            results: vec![answer],
        },
        Instruction::Return(vec![answer]),
    ];
    let add = vec![
        self::constant(five, Value::I64(5)),
        self::binary(Binary::Add, five, x, five),
        Instruction::Return(vec![five]),
    ];
    let records =
        [entry, add].map(|body| self::record(vec![x], vec![Type::I64], body));
    self::program(records.into())
}

/// Compiles `program` ahead of time on `machine` under the unit guard and the
/// unit placement.
fn compile(
    program: &Program,
    machine: &mut dyn Machine,
) -> Result<Vec<Option<(usize, usize)>>> {
    let mut machines = [machine];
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
/// values it returns, or `None` on a host whose kernel declines the load.
fn run(
    machine: &mut dyn Machine,
    record: u32,
    arguments: &[Value],
    count: usize,
) -> Option<Result<Vec<Value>>> {
    let mut results = vec![Value::I64(0); count];
    match machine.enter(record, arguments, &mut results) {
        Err(stop) if *stop.kind() == ErrorKind::PermissionDenied => None,
        entered => Some(entered.map(|()| results)),
    }
}

/// Answers the program whose one record takes `parameters`, runs `body` and
/// returns the values of its trailing `Return`.
fn transition(parameters: Vec<Register>, body: Vec<Instruction>) -> Program {
    let results = match body.last() {
        Some(Instruction::Return(values)) => {
            values.iter().map(|each| each.ty).collect()
        }
        _ => Vec::new(),
    };
    self::program(vec![self::record(parameters, results, body)])
}
