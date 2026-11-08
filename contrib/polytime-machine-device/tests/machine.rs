use ::polytime_backend_aot::AotBackend;
use ::polytime_core::{
    Result,
    backend::{Backend, Compile},
    ir::{Binary, Instruction, Program, Record, Register, Type, Value},
    machine::{Environment, Machine},
};
use ::polytime_machine_device::DeviceMachine;
use ::polytime_machine_polyasm::PolyasmMachine;
use ::wasm_direct_core::error::ErrorKind;

#[test]
fn machine_capabilities() {
    // The machine spells, accelerates and demands what the composed PolyASM
    // Machine does, and holds zero bytes of memory and zero globals before
    // its first run.
    let mut machine = DeviceMachine::<PolyasmMachine>::default();
    let polyasm = PolyasmMachine::default();
    assert_eq!(machine.capabilities(), polyasm.capabilities());
    assert!(machine.memory().is_empty());
    assert!(machine.globals().is_empty());
}

#[test]
fn machine_emission() {
    // Each record spans the bytes the composed PolyASM Machine writes for it.
    let program = self::calls();
    let mut machine = self::device(&["cat"]);
    let mut polyasm = PolyasmMachine::default();
    let laid = self::compile(&program, &mut machine).unwrap();
    assert_eq!(laid, self::compile(&program, &mut polyasm).unwrap());
    assert!(laid.iter().flatten().all(|&(_, bytes)| bytes > 0));
}

#[test]
fn machine_artifact() {
    // The runner reads the artifact on its standard input: `cat` writes the
    // PolyASM image back as the linear memory the machine lends, and its exit
    // code zero lands in the first result; the ordinal of the record lands in
    // `$0` of the shell.
    let program = self::calls();
    let mut machine = self::device(&["sh", "-c", "cat"]);
    let mut polyasm = PolyasmMachine::default();
    self::compile(&program, &mut machine).unwrap();
    self::compile(&program, &mut polyasm).unwrap();
    let mut results = [Value::I64(7)];
    machine.enter(0, &[], &mut results).unwrap();
    assert_eq!(results, [Value::I32(0)]);
    assert_eq!(machine.memory(), Vec::<u8>::from(&polyasm));
}

#[test]
fn machine_arguments() {
    // The runner takes the ordinal of the record and the bits of each
    // argument in decimal after its own arguments.
    let mut machine = self::device(&["echo", "entry"]);
    self::compile(&self::calls(), &mut machine).unwrap();
    let arguments = [Value::I64(5), Value::F32(1.5_f32.to_bits())];
    machine.enter(1, &arguments, &mut []).unwrap();
    assert_eq!(machine.memory(), b"entry 1 5 1069547520\n");
}

#[test]
fn machine_status() {
    // The exit code of the runner lands in the first result, and its empty
    // standard output stands as empty linear memory.
    let mut machine = self::device(&["false"]);
    self::compile(&self::calls(), &mut machine).unwrap();
    let mut results = [Value::I32(0)];
    machine.enter(0, &[], &mut results).unwrap();
    assert_eq!(results, [Value::I32(1)]);
    assert!(machine.memory().is_empty());
}

#[test]
fn machine_signal() {
    // A runner stopping at a signal answers `Interrupted`.
    let mut machine = self::device(&["sh", "-c", "kill -9 $$"]);
    self::compile(&self::calls(), &mut machine).unwrap();
    let stop = machine.enter(0, &[], &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Interrupted);
}

#[test]
fn machine_entry() {
    // A record outside the closed records answers `Unsupported`, before any
    // record closes and past the records the machine closes; a machine of
    // zero runners and a runner out of reach answer `NotFound`.
    let program = self::calls();
    let mut machine = self::device(&["cat"]);
    let stop = machine.enter(0, &[], &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Unsupported);
    self::compile(&program, &mut machine).unwrap();
    let stop = machine.enter(7, &[], &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Unsupported);
    let mut machine = DeviceMachine::<PolyasmMachine>::default();
    self::compile(&program, &mut machine).unwrap();
    let stop = machine.enter(0, &[], &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::NotFound);
    let mut machine = self::device(&["polytime-runner-out-of-reach"]);
    self::compile(&program, &mut machine).unwrap();
    let stop = machine.enter(0, &[], &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::NotFound);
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
    Program {
        entry: Some(0),
        records: records.into(),
        ..Program::default()
    }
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

/// Answers the Device Machine over a PolyASM Machine whose runner is `runner`.
fn device(runner: &[&str]) -> DeviceMachine<PolyasmMachine> {
    let runner = runner.iter().copied().map(String::from).collect();
    DeviceMachine::from((PolyasmMachine::default(), runner))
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
