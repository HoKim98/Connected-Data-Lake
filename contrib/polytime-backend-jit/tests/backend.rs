use ::std::collections::BTreeSet;

use ::polytime_backend_aot::AotBackend;
use ::polytime_backend_jit::JitBackend;
use ::polytime_core::{
    Result,
    backend::{Backend, Compile},
    ir::{Instruction, Program, Record, Register, Type},
    machine::Machine,
    plugin::Guard,
};
use ::polytime_machine_polyasm::PolyasmMachine;
use ::polytime_plugin_admission::AdmissionPlugin;
use ::wasm_direct_core::error::ErrorKind;

#[test]
fn test_backend_name() {
    assert_eq!(JitBackend.name(), "jit");
}

#[test]
fn test_backend_load() {
    // A program of zero entries loads with zero records opened, so the
    // records holding `Trap`, which the unit machine stops at, stay closed.
    let trap = vec![Instruction::Trap];
    let program = Program {
        entry: None,
        ..self::entered(0, vec![trap.clone(), trap])
    };
    let mut machines: [&mut dyn Machine; 1] = [&mut ()];
    let laid = self::compile(&program, &(), &mut machines).unwrap();
    assert_eq!(laid, None);
    let laid = self::compile(&Program::default(), &(), &mut machines).unwrap();
    assert_eq!(laid, None);
}

#[test]
fn test_backend_entry() {
    // The entered record opens alone: the records around it hold `Trap`,
    // which the unit machine stops at, and stay closed. Each entry compiles
    // the record anew and answers the same place.
    let trap = vec![Instruction::Trap];
    let bodies = vec![trap.clone(), Vec::new(), trap];
    let mut machines: [&mut dyn Machine; 2] = [&mut (), &mut ()];
    for _ in 0..2 {
        let program = self::entered(1, bodies.clone());
        let laid = self::compile(&program, &(), &mut machines).unwrap();
        assert_eq!(laid, Some((0, 0)));
    }
    let program = self::entered(0, bodies);
    let stop = self::compile(&program, &(), &mut machines).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Unsupported);
}

#[test]
fn test_backend_machine() {
    // On the PolyASM machine each entered record lays as the ahead-of-time
    // form lays it, its code bytes counting the rows it writes.
    let rows = vec![Instruction::Fence, Instruction::Return(Vec::new())];
    let bodies = vec![vec![Instruction::Trap], Vec::new(), rows];
    let program = self::entered(0, bodies);
    let mut machine = PolyasmMachine::default();
    let mut machines: [&mut dyn Machine; 1] = [&mut machine];
    let laid = AotBackend
        .compile(Compile {
            program: &program,
            guard: &(),
            placement: &(),
            machines: &mut machines,
        })
        .unwrap();
    assert_eq!(laid, [Some((0, 1)), Some((0, 0)), Some((0, 3))]);
    for (record, place) in (0..).zip(laid) {
        let program = Program {
            entry: Some(record),
            ..program.clone()
        };
        let entered = self::compile(&program, &(), &mut machines).unwrap();
        assert_eq!(entered, place);
    }
}

#[test]
fn test_backend_stepping() {
    // Zero machines leave the entered record to the stepping form, so the
    // backend emits zero instructions.
    let program = self::entered(0, vec![vec![Instruction::Trap]]);
    assert_eq!(self::compile(&program, &(), &mut []).unwrap(), None);
}

#[test]
fn test_backend_guard() {
    // The guard hears the record question of the entered record alone, so a
    // stop of the records around it leaves the entry admitted.
    let program = self::entered(1, vec![Vec::new(); 3]);
    let mut machines: [&mut dyn Machine; 1] = [&mut ()];
    let around = AdmissionPlugin::from(BTreeSet::from([0, 2]));
    let laid = self::compile(&program, &around, &mut machines).unwrap();
    assert_eq!(laid, Some((0, 0)));
    // A chain stopping the entered record stops the entry.
    let guard = ((), AdmissionPlugin::from(BTreeSet::from([1])));
    let stop = self::compile(&program, &guard, &mut machines).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::PermissionDenied);
}

#[test]
fn test_backend_stops() {
    // An entry past the records stops the compilation.
    let program = self::entered(1, vec![Vec::new()]);
    let mut machines: [&mut dyn Machine; 1] = [&mut ()];
    let stop = self::compile(&program, &(), &mut machines).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
    // The unit machine spells zero instructions: a base instruction stops
    // the entry, and so does a complex one through the base instructions of
    // its default body.
    let [to, value, length] = [0, 1, 2].map(|index| Register {
        index,
        ty: Type::I32,
    });
    let fill = Instruction::MemoryFill { to, value, length };
    for row in [Instruction::Trap, fill] {
        let program = self::entered(0, vec![vec![row]]);
        let stop = self::compile(&program, &(), &mut machines).unwrap_err();
        assert_eq!(*stop.kind(), ErrorKind::Unsupported);
    }
}

/// Compiles `program` just in time on `machines` under `guard` and the unit
/// placement.
fn compile(
    program: &Program,
    guard: &dyn Guard,
    machines: &mut [&mut dyn Machine],
) -> Result<Option<(usize, usize)>> {
    JitBackend.compile(Compile {
        program,
        guard,
        placement: &(),
        machines,
    })
}

/// Answers a program of one record per body, each over zero parameters,
/// entering the record of the ordinal `entry`.
fn entered(entry: u32, bodies: Vec<Vec<Instruction>>) -> Program {
    let records = bodies.into_iter().map(|body| Record {
        name: "record".into(),
        extension: None,
        parameters: Vec::new(),
        results: Vec::new(),
        body,
    });
    Program {
        entry: Some(entry),
        records: records.collect(),
        ..Program::default()
    }
}
