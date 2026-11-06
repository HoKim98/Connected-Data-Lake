use ::polytime_backend_aot::AotBackend;
use ::polytime_core::{
    Result,
    backend::{Backend, Compile},
    ir::{Instruction, Program, Record, Register, Type, Value},
    machine::Machine,
};
use ::wasm_direct_core::error::ErrorKind;

#[test]
fn test_backend_name() {
    assert_eq!(AotBackend.name(), "aot");
}

#[test]
fn test_backend_stepping() {
    // Zero machines leave every record to the stepping form, so the backend
    // emits zero instructions.
    let to = Register {
        index: 0,
        ty: Type::I32,
    };
    let value = Value::I32(1);
    let program = self::records(vec![
        vec![Instruction::Trap],
        vec![Instruction::Const { to, value }],
        Vec::new(),
    ]);
    let laid = self::compile(&program, &mut []).unwrap();
    assert_eq!(laid, [None, None, None]);
}

#[test]
fn test_backend_records() {
    let program = self::records(vec![Vec::new(), Vec::new(), Vec::new()]);
    let mut machines: [&mut dyn Machine; 2] = [&mut (), &mut ()];
    let laid = self::compile(&program, &mut machines).unwrap();
    assert_eq!(laid, [Some((0, 0)), Some((0, 0)), Some((0, 0))]);
    let laid = self::compile(&Program::default(), &mut machines).unwrap();
    assert!(laid.is_empty());
}

#[test]
fn test_backend_unsupported() {
    // The unit machine spells zero instructions: a base instruction stops
    // the compilation, and so does a complex one through the base
    // instructions of its default body.
    let [to, value, length] = [0, 1, 2].map(|index| Register {
        index,
        ty: Type::I32,
    });
    let fill = Instruction::MemoryFill { to, value, length };
    for row in [Instruction::Trap, fill] {
        let program = self::records(vec![Vec::new(), vec![row]]);
        let mut machines: [&mut dyn Machine; 1] = [&mut ()];
        let stop = self::compile(&program, &mut machines).unwrap_err();
        assert_eq!(*stop.kind(), ErrorKind::Unsupported);
    }
}

/// Compiles `program` ahead of time on `machines` under the chain of two unit
/// guards and the unit placement.
fn compile(
    program: &Program,
    machines: &mut [&mut dyn Machine],
) -> Result<Vec<Option<(usize, usize)>>> {
    AotBackend.compile(Compile {
        program,
        guard: &((), ()),
        placement: &(),
        machines,
    })
}

/// Answers a program of one record per body, each over zero parameters.
fn records(bodies: Vec<Vec<Instruction>>) -> Program {
    let records = bodies.into_iter().map(|body| Record {
        name: "record".into(),
        parameters: Vec::new(),
        results: Vec::new(),
        body,
    });
    Program {
        records: records.collect(),
        ..Program::default()
    }
}
