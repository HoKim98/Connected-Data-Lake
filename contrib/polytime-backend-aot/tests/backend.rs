use ::polytime_backend_aot::AotBackend;
use ::polytime_core::{
    Result,
    backend::{Backend, Compile},
    ir::{
        Extension, Instruction, Label, Program, Record, Register, Type, Value,
    },
    machine::{Capabilities, Emitter, Environment, Machine},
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
    // The unit machine spells zero instructions: an instruction stops the
    // compilation, and so does a bulk move through the instructions of its
    // default body.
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

#[test]
fn test_backend_extension() {
    // A machine spells each extension function it accelerates with its
    // engine in place of the fallback body, and every other record through
    // its body.
    let extension = |name: &str| {
        let namespace = "vector".into();
        Some(Extension {
            namespace,
            name: name.into(),
        })
    };
    let mut program = self::records(vec![vec![Instruction::Trap]; 2]);
    program.records[0].extension = extension("dot");
    program.records[1].extension = extension("axpy");
    let mut engine = Engine::default();
    let mut machines: [&mut dyn Machine; 1] = [&mut engine];
    let stop = self::compile(&program, &mut machines).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Unsupported);
    assert_eq!(engine.0, ["dot"]);
    program.records[1].extension = extension("dot");
    let mut engine = Engine::default();
    let mut machines: [&mut dyn Machine; 1] = [&mut engine];
    let laid = self::compile(&program, &mut machines).unwrap();
    assert_eq!(laid, [Some((0, 1)), Some((0, 2))]);
}

/// The machine that spells the extension function `vector.dot` with an
/// engine of its own and zero instructions beside it, and keeps the name of
/// each function it spells.
#[derive(Default)]
struct Engine(Vec<String>);

impl Environment for Engine {
    fn memory(&mut self) -> &mut [u8] {
        &mut []
    }
}

impl Emitter for Engine {
    fn register(&mut self, ty: Type) -> Register {
        Register { index: 0, ty }
    }

    fn label(&mut self) -> Label {
        Label(0)
    }

    fn emit_extension(
        &mut self,
        extension: &Extension,
        _record: &Record,
    ) -> Result<()> {
        self.0.push(extension.name.clone());
        Ok(())
    }
}

impl Machine for Engine {
    fn capabilities(&self) -> Capabilities {
        Capabilities::default()
    }

    fn accelerates(&self, extension: &Extension) -> bool {
        (extension.namespace.as_str(), extension.name.as_str())
            == ("vector", "dot")
    }

    fn open(&mut self, _program: &Program, _record: u32) -> Result<()> {
        Ok(())
    }

    fn close(&mut self) -> Result<usize> {
        Ok(self.0.len())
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
        extension: None,
        parameters: Vec::new(),
        results: Vec::new(),
        body,
    });
    Program {
        records: records.collect(),
        ..Program::default()
    }
}
