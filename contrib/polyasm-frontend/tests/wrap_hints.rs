use polyasm::{HintKind, decode, encode, verify};
use polyasm_compiler::{
    AnalysisHints, Capability, FunctionAnalyzer,
    capability::{InstructionClass, MachineClockHint},
    graph::BranchLikelihood,
    lower_module,
};
use polyasm_frontend::{CompileOptions, compile_rust};
use polyasm_runtime::{Interpreter, Value};

const SOURCE: &str = "wrap pub fn main() -> i32 {\n\
    let mut index: i32 = 0;\n\
    while index < 3 { index = index + 1; }\n\
    index\n\
}\n";

fn test_clock() -> MachineClockHint {
    let mut clock = MachineClockHint::new(100_000_000);
    for class in [
        InstructionClass::Constant,
        InstructionClass::Integer,
        InstructionClass::Float,
        InstructionClass::Compare,
        InstructionClass::Memory,
        InstructionClass::Atomic,
        InstructionClass::Control,
        InstructionClass::Call,
    ] {
        clock = clock.with_cycles(class, 1);
    }
    clock
}

#[test]
fn wrap_function_hints_roundtrip_and_reach_each_consumer() {
    let module = compile_rust(SOURCE, CompileOptions::debug()).unwrap();
    verify(&module).unwrap();
    assert_eq!(module.sources()[0].contents(), SOURCE.as_bytes());
    assert_eq!(
        module.functions()[0].locations().len(),
        module.functions()[0].code().len()
    );

    for kind in [HintKind::Machine, HintKind::Compiler, HintKind::Runtime] {
        assert!(
            module.functions()[0]
                .hints()
                .iter()
                .any(|hint| hint.kind == kind)
        );
    }

    let decoded = decode(&encode(&module).unwrap()).unwrap();
    assert_eq!(decoded, module);
    let lowered = lower_module(&decoded).unwrap();
    let function = &lowered.functions[0];
    assert_eq!(function.runtime_hints.len(), 1);
    assert!(function.runtime_hints[0] != 0);
    assert!(
        function
            .blocks
            .iter()
            .any(|block| block.loop_bound == Some(3))
    );
    assert!(function.blocks.iter().any(|block| {
        block.branch_likelihood == Some(BranchLikelihood::True)
    }));

    let report = FunctionAnalyzer
        .analyze(
            function,
            AnalysisHints {
                machine_clock: Some(test_clock()),
            },
        )
        .unwrap();
    assert!(report.proves(Capability::StaticClock));
    assert!(report.static_cycles().is_some());
    assert_eq!(report.runtime_hints(), function.runtime_hints);

    let mut runtime = Interpreter::new(&decoded).unwrap();
    let result = runtime.invoke_entry(&[]).unwrap().unwrap();
    assert_eq!(result, Value::i32(3));
}

#[test]
fn wrap_hints_survive_release_without_debug_source() {
    let module = compile_rust(SOURCE, CompileOptions::release()).unwrap();
    assert!(module.sources().is_empty());
    assert_eq!(module.functions()[0].hints().len(), 3);
    verify(&module).unwrap();
}

#[test]
fn wrap_does_not_fabricate_unjustified_static_or_branch_facts() {
    let module = compile_rust(
        "wrap fn choose(value: i32) -> i32 {\n\
            if value { return 1; } else { return 2; }\n\
        }",
        CompileOptions::release(),
    )
    .unwrap();
    assert_eq!(module.functions()[0].hints().len(), 1);
    assert_eq!(module.functions()[0].hints()[0].kind, HintKind::Runtime);
}
