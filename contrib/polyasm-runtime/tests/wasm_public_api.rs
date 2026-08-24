use polyasm::{Function, Instruction, Module, ValueType};
use polyasm_runtime::{
    Limits, LinearMemory, Value, WasmArtifact, WasmMemoryProtection,
};

#[test]
fn public_wasm_artifact_executes_through_internal_engine() {
    let mut module = Module::new(1);
    let entry = module.push_function(Function::new(
        "entry",
        Vec::new(),
        Some(ValueType::I32),
        vec![ValueType::I32],
        vec![
            Instruction::constant(ValueType::I32, 0, 42),
            Instruction::return_(ValueType::I32, 0),
        ],
    ));
    module.set_entry(entry);
    let artifact = WasmArtifact::compile(&module).unwrap();
    let mut memory = LinearMemory::new(1).unwrap();
    let (output, profile) = artifact
        .invoke_entry_profiled(&[], &mut memory, Limits::default())
        .unwrap();
    let plan = artifact.protection_plan();

    assert_eq!(&artifact.bytes()[..8], b"\0asm\x01\0\0\0");
    assert_eq!(output, vec![Value::i32(42)]);
    assert_ne!(profile.runtime_ticks(), 0);
    assert_eq!(
        WasmMemoryProtection::default(),
        WasmMemoryProtection::Automatic
    );
    assert_eq!(plan.elided_memory_guards(), 0);
    assert_eq!(plan.retained_memory_guards(), 0);
}
