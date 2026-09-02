use polyasm::{
    ALWAYS_CAPABILITY_MASK, AlwaysScope, AlwaysScopeKind, Function,
    Instruction, Module, Opcode, ValueType,
};
use polytime_runtime::{
    Limits, LinearMemory, Value, WasmArtifact, WasmMemoryProtection,
};

#[test]
fn public_wasm_artifact_executes_through_internal_engine() {
    let mut module = Module::new(1);
    let entry = module.push_function(explicit_function(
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

fn explicit_function(
    name: &str,
    params: Vec<ValueType>,
    result: Option<ValueType>,
    registers: Vec<ValueType>,
    code: Vec<Instruction>,
) -> Function {
    let mut function = Function::new(name, params, result, registers, code);
    function.push_always_scope(AlwaysScope::new(
        AlwaysScopeKind::Function,
        u32::MAX,
        u32::MAX,
        ALWAYS_CAPABILITY_MASK,
    ));
    let starts = ::polyasm::always_block_starts(&function)
        .expect("block starts must be representable");
    for (block, &start) in starts.iter().enumerate() {
        let end = starts
            .get(block + 1)
            .copied()
            .unwrap_or(function.code().len() as u32);
        let body_end = end
            - u32::from(
                end.checked_sub(1)
                    .and_then(|pc| function.code().get(pc as usize))
                    .is_some_and(|instruction| {
                        matches!(
                            instruction.opcode,
                            Opcode::Branch
                                | Opcode::BranchIf
                                | Opcode::PortableFallback
                                | Opcode::Return
                                | Opcode::Trap
                        )
                    }),
            );
        for pc in start..body_end {
            function.push_always_scope(AlwaysScope::new(
                AlwaysScopeKind::Statement,
                block as u32,
                pc - start,
                ALWAYS_CAPABILITY_MASK,
            ));
        }
    }
    function
}
