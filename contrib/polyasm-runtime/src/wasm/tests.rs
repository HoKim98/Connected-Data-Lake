extern crate std;

use alloc::{vec, vec::Vec};

use polyasm::{
    ALWAYS_CAPABILITY_MASK, AlwaysScope, AlwaysScopeKind, Function,
    Instruction, Module, Opcode, UNUSED_REGISTER, ValueType,
};
use polyasm_compiler::graph::{
    AtomicOperator, BasicBlock as GraphBlock, Function as GraphFunction,
    Instruction as GraphInstruction, MemoryAddress, MemoryWidth,
    Module as GraphModule, Signature as GraphSignature,
    Terminator as GraphTerminator, ValueType as GraphValueType,
};

use crate::{
    GuestMemory, Interpreter, Limits, LinearMemory, UnsupportedHost, Value,
};

use super::{
    WasmArtifact, WasmMemoryProtection, derive_static_memory, model,
    protection_plan,
};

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
    let starts = polyasm::always_block_starts(&function)
        .expect("test fixture must have representable block starts");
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

#[test]
fn executes_integer_branch_call_and_memory_from_wasm_bytes() {
    let mut module = Module::new(1);
    module.push_function(explicit_function(
        "add",
        vec![ValueType::I32, ValueType::I32],
        Some(ValueType::I32),
        vec![ValueType::I32, ValueType::I32, ValueType::I32],
        vec![
            Instruction::binary(Opcode::Add, ValueType::I32, 2, 0, 1),
            Instruction::return_(ValueType::I32, 2),
        ],
    ));
    let entry = module.push_function(explicit_function(
        "entry",
        vec![ValueType::I32],
        Some(ValueType::I32),
        vec![
            ValueType::I32,
            ValueType::I32,
            ValueType::I32,
            ValueType::I32,
            ValueType::I32,
            ValueType::I32,
        ],
        vec![
            Instruction::constant(ValueType::I32, 1, 8),
            Instruction::constant(ValueType::I32, 2, 20),
            Instruction::constant(ValueType::I32, 3, 22),
            Instruction::call(ValueType::I32, 4, 2, 2, 0),
            Instruction::store(
                polyasm::ByteOrder::Little,
                ValueType::I32,
                1,
                4,
                0,
            ),
            Instruction::load(
                polyasm::ByteOrder::Little,
                ValueType::I32,
                5,
                1,
                0,
            ),
            Instruction::branch_if(0, 8),
            Instruction::return_(ValueType::I32, 2),
            Instruction::return_(ValueType::I32, 5),
        ],
    ));
    module.set_entry(entry);

    let artifact = WasmArtifact::compile(&module).unwrap();
    assert_eq!(&artifact.bytes()[..8], b"\0asm\x01\0\0\0");
    let mut memory = LinearMemory::new(1).unwrap();
    assert_eq!(
        artifact.invoke_entry(&[Value::i32(1)], &mut memory, Limits::default()),
        Ok(vec![Value::i32(42)])
    );
    assert_eq!(&memory.as_slice()[8..12], &42_i32.to_le_bytes());
    assert_eq!(
        artifact.invoke_entry(&[Value::i32(0)], &mut memory, Limits::default()),
        Ok(vec![Value::i32(20)])
    );
}

#[test]
fn wasm_reinterpret_preserves_exact_bits_for_every_pair_and_order() {
    let cases = [
        (ValueType::F32, ValueType::U32, 0x7fc0_1234),
        (ValueType::U32, ValueType::F32, 0x8000_0001),
        (ValueType::F64, ValueType::U64, 0x7ff8_1234_5678_9abc),
        (ValueType::U64, ValueType::F64, 0x8000_0000_0000_0001),
    ];
    for order in [polyasm::ByteOrder::Little, polyasm::ByteOrder::Big] {
        for (source, destination, bits) in cases {
            let mut module = Module::new(1);
            module.push_function(explicit_function(
                "reinterpret",
                vec![],
                Some(destination),
                vec![source, destination],
                vec![
                    Instruction::constant(source, 0, bits as i64),
                    Instruction::reinterpret(order, destination, 1, 0),
                    Instruction::return_(destination, 1),
                ],
            ));
            let artifact = WasmArtifact::compile(&module).unwrap();
            let mut memory = LinearMemory::new(1).unwrap();
            assert_eq!(
                artifact.invoke_entry(&[], &mut memory, Limits::default()),
                Ok(vec![Value::from_bits(destination, bits)]),
            );
        }
    }
}

#[test]
fn static_memory_proof_elides_guards_and_reduces_runtime_ticks() {
    const ACCESSES: u64 = 128;

    let module = repeated_static_load_module(ACCESSES);

    let automatic = WasmArtifact::compile(&module).unwrap();
    let guarded = WasmArtifact::compile_with_memory_protection(
        &module,
        WasmMemoryProtection::Guarded,
    )
    .unwrap();
    let automatic_plan = automatic.protection_plan();
    let guarded_plan = guarded.protection_plan();
    assert_eq!(automatic_plan.elided_memory_guards(), ACCESSES);
    assert_eq!(automatic_plan.retained_memory_guards(), 1);
    assert_eq!(guarded_plan.elided_memory_guards(), 0);
    assert_eq!(guarded_plan.retained_memory_guards(), ACCESSES + 1);
    let mut automatic_memory = LinearMemory::new(1).unwrap();
    let mut guarded_memory = LinearMemory::new(1).unwrap();
    automatic_memory.as_mut_slice()[8..12]
        .copy_from_slice(&42_u32.to_le_bytes());
    automatic_memory.as_mut_slice()[16..20]
        .copy_from_slice(&7_u32.to_le_bytes());
    guarded_memory.as_mut_slice()[8..12].copy_from_slice(&42_u32.to_le_bytes());
    guarded_memory.as_mut_slice()[16..20].copy_from_slice(&7_u32.to_le_bytes());
    let (automatic_output, automatic_profile) = automatic
        .invoke_entry_profiled(
            &[Value::u64(16)],
            &mut automatic_memory,
            Limits::default(),
        )
        .unwrap();
    let (guarded_output, guarded_profile) = guarded
        .invoke_entry_profiled(
            &[Value::u64(16)],
            &mut guarded_memory,
            Limits::default(),
        )
        .unwrap();

    assert_eq!(automatic_output, [Value::u32(42)]);
    assert_eq!(automatic_output, guarded_output);
    assert_eq!(automatic_profile.elided_memory_guards(), ACCESSES);
    assert_eq!(automatic_profile.guarded_memory_accesses(), 1);
    assert_eq!(automatic_profile.checked_range_calls(), 1);
    assert_eq!(guarded_profile.elided_memory_guards(), 0);
    assert_eq!(guarded_profile.guarded_memory_accesses(), ACCESSES + 1);
    assert_eq!(guarded_profile.checked_range_calls(), ACCESSES + 1);
    assert_eq!(
        automatic_profile.instructions(),
        guarded_profile.instructions()
    );
    assert!(
        automatic_profile.runtime_ticks() < guarded_profile.runtime_ticks()
    );
}

fn repeated_static_load_module(accesses: u64) -> Module {
    let mut code = vec![Instruction::constant(ValueType::U64, 1, 8)];
    for _ in 0..accesses {
        code.push(Instruction::load(
            polyasm::ByteOrder::Little,
            ValueType::U32,
            2,
            1,
            0,
        ));
    }
    code.push(Instruction::load(
        polyasm::ByteOrder::Little,
        ValueType::U32,
        3,
        0,
        0,
    ));
    code.push(Instruction::return_(ValueType::U32, 2));
    let mut module = Module::new(1);
    module.push_function(explicit_function(
        "mixed_static_and_dynamic_loads",
        vec![ValueType::U64],
        Some(ValueType::U32),
        vec![
            ValueType::U64,
            ValueType::U64,
            ValueType::U32,
            ValueType::U32,
        ],
        code,
    ));
    module
}

#[test]
fn automatic_memory_protection_retains_every_out_of_bounds_guard() {
    let address = polyasm::PAGE_SIZE as u32 - 1;
    let mut function = GraphFunction::new(
        "two_out_of_bounds_loads",
        GraphSignature {
            params: vec![],
            returns: vec![GraphValueType::U32],
        },
    );
    function.registers.push(GraphValueType::U32);
    for _ in 0..2 {
        function.blocks.push(GraphBlock::new(
            vec![GraphInstruction::Load {
                order: polyasm::ByteOrder::Little,
                ty: GraphValueType::U32,
                width: MemoryWidth::U32,
                dst: 0,
                address: MemoryAddress::Fixed(address),
            }],
            GraphTerminator::Return(vec![0]),
        ));
    }
    function.entry = 1;
    let source = GraphModule {
        functions: vec![function],
        entry: Some(0),
        memory_pages: 1,
        debug: None,
    };
    let load = || model::Instruction::Load {
        align: 2,
        guard: model::MemoryGuard::Guarded,
        offset: 0,
        opcode: 0x28,
    };
    let mut module = model::Module {
        entry: 0,
        functions: vec![model::Function {
            body: vec![load(), load()],
            locals: vec![],
            signature: 0,
        }],
        memory_pages: 1,
        signatures: vec![model::Signature {
            params: vec![],
            returns: vec![model::ValueType::I32],
        }],
    };

    derive_static_memory(&source, &mut module).unwrap();
    let plan = protection_plan(&module);

    assert_eq!(plan.elided_memory_guards(), 0);
    assert_eq!(plan.retained_memory_guards(), 2);
}

#[test]
fn big_endian_load_and_store_match_the_polyasm_interpreter() {
    let mut module = Module::new(1);
    module.push_function(explicit_function(
        "big_endian_memory",
        vec![ValueType::U32],
        Some(ValueType::U32),
        vec![ValueType::U32, ValueType::U64, ValueType::U32],
        vec![
            Instruction::constant(ValueType::U64, 1, 40),
            Instruction::store(
                polyasm::ByteOrder::Big,
                ValueType::U32,
                1,
                0,
                0,
            ),
            Instruction::load(polyasm::ByteOrder::Big, ValueType::U32, 2, 1, 0),
            Instruction::return_(ValueType::U32, 2),
        ],
    ));
    let arguments = [Value::u32(0x0102_0304)];

    let mut interpreter = Interpreter::with_parts(
        &module,
        LinearMemory::new(1).unwrap(),
        UnsupportedHost,
    )
    .unwrap();
    let interpreter_result =
        interpreter.invoke_entry(&arguments).unwrap().unwrap();
    let artifact = WasmArtifact::compile(&module).unwrap();
    assert_eq!(artifact.protection_plan().elided_memory_guards(), 8);
    assert_eq!(artifact.protection_plan().retained_memory_guards(), 0);
    let mut wasm_memory = LinearMemory::new(1).unwrap();
    let wasm_result = artifact
        .invoke_entry(&arguments, &mut wasm_memory, Limits::default())
        .unwrap();

    assert_eq!(interpreter_result, Value::u32(0x0102_0304));
    assert_eq!(wasm_result, [interpreter_result]);
    assert_eq!(&interpreter.memory().as_slice()[40..44], &[1, 2, 3, 4]);
    assert_eq!(&wasm_memory.as_slice()[40..44], &[1, 2, 3, 4]);
}

#[test]
fn expanded_big_endian_dynamic_accesses_retain_every_guard() {
    let mut module = Module::new(1);
    module.push_function(explicit_function(
        "dynamic_big_endian_memory",
        vec![ValueType::U64, ValueType::U32],
        Some(ValueType::U32),
        vec![ValueType::U64, ValueType::U32, ValueType::U32],
        vec![
            Instruction::store(
                polyasm::ByteOrder::Big,
                ValueType::U32,
                0,
                1,
                0,
            ),
            Instruction::load(polyasm::ByteOrder::Big, ValueType::U32, 2, 0, 0),
            Instruction::return_(ValueType::U32, 2),
        ],
    ));

    let artifact = WasmArtifact::compile(&module).unwrap();
    assert_eq!(artifact.protection_plan().elided_memory_guards(), 0);
    assert_eq!(artifact.protection_plan().retained_memory_guards(), 8);
    let mut memory = LinearMemory::new(1).unwrap();
    assert_eq!(
        artifact.invoke_entry(
            &[Value::u64(40), Value::u32(0x0102_0304)],
            &mut memory,
            Limits::default(),
        ),
        Ok(vec![Value::u32(0x0102_0304)])
    );
    assert_eq!(&memory.as_slice()[40..44], &[1, 2, 3, 4]);
}

#[test]
fn executes_wide_memory_size_results() {
    for (ty, expected) in [
        (ValueType::I64, Value::i64(2)),
        (ValueType::U64, Value::u64(2)),
    ] {
        let mut module = Module::new(2);
        module.push_function(explicit_function(
            "wide_memory_size",
            vec![],
            Some(ty),
            vec![ty],
            vec![
                Instruction::new(
                    Opcode::MemorySize,
                    ty,
                    0,
                    UNUSED_REGISTER,
                    UNUSED_REGISTER,
                    0,
                ),
                Instruction::return_(ty, 0),
            ],
        ));
        let artifact = WasmArtifact::compile(&module).unwrap();
        assert_eq!(
            artifact.invoke_entry(
                &[],
                &mut LinearMemory::new(2).unwrap(),
                Limits::default(),
            ),
            Ok(vec![expected])
        );
    }
}

#[test]
fn rejects_memory_that_does_not_match_the_fixed_wasm_pages() {
    let mut module = Module::new(1);
    module.push_function(explicit_function(
        "fixed",
        vec![],
        None,
        vec![],
        vec![Instruction::return_void()],
    ));
    let artifact = WasmArtifact::compile(&module).unwrap();
    let error = artifact
        .invoke_entry(
            &[],
            &mut LinearMemory::new(2).unwrap(),
            Limits::default(),
        )
        .unwrap_err();
    assert_eq!(error.kind(), crate::ErrorKind::InvalidArgument);
}

#[test]
fn guarded_addresses_match_polyasm_without_u32_wrapping() {
    for (base, offset) in [(u32::MAX, 1), (0, -1)] {
        let module = load_module(offset);
        let mut interpreter = Interpreter::with_parts(
            &module,
            LinearMemory::new(1).unwrap(),
            UnsupportedHost,
        )
        .unwrap();
        let interpreter = interpreter.invoke_entry(&[Value::u32(base)]);
        let artifact = WasmArtifact::compile(&module).unwrap();
        let wasm = artifact.invoke_entry(
            &[Value::u32(base)],
            &mut LinearMemory::new(1).unwrap(),
            Limits::default(),
        );
        assert!(interpreter.is_err(), "PolyASM must reject {base}+{offset}");
        assert!(wasm.is_err(), "Wasm must reject {base}+{offset}");
    }
    let module = load_module_with_address(1, ValueType::U64);
    let mut interpreter = Interpreter::with_parts(
        &module,
        LinearMemory::new(1).unwrap(),
        UnsupportedHost,
    )
    .unwrap();
    let interpreter = interpreter.invoke_entry(&[Value::u64(u64::MAX)]);
    let artifact = WasmArtifact::compile(&module).unwrap();
    let wasm = artifact.invoke_entry(
        &[Value::u64(u64::MAX)],
        &mut LinearMemory::new(1).unwrap(),
        Limits::default(),
    );
    assert!(interpreter.is_err());
    assert!(wasm.is_err());

    let module = load_module(0);
    let mut interpreter_memory = LinearMemory::new(1).unwrap();
    interpreter_memory.as_mut_slice()[32..36]
        .copy_from_slice(&42_u32.to_le_bytes());
    let mut interpreter =
        Interpreter::with_parts(&module, interpreter_memory, UnsupportedHost)
            .unwrap();
    let interpreter = interpreter
        .invoke_entry(&[Value::u32(32)])
        .unwrap()
        .unwrap();
    let artifact = WasmArtifact::compile(&module).unwrap();
    let mut wasm_memory = LinearMemory::new(1).unwrap();
    wasm_memory.as_mut_slice()[32..36].copy_from_slice(&42_u32.to_le_bytes());
    let (wasm, profile) = artifact
        .invoke_entry_profiled(
            &[Value::u32(32)],
            &mut wasm_memory,
            Limits::default(),
        )
        .unwrap();
    assert_eq!(wasm, [interpreter]);
    assert_eq!(profile.elided_memory_guards(), 0);
    assert_eq!(profile.guarded_memory_accesses(), 1);
}

#[test]
fn atomics_match_the_interpreter_for_width_result_and_alignment() {
    for (opcode, order, ty, address, initial, value, next) in [
        (
            Opcode::AtomicAddLittle,
            polyasm::ByteOrder::Little,
            ValueType::U32,
            8,
            7_u64,
            5_u64,
            12_u64,
        ),
        (
            Opcode::AtomicXorLittle,
            polyasm::ByteOrder::Little,
            ValueType::U64,
            16,
            11_u64,
            3_u64,
            8_u64,
        ),
        (
            Opcode::AtomicAddBig,
            polyasm::ByteOrder::Big,
            ValueType::U32,
            24,
            7_u64,
            5_u64,
            12_u64,
        ),
        (
            Opcode::AtomicXorBig,
            polyasm::ByteOrder::Big,
            ValueType::U64,
            32,
            11_u64,
            3_u64,
            8_u64,
        ),
    ] {
        let module = atomic_module(opcode, ty);
        let width = ty.bytes();
        let initial_bytes = match order {
            polyasm::ByteOrder::Little => initial.to_le_bytes(),
            polyasm::ByteOrder::Big => initial.to_be_bytes(),
        };
        let initial_bytes = match order {
            polyasm::ByteOrder::Little => &initial_bytes[..width],
            polyasm::ByteOrder::Big => &initial_bytes[8 - width..],
        };
        let mut interpreter_memory = LinearMemory::new(1).unwrap();
        interpreter_memory.as_mut_slice()
            [address as usize..address as usize + width]
            .copy_from_slice(initial_bytes);
        let mut interpreter = Interpreter::with_parts(
            &module,
            interpreter_memory,
            UnsupportedHost,
        )
        .unwrap();
        let args = [Value::from_bits(ty, address), Value::from_bits(ty, value)];
        let interpreter_result =
            interpreter.invoke_entry(&args).unwrap().unwrap();

        let artifact = WasmArtifact::compile(&module).unwrap();
        let mut wasm_memory = LinearMemory::new(1).unwrap();
        wasm_memory.as_mut_slice()[address as usize..address as usize + width]
            .copy_from_slice(initial_bytes);
        let wasm_result = artifact
            .invoke_entry(&args, &mut wasm_memory, Limits::default())
            .unwrap();

        assert_eq!(interpreter_result.bits(), initial);
        assert_eq!(wasm_result, [interpreter_result]);
        let next_bytes = match order {
            polyasm::ByteOrder::Little => next.to_le_bytes(),
            polyasm::ByteOrder::Big => next.to_be_bytes(),
        };
        let next_bytes = match order {
            polyasm::ByteOrder::Little => &next_bytes[..width],
            polyasm::ByteOrder::Big => &next_bytes[8 - width..],
        };
        assert_eq!(
            &wasm_memory.as_slice()[address as usize..address as usize + width],
            next_bytes,
        );
        assert_eq!(wasm_memory.as_slice(), interpreter.memory().as_slice());
    }

    let module = atomic_module(Opcode::AtomicAddLittle, ValueType::U32);
    let args = [Value::u32(2), Value::u32(1)];
    let mut interpreter = Interpreter::with_parts(
        &module,
        LinearMemory::new(1).unwrap(),
        UnsupportedHost,
    )
    .unwrap();
    let interpreter_error = interpreter.invoke_entry(&args).unwrap_err();
    let artifact = WasmArtifact::compile(&module).unwrap();
    let wasm_error = artifact
        .invoke_entry(
            &args,
            &mut LinearMemory::new(1).unwrap(),
            Limits::default(),
        )
        .unwrap_err();
    assert_eq!(
        interpreter_error.kind(),
        crate::ErrorKind::MemoryOutOfBounds
    );
    assert_eq!(wasm_error.kind(), interpreter_error.kind());
}

#[test]
fn atomic_loads_and_stores_match_the_interpreter_on_both_orders() {
    for (order, ty, address, initial, value) in [
        (
            polyasm::ByteOrder::Little,
            ValueType::U32,
            8_u64,
            7_u64,
            5_u64,
        ),
        (polyasm::ByteOrder::Little, ValueType::U64, 16, 11, 3),
        (polyasm::ByteOrder::Big, ValueType::U32, 24, 7, 5),
        (polyasm::ByteOrder::Big, ValueType::U64, 32, 11, 3),
    ] {
        let width = ty.bytes();
        let slot = address as usize..address as usize + width;
        let encode = |value: u64| {
            let bytes = match order {
                polyasm::ByteOrder::Little => value.to_le_bytes(),
                polyasm::ByteOrder::Big => value.to_be_bytes(),
            };
            match order {
                polyasm::ByteOrder::Little => bytes[..width].to_vec(),
                polyasm::ByteOrder::Big => bytes[8 - width..].to_vec(),
            }
        };
        let seeded = |initial: u64| {
            let mut memory = LinearMemory::new(1).unwrap();
            memory.as_mut_slice()[slot.clone()]
                .copy_from_slice(&encode(initial));
            memory
        };

        let module = atomic_load_module(order, ty);
        let args = [Value::from_bits(ty, address)];
        let mut interpreter =
            Interpreter::with_parts(&module, seeded(initial), UnsupportedHost)
                .unwrap();
        let loaded = interpreter.invoke_entry(&args).unwrap().unwrap();
        let artifact = WasmArtifact::compile(&module).unwrap();
        let mut memory = seeded(initial);
        let wasm_loaded = artifact
            .invoke_entry(&args, &mut memory, Limits::default())
            .unwrap();

        assert_eq!(loaded.bits(), initial);
        assert_eq!(wasm_loaded, [loaded]);
        // An atomic load leaves the location exactly as it found it.
        assert_eq!(&memory.as_slice()[slot.clone()], encode(initial));
        assert_eq!(memory.as_slice(), interpreter.memory().as_slice());

        let module = atomic_store_module(order, ty);
        let args = [Value::from_bits(ty, address), Value::from_bits(ty, value)];
        let mut interpreter =
            Interpreter::with_parts(&module, seeded(initial), UnsupportedHost)
                .unwrap();
        let stored = interpreter.invoke_entry(&args).unwrap().unwrap();
        let artifact = WasmArtifact::compile(&module).unwrap();
        let mut memory = seeded(initial);
        let wasm_stored = artifact
            .invoke_entry(&args, &mut memory, Limits::default())
            .unwrap();

        assert_eq!(stored.bits(), value);
        assert_eq!(wasm_stored, [stored]);
        assert_eq!(&memory.as_slice()[slot.clone()], encode(value));
        assert_eq!(memory.as_slice(), interpreter.memory().as_slice());
    }
}

#[test]
fn atomic_loads_and_stores_reject_a_misaligned_address() {
    for (module, args) in [
        (
            atomic_load_module(polyasm::ByteOrder::Little, ValueType::U32),
            vec![Value::u32(2)],
        ),
        (
            atomic_store_module(polyasm::ByteOrder::Little, ValueType::U32),
            vec![Value::u32(2), Value::u32(1)],
        ),
    ] {
        let mut interpreter = Interpreter::with_parts(
            &module,
            LinearMemory::new(1).unwrap(),
            UnsupportedHost,
        )
        .unwrap();
        let interpreter_error = interpreter.invoke_entry(&args).unwrap_err();
        let artifact = WasmArtifact::compile(&module).unwrap();
        let wasm_error = artifact
            .invoke_entry(
                &args,
                &mut LinearMemory::new(1).unwrap(),
                Limits::default(),
            )
            .unwrap_err();

        assert_eq!(
            interpreter_error.kind(),
            crate::ErrorKind::MemoryOutOfBounds
        );
        assert_eq!(wasm_error.kind(), interpreter_error.kind());
    }
}

#[test]
fn atomic_metadata_requires_a_known_explicit_byte_order() {
    let module = atomic_module(Opcode::AtomicAddBig, ValueType::U32);
    let artifact = WasmArtifact::compile(&module).unwrap();
    let mut bytes = artifact.bytes().to_vec();
    assert_eq!(bytes.last(), Some(&(polyasm::ByteOrder::Big as u8)));
    *bytes.last_mut().unwrap() = 2;

    assert_eq!(
        super::decode::decode(&bytes).unwrap_err().kind(),
        crate::ErrorKind::InvalidWasm,
    );
}

#[test]
fn executes_atomic_compare_exchange_markers() {
    let mut function = GraphFunction::new(
        "compare_exchange",
        GraphSignature {
            params: vec![
                GraphValueType::U64,
                GraphValueType::U64,
                GraphValueType::U64,
            ],
            returns: vec![GraphValueType::U64],
        },
    );
    function.registers.push(GraphValueType::U64);
    function.blocks.push(GraphBlock::new(
        vec![GraphInstruction::Atomic {
            order: polyasm::ByteOrder::Little,
            operator: AtomicOperator::CompareExchange,
            width: MemoryWidth::U64,
            dst: 3,
            address: MemoryAddress::Register {
                base: 0,
                offset: 0,
                upper_bound: None,
            },
            src: 1,
            expected: Some(2),
        }],
        GraphTerminator::Return(vec![3]),
    ));
    let module = GraphModule {
        functions: vec![function],
        entry: Some(0),
        memory_pages: 1,
        debug: None,
    };
    let artifact = WasmArtifact::compile_graph(&module, 0).unwrap();
    let mut memory = LinearMemory::new(1).unwrap();
    memory.as_mut_slice()[24..32].copy_from_slice(&11_u64.to_le_bytes());

    assert_eq!(
        artifact.invoke_entry(
            &[Value::u64(24), Value::u64(17), Value::u64(11)],
            &mut memory,
            Limits::default(),
        ),
        Ok(vec![Value::u64(11)])
    );
    assert_eq!(&memory.as_slice()[24..32], &17_u64.to_le_bytes());
    assert_eq!(
        artifact.invoke_entry(
            &[Value::u64(24), Value::u64(19), Value::u64(11)],
            &mut memory,
            Limits::default(),
        ),
        Ok(vec![Value::u64(17)])
    );
    assert_eq!(&memory.as_slice()[24..32], &17_u64.to_le_bytes());
}

#[test]
fn wide_select_and_branch_conditions_preserve_high_bits() {
    for (ty, nonzero) in [
        (ValueType::U64, Value::u64(1_u64 << 40)),
        (ValueType::I64, Value::i64(i64::MIN)),
    ] {
        let module = wide_condition_module(ty);
        let mut interpreter = Interpreter::with_parts(
            &module,
            LinearMemory::new(1).unwrap(),
            UnsupportedHost,
        )
        .unwrap();
        let artifact = WasmArtifact::compile(&module).unwrap();
        let mut memory = LinearMemory::new(1).unwrap();
        for (condition, expected) in
            [(Value::zero(ty), Value::i64(20)), (nonzero, Value::i64(42))]
        {
            let interpreter =
                interpreter.invoke_entry(&[condition]).unwrap().unwrap();
            let wasm = artifact
                .invoke_entry(&[condition], &mut memory, Limits::default())
                .unwrap();
            assert_eq!(interpreter, expected);
            assert_eq!(wasm, [interpreter]);
        }
    }
}

#[test]
fn fuel_stops_a_wasm_loop() {
    let mut module = Module::new(1);
    module.push_function(explicit_function(
        "loop",
        vec![],
        None,
        vec![],
        vec![Instruction::branch(0)],
    ));
    let artifact = WasmArtifact::compile(&module).unwrap();
    let mut memory = LinearMemory::new(1).unwrap();
    let error = artifact
        .invoke_entry(
            &[],
            &mut memory,
            Limits {
                call_depth: 8,
                fuel: 16,
            },
        )
        .unwrap_err();
    assert_eq!(error.kind(), crate::ErrorKind::FuelExhausted);
}

fn load_module(offset: i64) -> Module {
    load_module_with_address(offset, ValueType::U32)
}

fn load_module_with_address(offset: i64, address: ValueType) -> Module {
    let mut module = Module::new(1);
    module.push_function(explicit_function(
        "load",
        vec![address],
        Some(ValueType::U32),
        vec![address, ValueType::U32],
        vec![
            Instruction::load(
                polyasm::ByteOrder::Little,
                ValueType::U32,
                1,
                0,
                offset,
            ),
            Instruction::return_(ValueType::U32, 1),
        ],
    ));
    module
}

fn atomic_module(opcode: Opcode, ty: ValueType) -> Module {
    let mut module = Module::new(1);
    module.push_function(explicit_function(
        "atomic",
        vec![ty, ty],
        Some(ty),
        vec![ty, ty, ty],
        vec![
            Instruction::new(opcode, ty, 2, 0, 1, 0),
            Instruction::return_(ty, 2),
        ],
    ));
    module
}

fn atomic_load_module(order: polyasm::ByteOrder, ty: ValueType) -> Module {
    let mut module = Module::new(1);
    module.push_function(explicit_function(
        "atomic_load",
        vec![ty],
        Some(ty),
        vec![ty, ty],
        vec![
            Instruction::atomic_load(order, ty, 1, 0, 0),
            Instruction::return_(ty, 1),
        ],
    ));
    module
}

fn atomic_store_module(order: polyasm::ByteOrder, ty: ValueType) -> Module {
    let mut module = Module::new(1);
    module.push_function(explicit_function(
        "atomic_store",
        vec![ty, ty],
        Some(ty),
        vec![ty, ty, ty],
        vec![
            Instruction::atomic_store(order, ty, 0, 1, 0),
            Instruction::load(order, ty, 2, 0, 0),
            Instruction::return_(ty, 2),
        ],
    ));
    module
}

fn wide_condition_module(condition: ValueType) -> Module {
    let mut module = Module::new(1);
    module.push_function(explicit_function(
        "wide_condition",
        vec![condition],
        Some(ValueType::I64),
        vec![condition, ValueType::I64, ValueType::I64, ValueType::I64],
        vec![
            Instruction::constant(ValueType::I64, 1, 20),
            Instruction::constant(ValueType::I64, 2, 42),
            Instruction::new(Opcode::Select, ValueType::I64, 3, 0, 2, 1),
            Instruction::branch_if(0, 5),
            Instruction::return_(ValueType::I64, 3),
            Instruction::return_(ValueType::I64, 3),
        ],
    ));
    module
}
