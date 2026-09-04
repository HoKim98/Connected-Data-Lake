use polyasm::{
    AlwaysScope, AlwaysScopeKind, ByteOrder, DebugLocation, DebugProjection,
    DebugRange, DebugScope, DebugVariable, ErrorKind, Function, Hint, HintKind,
    Instruction, Module, Opcode, Source, SourceLanguage, Syscall, ValueType,
    decode, disassemble, encode, verify,
};
use polyasm_format::CONTAINER_HEADER_SIZE;

fn module() -> Module {
    let mut module = Module::new(2);
    let source = module
        .push_source(Source::new(
            SourceLanguage::Rust,
            "sum.rs",
            b"pub fn sum(a: i64, b: i64) -> i64 { a + b }".to_vec(),
        ))
        .expect("a fresh module has room for one source");
    let mut function = Function::new(
        "sum",
        vec![ValueType::I64, ValueType::I64],
        Some(ValueType::I64),
        vec![ValueType::I64, ValueType::I64, ValueType::I64],
        vec![
            Instruction::binary(Opcode::Add, ValueType::I64, 2, 0, 1),
            Instruction::return_(ValueType::I64, 2),
        ],
    );
    function.set_source(Some(source));
    function.push_always_scope(AlwaysScope {
        block: None,
        capabilities: 0x01ff,
        instruction: None,
        kind: AlwaysScopeKind::Function,
    });
    function.push_always_scope(AlwaysScope {
        block: Some(0),
        capabilities: 0x00ff,
        instruction: Some(0),
        kind: AlwaysScopeKind::Statement,
    });
    function.push_always_scope(AlwaysScope {
        block: Some(0),
        capabilities: 0x00ff,
        instruction: Some(1),
        kind: AlwaysScopeKind::StatementRange,
    });
    function.push_hint(Hint {
        end: 1,
        kind: HintKind::Machine,
        start: 0,
        value: 1,
    });
    function.push_location(DebugLocation {
        column: 42,
        line: 1,
        pc: 0,
        source,
    });
    function.push_debug_scope(DebugScope::new(None));
    function.push_debug_scope(DebugScope::new(Some(0)));
    function.push_debug_variable(DebugVariable {
        local: 2,
        name: String::from("value"),
        projections: vec![
            DebugProjection::Deref,
            DebugProjection::Field(1),
            DebugProjection::Index(3),
            DebugProjection::ConstantIndex {
                from_end: true,
                min_length: 8,
                offset: 2,
            },
            DebugProjection::Subslice {
                from: 1,
                from_end: false,
                to: 2,
            },
            DebugProjection::Downcast(4),
            DebugProjection::OpaqueCast,
            DebugProjection::UnwrapUnsafeBinder,
        ],
        ranges: vec![
            DebugRange { end: 1, start: 0 },
            DebugRange { end: 2, start: 1 },
        ],
        register: Some(2),
        scope: 0,
    });
    function.push_debug_variable(DebugVariable {
        local: 0,
        name: String::from("value"),
        projections: vec![],
        ranges: vec![DebugRange { end: 2, start: 1 }],
        register: Some(0),
        scope: 1,
    });
    let _index = module.push_function(function);
    module
}

#[test]
fn truncation_and_trailing_bytes_are_rejected() {
    let bytes = encode(&module()).unwrap();
    assert_eq!(
        decode(&bytes[..bytes.len() - 1]).unwrap_err().kind(),
        ErrorKind::UnexpectedEnd
    );

    let mut bytes = bytes;
    bytes.push(0);
    assert_eq!(decode(&bytes).unwrap_err().kind(), ErrorKind::TrailingData);
}

#[test]
fn always_scope_metadata_roundtrip_is_deterministic() {
    let module = module();
    let decoded = decode(&encode(&module).unwrap()).unwrap();
    assert_eq!(
        decoded.functions()[0].always_scopes(),
        module.functions()[0].always_scopes()
    );
    assert_eq!(encode(&decoded).unwrap(), encode(&module).unwrap());
    assert_eq!(
        decoded.functions()[0].always_scopes()[2].range(),
        Some(0..1)
    );
}

#[test]
fn rejects_an_invalid_magic() {
    let mut bytes = encode(&module()).unwrap();
    bytes[..4].copy_from_slice(b"NOPE");
    assert_eq!(decode(&bytes).unwrap_err().kind(), ErrorKind::InvalidMagic);
}

#[test]
fn module_roundtrip_is_deterministic() {
    let module = module();
    let first = encode(&module).unwrap();
    assert_eq!(&first[..4], b"POLY");
    let decoded = decode(&first).unwrap();
    let second = encode(&decoded).unwrap();
    assert_eq!(module, decoded);
    assert_eq!(first, second);
}

#[test]
fn typed_debug_shadowing_and_places_roundtrip() {
    let module = module();
    let decoded = decode(&encode(&module).unwrap()).unwrap();
    let function = &decoded.functions()[0];
    assert_eq!(
        function.debug_scopes(),
        module.functions()[0].debug_scopes()
    );
    assert_eq!(
        function.debug_variables(),
        module.functions()[0].debug_variables()
    );
    assert_eq!(function.debug_variables()[0].name, "value");
    assert_eq!(function.debug_variables()[1].name, "value");
    assert_ne!(
        function.debug_variables()[0].scope,
        function.debug_variables()[1].scope
    );
}

#[test]
fn explicit_byte_order_roundtrips() {
    let mut module = Module::new(1);
    let _index = module.push_function(Function::new(
        "ordered_memory",
        vec![ValueType::U32, ValueType::U32],
        Some(ValueType::U32),
        vec![ValueType::U32, ValueType::U32, ValueType::U32],
        vec![
            Instruction::store(ByteOrder::Little, ValueType::U32, 0, 1, 0),
            Instruction::load(ByteOrder::Big, ValueType::U32, 2, 0, 4),
            Instruction {
                opcode: Opcode::AtomicXorLittle,
                ty: ValueType::U32,
                dst: 2,
                src0: 0,
                src1: 1,
                immediate: 8,
            },
            Instruction {
                opcode: Opcode::AtomicExchangeBig,
                ty: ValueType::U32,
                dst: 2,
                src0: 0,
                src1: 1,
                immediate: 12,
            },
            Instruction::atomic_load(
                ByteOrder::Little,
                ValueType::U32,
                2,
                0,
                16,
            ),
            Instruction::atomic_store(
                ByteOrder::Little,
                ValueType::U32,
                0,
                1,
                20,
            ),
            Instruction::atomic_load(ByteOrder::Big, ValueType::U32, 2, 0, 24),
            Instruction::atomic_store(ByteOrder::Big, ValueType::U32, 0, 1, 28),
            Instruction::return_(ValueType::U32, 2),
        ],
    ));

    let decoded = decode(&encode(&module).unwrap()).unwrap();
    let code = decoded.functions()[0].code();
    assert_eq!(code[0].opcode, Opcode::StoreLittle);
    assert_eq!(code[0].opcode.byte_order(), Some(ByteOrder::Little));
    let load = code[1];
    assert_eq!(load.opcode, Opcode::LoadBig);
    assert_eq!(load.opcode.byte_order(), Some(ByteOrder::Big));
    assert_eq!(code[2].opcode.byte_order(), Some(ByteOrder::Little),);
    assert_eq!(code[3].opcode.byte_order(), Some(ByteOrder::Big));
    assert_eq!(code[4].opcode, Opcode::AtomicLoadLittle);
    assert_eq!(code[4].opcode.byte_order(), Some(ByteOrder::Little));
    assert_eq!(code[5].opcode, Opcode::AtomicStoreLittle);
    assert_eq!(code[5].opcode.byte_order(), Some(ByteOrder::Little));
    assert_eq!(code[6].opcode, Opcode::AtomicLoadBig);
    assert_eq!(code[6].opcode.byte_order(), Some(ByteOrder::Big));
    assert_eq!(code[7].opcode, Opcode::AtomicStoreBig);
    assert_eq!(code[7].opcode.byte_order(), Some(ByteOrder::Big));

    let text = disassemble(&decoded);
    for opcode in [
        "StoreLittle",
        "LoadBig",
        "AtomicXorLittle",
        "AtomicExchangeBig",
        "AtomicLoadLittle",
        "AtomicStoreLittle",
        "AtomicLoadBig",
        "AtomicStoreBig",
    ] {
        assert!(text.contains(opcode), "missing {opcode} in {text}");
    }
}

#[test]
fn typed_reinterpret_roundtrips_and_rejects_invalid_pairs() {
    let mut module = Module::new(1);
    let _index = module.push_function(Function::new(
        "reinterpret",
        vec![ValueType::F32, ValueType::U64],
        Some(ValueType::F64),
        vec![
            ValueType::F32,
            ValueType::U64,
            ValueType::U32,
            ValueType::F64,
        ],
        vec![
            Instruction::reinterpret(ByteOrder::Little, ValueType::U32, 2, 0),
            Instruction::reinterpret(ByteOrder::Big, ValueType::F64, 3, 1),
            Instruction::return_(ValueType::F64, 3),
        ],
    ));

    let bytes = encode(&module).unwrap();
    let decoded = decode(&bytes).unwrap();
    assert_eq!(decoded, module);
    assert!(disassemble(&decoded).contains("ReinterpretBig"));

    module.functions_mut()[0].code_mut()[0].ty = ValueType::U64;
    assert_eq!(verify(&module).unwrap_err().kind(), ErrorKind::InvalidType);
    module.functions_mut()[0].code_mut()[0].ty = ValueType::I32;
    assert_eq!(verify(&module).unwrap_err().kind(), ErrorKind::InvalidType);
}

#[test]
fn bytecode_container_is_wasm_little_endian() {
    let mut module = Module::new(1);
    let _index = module.push_function(Function::new(
        "bits",
        vec![],
        Some(ValueType::U64),
        vec![ValueType::U64],
        vec![
            Instruction::constant(ValueType::U64, 0, 0x0102_0304_0506_0708),
            Instruction::return_(ValueType::U64, 0),
        ],
    ));

    let bytes = encode(&module).unwrap();
    assert_eq!(&bytes[..4], b"POLY");
    let instruction = CONTAINER_HEADER_SIZE + 36 + "bits".len() + 1;
    assert_eq!(
        &bytes[instruction + 8..instruction + 16],
        &0x0102_0304_0506_0708_i64.to_le_bytes(),
    );
}

#[test]
fn a_container_that_is_not_a_poly_is_rejected() {
    let mut bytes = encode(&module()).unwrap();
    bytes[0] ^= 0x80;
    assert_eq!(decode(&bytes).unwrap_err().kind(), ErrorKind::InvalidMagic);
}

#[test]
fn verifier_rejects_out_of_range_branch() {
    let mut module = module();
    module.functions_mut()[0].code_mut()[0] = Instruction::branch(100);
    assert_eq!(
        verify(&module).unwrap_err().kind(),
        ErrorKind::InvalidBranch
    );
}

#[test]
fn verifier_rejects_noncanonical_unused_operands() {
    let mut module = module();
    module.functions_mut()[0].code_mut()[0].immediate = 1;
    assert_eq!(
        verify(&module).unwrap_err().kind(),
        ErrorKind::InvalidInstruction
    );
}

#[test]
fn verifier_rejects_a_duplicate_always_statement() {
    let mut module = module();
    let duplicate = module.functions()[0].always_scopes()[1];
    module.functions_mut()[0].push_always_scope(duplicate);
    assert_eq!(verify(&module).unwrap_err().kind(), ErrorKind::InvalidProof);
}

#[test]
fn verifier_rejects_an_out_of_range_always_statement() {
    let mut module = module();
    module.functions_mut()[0].always_scopes_mut()[1] = AlwaysScope {
        block: Some(1),
        capabilities: 0,
        instruction: Some(0),
        kind: AlwaysScopeKind::Statement,
    };
    assert_eq!(verify(&module).unwrap_err().kind(), ErrorKind::InvalidProof);
}

#[test]
fn verifier_rejects_an_out_of_range_statement_proof() {
    let mut module = module();
    module.functions_mut()[0].always_scopes_mut()[2] = AlwaysScope {
        block: Some(0),
        capabilities: 1,
        instruction: Some(3),
        kind: AlwaysScopeKind::StatementRange,
    };
    assert_eq!(verify(&module).unwrap_err().kind(), ErrorKind::InvalidProof);
}

#[test]
fn verifier_rejects_a_reversed_statement_proof() {
    let mut module = module();
    module.functions_mut()[0].always_scopes_mut()[2] = AlwaysScope {
        block: Some(1),
        capabilities: 1,
        instruction: Some(0),
        kind: AlwaysScopeKind::StatementRange,
    };
    assert_eq!(verify(&module).unwrap_err().kind(), ErrorKind::InvalidProof);
}

#[test]
fn verifier_rejects_a_duplicate_statement_proof() {
    let mut module = module();
    let duplicate = module.functions()[0].always_scopes()[2];
    module.functions_mut()[0].push_always_scope(duplicate);
    assert_eq!(verify(&module).unwrap_err().kind(), ErrorKind::InvalidProof);
}

#[test]
fn verifier_rejects_an_empty_statement_proof() {
    let mut module = module();
    module.functions_mut()[0].push_always_scope(AlwaysScope {
        block: Some(0),
        capabilities: 1,
        instruction: Some(0),
        kind: AlwaysScopeKind::StatementRange,
    });
    assert_eq!(verify(&module).unwrap_err().kind(), ErrorKind::InvalidProof);
}

#[test]
fn verifier_rejects_an_unknown_always_capability() {
    let mut module = module();
    module.functions_mut()[0].always_scopes_mut()[1] = AlwaysScope {
        block: Some(0),
        capabilities: ::polyasm::ALWAYS_CAPABILITY_MASK + 1,
        instruction: Some(0),
        kind: AlwaysScopeKind::Statement,
    };
    assert_eq!(verify(&module).unwrap_err().kind(), ErrorKind::InvalidProof);
}

#[test]
fn verifier_rejects_an_unordered_always_root() {
    let mut module = module();
    module.functions_mut()[0].always_scopes_mut().swap(0, 1);
    assert_eq!(verify(&module).unwrap_err().kind(), ErrorKind::InvalidProof);
}

#[test]
fn verifier_rejects_a_second_debug_root() {
    let mut module = module();
    module.functions_mut()[0].push_debug_scope(DebugScope::new(None));
    assert_eq!(
        verify(&module).unwrap_err().kind(),
        ErrorKind::InvalidDebugInfo
    );
}

#[test]
fn verifier_rejects_empty_and_unsorted_debug_ranges() {
    let mut empty_module = module();
    empty_module.functions_mut()[0].push_debug_variable(DebugVariable {
        local: 0,
        name: String::from("empty"),
        projections: vec![],
        ranges: vec![],
        register: None,
        scope: 0,
    });
    assert_eq!(
        verify(&empty_module).unwrap_err().kind(),
        ErrorKind::InvalidDebugInfo
    );

    let mut module = module();
    module.functions_mut()[0].push_debug_variable(DebugVariable {
        local: 0,
        name: String::from("overlap"),
        projections: vec![],
        ranges: vec![
            DebugRange { end: 2, start: 1 },
            DebugRange { end: 1, start: 0 },
        ],
        register: None,
        scope: 0,
    });
    assert_eq!(
        verify(&module).unwrap_err().kind(),
        ErrorKind::InvalidDebugInfo
    );
}

#[test]
fn verifier_rejects_out_of_range_debug_references() {
    let mut module = module();
    module.functions_mut()[0].push_debug_variable(DebugVariable {
        local: 0,
        name: String::from("register"),
        projections: vec![],
        ranges: vec![DebugRange { end: 1, start: 0 }],
        register: Some(10),
        scope: 0,
    });
    assert_eq!(
        verify(&module).unwrap_err().kind(),
        ErrorKind::InvalidDebugInfo
    );
}

/// The encoder owns what a wire field can spell, and the verifier does not
/// repeat it.
///
/// A source path is preceded by a `u16` length, so one byte past what that
/// field spells is unencodable and the encoder answers so. The verifier says
/// nothing about it: a count weighed against a ceiling is a policy, and a
/// plugin owns every policy that refuses a module. The length here is taken
/// from the field's own type, so the two move together by construction.
#[test]
fn only_the_encoder_answers_what_a_length_field_can_spell() {
    let mut module = module();
    let _index = module.push_source(Source::new(
        SourceLanguage::Rust,
        "x".repeat(usize::from(u16::MAX) + 1),
        Vec::new(),
    ));
    assert_eq!(verify(&module), Ok(()));
    assert_eq!(
        encode(&module).unwrap_err().kind(),
        ErrorKind::LimitExceeded
    );
}

#[test]
fn syscall_abi_is_exactly_typed() {
    let mut module = Module::new(1);
    let _index = module.push_function(Function::new(
        "read",
        vec![ValueType::U64; 4],
        Some(ValueType::U64),
        vec![ValueType::U64; 5],
        vec![
            Instruction::syscall(4, 0, Syscall::EdmaRead),
            Instruction::return_(ValueType::U64, 4),
        ],
    ));
    assert_eq!(verify(&module), Ok(()));

    module.functions_mut()[0].code_mut()[0].src1 = 3;
    assert_eq!(verify(&module).unwrap_err().kind(), ErrorKind::InvalidType);
}
