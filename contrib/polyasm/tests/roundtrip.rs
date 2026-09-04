use polyasm::{
    AlwaysScope, AlwaysScopeKind, ByteOrder, DebugLocation, DebugProjection,
    DebugRange, DebugScope, DebugVariable, Definition, ErrorKind, Function,
    Hint, HintKind, Instruction, Module, Opcode, Register, Source,
    SourceLanguage, Syscall, ValueType, decode, disassemble, encode, verify,
};
use polyasm_format::CONTAINER_HEADER_SIZE;

/// Names one register operand, refusing the number that names none.
///
/// Every operand in this file goes through here, so a test that meant to name
/// a register cannot quietly be testing the empty slot instead, and no bare
/// number is written where an operand belongs.
fn named(number: u16) -> Option<Register> {
    let register = Register::named(number);
    assert!(register.is_some(), "{number} names no register");
    register
}

fn module() -> Module {
    let mut module = Module {
        entry: Some(0),
        functions: Vec::new(),
        memory_bytes: 2,
        sections: Vec::new(),
        sources: Vec::new(),
    };
    let source = module
        .push_source(Source {
            contents: b"pub fn sum(a: i64, b: i64) -> i64 { a + b }".to_vec(),
            language: SourceLanguage::Rust,
            path: String::from("sum.rs"),
        })
        .expect("a fresh module has room for one source");
    let mut function = Function::defined(Definition {
        code: vec![
            Instruction {
                opcode: Opcode::Add,
                ty: ValueType::I64,
                dst: named(2),
                src0: named(0),
                src1: named(1),
                immediate: 0,
            },
            Instruction {
                opcode: Opcode::Return,
                ty: ValueType::I64,
                dst: None,
                src0: named(2),
                src1: None,
                immediate: 0,
            },
        ],
        name: "sum".to_owned(),
        params: vec![ValueType::I64, ValueType::I64],
        registers: vec![ValueType::I64, ValueType::I64, ValueType::I64],
        result: Some(ValueType::I64),
    });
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
    function.push_debug_scope(DebugScope { parent: None });
    function.push_debug_scope(DebugScope { parent: Some(0) });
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
        register: named(2),
        scope: 0,
    });
    function.push_debug_variable(DebugVariable {
        local: 0,
        name: String::from("value"),
        projections: vec![],
        ranges: vec![DebugRange { end: 2, start: 1 }],
        register: named(0),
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
        decoded.functions[0].always_scopes(),
        module.functions[0].always_scopes()
    );
    assert_eq!(encode(&decoded).unwrap(), encode(&module).unwrap());
    assert_eq!(decoded.functions[0].always_scopes()[2].range(), Some(0..1));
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
    let function = &decoded.functions[0];
    assert_eq!(function.debug_scopes(), module.functions[0].debug_scopes());
    assert_eq!(
        function.debug_variables(),
        module.functions[0].debug_variables()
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
    let mut module = Module {
        entry: Some(0),
        functions: Vec::new(),
        memory_bytes: 1,
        sections: Vec::new(),
        sources: Vec::new(),
    };
    let _index = module.push_function(Function::defined(Definition {
        code: vec![
            Instruction {
                opcode: Opcode::StoreLittle,
                ty: ValueType::U32,
                dst: None,
                src0: named(0),
                src1: named(1),
                immediate: 0,
            },
            Instruction {
                opcode: Opcode::LoadBig,
                ty: ValueType::U32,
                dst: named(2),
                src0: named(0),
                src1: None,
                immediate: 4,
            },
            Instruction {
                opcode: Opcode::AtomicXorLittle,
                ty: ValueType::U32,
                dst: named(2),
                src0: named(0),
                src1: named(1),
                immediate: 8,
            },
            Instruction {
                opcode: Opcode::AtomicExchangeBig,
                ty: ValueType::U32,
                dst: named(2),
                src0: named(0),
                src1: named(1),
                immediate: 12,
            },
            Instruction {
                opcode: Opcode::AtomicLoadLittle,
                ty: ValueType::U32,
                dst: named(2),
                src0: named(0),
                src1: None,
                immediate: 16,
            },
            Instruction {
                opcode: Opcode::AtomicStoreLittle,
                ty: ValueType::U32,
                dst: None,
                src0: named(0),
                src1: named(1),
                immediate: 20,
            },
            Instruction {
                opcode: Opcode::AtomicLoadBig,
                ty: ValueType::U32,
                dst: named(2),
                src0: named(0),
                src1: None,
                immediate: 24,
            },
            Instruction {
                opcode: Opcode::AtomicStoreBig,
                ty: ValueType::U32,
                dst: None,
                src0: named(0),
                src1: named(1),
                immediate: 28,
            },
            Instruction {
                opcode: Opcode::Return,
                ty: ValueType::U32,
                dst: None,
                src0: named(2),
                src1: None,
                immediate: 0,
            },
        ],
        name: "ordered_memory".to_owned(),
        params: vec![ValueType::U32, ValueType::U32],
        registers: vec![ValueType::U32, ValueType::U32, ValueType::U32],
        result: Some(ValueType::U32),
    }));

    let decoded = decode(&encode(&module).unwrap()).unwrap();
    let code = decoded.functions[0].code();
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
    let mut module = Module {
        entry: Some(0),
        functions: Vec::new(),
        memory_bytes: 1,
        sections: Vec::new(),
        sources: Vec::new(),
    };
    let _index = module.push_function(Function::defined(Definition {
        code: vec![
            Instruction {
                opcode: Opcode::ReinterpretLittle,
                ty: ValueType::U32,
                dst: named(2),
                src0: named(0),
                src1: None,
                immediate: 0,
            },
            Instruction {
                opcode: Opcode::ReinterpretBig,
                ty: ValueType::F64,
                dst: named(3),
                src0: named(1),
                src1: None,
                immediate: 0,
            },
            Instruction {
                opcode: Opcode::Return,
                ty: ValueType::F64,
                dst: None,
                src0: named(3),
                src1: None,
                immediate: 0,
            },
        ],
        name: "reinterpret".to_owned(),
        params: vec![ValueType::F32, ValueType::U64],
        registers: vec![
            ValueType::F32,
            ValueType::U64,
            ValueType::U32,
            ValueType::F64,
        ],
        result: Some(ValueType::F64),
    }));

    let bytes = encode(&module).unwrap();
    let decoded = decode(&bytes).unwrap();
    assert_eq!(decoded, module);
    assert!(disassemble(&decoded).contains("ReinterpretBig"));

    module.functions[0].code_mut()[0].ty = ValueType::U64;
    assert_eq!(verify(&module).unwrap_err().kind(), ErrorKind::InvalidType);
    module.functions[0].code_mut()[0].ty = ValueType::I32;
    assert_eq!(verify(&module).unwrap_err().kind(), ErrorKind::InvalidType);
}

#[test]
fn bytecode_container_is_wasm_little_endian() {
    let mut module = Module {
        entry: Some(0),
        functions: Vec::new(),
        memory_bytes: 1,
        sections: Vec::new(),
        sources: Vec::new(),
    };
    let _index = module.push_function(Function::defined(Definition {
        code: vec![
            Instruction {
                opcode: Opcode::Const,
                ty: ValueType::U64,
                dst: named(0),
                src0: None,
                src1: None,
                immediate: 0x0102_0304_0506_0708,
            },
            Instruction {
                opcode: Opcode::Return,
                ty: ValueType::U64,
                dst: None,
                src0: named(0),
                src1: None,
                immediate: 0,
            },
        ],
        name: "bits".to_owned(),
        params: vec![],
        registers: vec![ValueType::U64],
        result: Some(ValueType::U64),
    }));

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
    module.functions[0].code_mut()[0] = Instruction {
        opcode: Opcode::Branch,
        ty: ValueType::I32,
        dst: None,
        src0: None,
        src1: None,
        immediate: 100,
    };
    assert_eq!(
        verify(&module).unwrap_err().kind(),
        ErrorKind::InvalidBranch
    );
}

#[test]
fn verifier_rejects_noncanonical_unused_operands() {
    let mut module = module();
    module.functions[0].code_mut()[0].immediate = 1;
    assert_eq!(
        verify(&module).unwrap_err().kind(),
        ErrorKind::InvalidInstruction
    );
}

#[test]
fn verifier_rejects_a_duplicate_always_statement() {
    let mut module = module();
    let duplicate = module.functions[0].always_scopes()[1];
    module.functions[0].push_always_scope(duplicate);
    assert_eq!(verify(&module).unwrap_err().kind(), ErrorKind::InvalidProof);
}

#[test]
fn verifier_rejects_an_out_of_range_always_statement() {
    let mut module = module();
    module.functions[0].always_scopes_mut()[1] = AlwaysScope {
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
    module.functions[0].always_scopes_mut()[2] = AlwaysScope {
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
    module.functions[0].always_scopes_mut()[2] = AlwaysScope {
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
    let duplicate = module.functions[0].always_scopes()[2];
    module.functions[0].push_always_scope(duplicate);
    assert_eq!(verify(&module).unwrap_err().kind(), ErrorKind::InvalidProof);
}

#[test]
fn verifier_rejects_an_empty_statement_proof() {
    let mut module = module();
    module.functions[0].push_always_scope(AlwaysScope {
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
    module.functions[0].always_scopes_mut()[1] = AlwaysScope {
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
    module.functions[0].always_scopes_mut().swap(0, 1);
    assert_eq!(verify(&module).unwrap_err().kind(), ErrorKind::InvalidProof);
}

#[test]
fn verifier_rejects_a_second_debug_root() {
    let mut module = module();
    module.functions[0].push_debug_scope(DebugScope { parent: None });
    assert_eq!(
        verify(&module).unwrap_err().kind(),
        ErrorKind::InvalidDebugInfo
    );
}

#[test]
fn verifier_rejects_empty_and_unsorted_debug_ranges() {
    let mut empty_module = module();
    empty_module.functions[0].push_debug_variable(DebugVariable {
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
    module.functions[0].push_debug_variable(DebugVariable {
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
    module.functions[0].push_debug_variable(DebugVariable {
        local: 0,
        name: String::from("register"),
        projections: vec![],
        ranges: vec![DebugRange { end: 1, start: 0 }],
        register: named(10),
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
    let _index = module.push_source(Source {
        contents: Vec::new(),
        language: SourceLanguage::Rust,
        path: "x".repeat(usize::from(u16::MAX) + 1),
    });
    assert_eq!(verify(&module), Ok(()));
    assert_eq!(
        encode(&module).unwrap_err().kind(),
        ErrorKind::LimitExceeded
    );
}

/// A syscall's argument count comes from the operation and from nowhere else.
///
/// It used to come from two places at once: the operation's declared
/// parameter list, and a number the instruction carried in its third register
/// slot. The verifier's whole contribution was to notice when the two
/// disagreed — a disagreement that could only exist because the fact was
/// written twice. The slot carries no arity now, and this holds both halves
/// of what replaced it.
///
/// The first half is negative and is the one that would otherwise go
/// unwatched: a register in the third slot is refused outright, because the
/// slot has no job for a syscall and a slot with no job that accepts a value
/// is exactly where the arity crept in. The second half is that the
/// operation's own list is what the argument registers are checked against,
/// so a register table too short for it fails on the registers rather than on
/// a count.
#[test]
fn a_syscall_reads_its_arity_from_the_operation_and_not_from_a_slot() {
    let read = Instruction {
        opcode: Opcode::Syscall,
        ty: ValueType::U64,
        dst: named(4),
        src0: named(0),
        src1: None,
        immediate: i64::from(Syscall::EdmaRead.to_number()),
    };
    let return_ = Instruction {
        opcode: Opcode::Return,
        ty: ValueType::U64,
        dst: None,
        src0: named(4),
        src1: None,
        immediate: 0,
    };
    let definition = |registers: usize| Definition {
        code: vec![read, return_],
        name: "read".to_owned(),
        params: vec![ValueType::U64; 4],
        registers: vec![ValueType::U64; registers],
        result: Some(ValueType::U64),
    };

    let mut module = Module {
        entry: Some(0),
        functions: Vec::new(),
        memory_bytes: 1,
        sections: Vec::new(),
        sources: Vec::new(),
    };
    let _index = module.push_function(Function::defined(definition(
        Syscall::EdmaRead.arity() + 1,
    )));
    assert_eq!(
        verify(&module),
        Ok(()),
        "a syscall naming exactly the operation's parameters is refused",
    );

    let mut occupied = module.clone();
    occupied.functions[0].code_mut()[0].src1 = named(1);
    assert_eq!(
        verify(&occupied).unwrap_err().kind(),
        ErrorKind::InvalidInstruction,
        "the third slot accepted a register on an instruction that has no \
         use for one, which is where an arity used to live",
    );

    let mut short = Module {
        entry: Some(0),
        functions: Vec::new(),
        memory_bytes: 1,
        sections: Vec::new(),
        sources: Vec::new(),
    };
    let _index = short.push_function(Function::defined(definition(
        Syscall::EdmaRead.arity(),
    )));
    assert_eq!(
        short.functions[0].registers().len(),
        Syscall::EdmaRead.arity(),
        "the short module does not have one register too few",
    );
    assert_eq!(
        verify(&short).unwrap_err().kind(),
        ErrorKind::InvalidRegister,
        "the argument run was not weighed against the operation's own \
         parameter list",
    );
}
