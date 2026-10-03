//! Aggregate results retain their portable ABI without becoming scalar calls.

use polyasm::{
    Definition, ErrorKind, Function, Instruction, Module, Opcode, Register,
    ValueType,
    abi::{AggregateReturn, aggregate_return},
    decode, encode,
    executable::{
        self, AbiParam, CallingConvention, DefinedFunction, Extension, Image,
        InstructionRecord, InstructionStream, Linkage, Purpose, ScalarType,
    },
    verify,
};

struct Signature {
    params: Vec<AbiParam>,
    returns: Vec<AbiParam>,
}

fn destination(ty: ScalarType) -> AbiParam {
    AbiParam {
        extension: Extension::None,
        purpose: Purpose::StructReturn,
        struct_size: None,
        ty,
    }
}

fn portable(signature: Signature) -> executable::Function {
    executable::Function::defined(DefinedFunction {
        alignment: 1,
        call_conv: CallingConvention::SystemV,
        linkage: Linkage::Export,
        name: "aggregate".into(),
        params: signature.params,
        relocations: vec![],
        returns: signature.returns,
        stream: InstructionStream::try_encoded(&[InstructionRecord {
            advance: 1,
            opcode: executable::Opcode::Ret,
            operand_offset: 1,
            operands: vec![],
        }])
        .unwrap(),
    })
}

fn module(function: executable::Function) -> Module {
    let mut image = Image::empty(Some(0));
    image.push_function(function);
    Module {
        entry: Some(0),
        functions: vec![Function::defined(Definition {
            code: vec![Instruction {
                opcode: Opcode::PortableFallback,
                ty: ValueType::I32,
                dst: None,
                src0: None,
                src1: None,
                immediate: 0,
            }],
            name: "aggregate".into(),
            params: vec![],
            registers: vec![],
            result: None,
        })],
        memory_bytes: 64,
        sections: vec![executable::encode(&image).unwrap()],
        sources: vec![],
    }
}

#[test]
fn opaque_aggregate_entries_preserve_the_exact_address_width() {
    for (address, pointer_type) in [
        (ScalarType::I32, ValueType::U32),
        (ScalarType::I64, ValueType::U64),
    ] {
        let portable = portable(Signature {
            params: vec![
                destination(address),
                AbiParam::normal(ScalarType::F32),
            ],
            returns: vec![],
        });
        assert_eq!(
            aggregate_return(&portable).unwrap(),
            Some(AggregateReturn {
                parameter_index: 0,
                pointer_type,
            }),
        );
        let module = module(portable);
        let bytes = encode(&module).unwrap();
        let decoded = decode(&bytes).unwrap();
        assert_eq!(decoded, module);
        assert_eq!(encode(&decoded).unwrap(), bytes);
        let image = executable::decode(&decoded.sections[0]).unwrap();
        assert_eq!(image.functions()[0].params()[0].ty, address);
        assert_eq!(image.functions()[0].returns(), &[]);
    }
}

#[test]
fn aggregate_destination_is_one_unextended_pointer() {
    for ty in [
        ScalarType::I8,
        ScalarType::I16,
        ScalarType::I128,
        ScalarType::F32,
        ScalarType::F64,
    ] {
        let function = portable(Signature {
            params: vec![destination(ty)],
            returns: vec![],
        });
        assert_eq!(
            aggregate_return(&function).unwrap_err().kind(),
            ErrorKind::InvalidType,
        );
        assert_eq!(
            verify(&module(function)).unwrap_err().kind(),
            ErrorKind::InvalidType,
        );
    }
    for malformed in [
        AbiParam {
            extension: Extension::Signed,
            ..destination(ScalarType::I32)
        },
        AbiParam {
            extension: Extension::Unsigned,
            ..destination(ScalarType::I64)
        },
        AbiParam {
            struct_size: Some(16),
            ..destination(ScalarType::I32)
        },
    ] {
        let function = portable(Signature {
            params: vec![malformed],
            returns: vec![],
        });
        assert_eq!(
            aggregate_return(&function).unwrap_err().kind(),
            ErrorKind::InvalidType,
        );
    }
}

#[test]
fn aggregate_abi_refuses_ambiguous_argument_and_return_roles() {
    for signature in [
        Signature {
            params: vec![
                AbiParam::normal(ScalarType::F32),
                destination(ScalarType::I32),
            ],
            returns: vec![],
        },
        Signature {
            params: vec![
                destination(ScalarType::I32),
                destination(ScalarType::I32),
            ],
            returns: vec![],
        },
        Signature {
            params: vec![],
            returns: vec![destination(ScalarType::I32)],
        },
        Signature {
            params: vec![destination(ScalarType::I32)],
            returns: vec![AbiParam::normal(ScalarType::I32)],
        },
        Signature {
            params: vec![
                destination(ScalarType::I32),
                AbiParam {
                    purpose: Purpose::VmContext,
                    ..AbiParam::normal(ScalarType::I32)
                },
            ],
            returns: vec![],
        },
        Signature {
            params: vec![
                destination(ScalarType::I32),
                AbiParam {
                    purpose: Purpose::StructArgument,
                    struct_size: Some(8),
                    ..AbiParam::normal(ScalarType::I32)
                },
            ],
            returns: vec![],
        },
    ] {
        let function = portable(signature);
        assert_eq!(
            aggregate_return(&function).unwrap_err().kind(),
            ErrorKind::InvalidType,
        );
        assert_eq!(
            verify(&module(function)).unwrap_err().kind(),
            ErrorKind::InvalidType,
        );
    }
}

#[test]
fn scalar_purpose_does_not_invent_an_aggregate_result() {
    let function = portable(Signature {
        params: vec![AbiParam::normal(ScalarType::I32)],
        returns: vec![],
    });
    assert_eq!(aggregate_return(&function).unwrap(), None);
    assert_eq!(
        verify(&module(function)).unwrap_err().kind(),
        ErrorKind::InvalidType,
    );
}

#[test]
fn scalar_domain_parameters_cannot_disguise_aggregate_storage() {
    for ty in [
        ValueType::I32,
        ValueType::U32,
        ValueType::U64,
        ValueType::F32,
    ] {
        let mut module = module(portable(Signature {
            params: vec![destination(ScalarType::I32)],
            returns: vec![],
        }));
        module.functions[0] = Function::defined(Definition {
            code: module.functions[0].code().to_vec(),
            name: "aggregate".into(),
            params: vec![ty],
            registers: vec![ty],
            result: None,
        });
        assert_eq!(verify(&module).unwrap_err().kind(), ErrorKind::InvalidType,);
    }
}

#[test]
fn a_domain_caller_cannot_omit_the_hidden_result_pointer() {
    let mut module = module(portable(Signature {
        params: vec![destination(ScalarType::I32)],
        returns: vec![],
    }));
    // This is a valid scalar-domain call to an empty signature. Accepting it
    // would leave the portable callee's destination register uninitialized.
    module.functions.push(Function::defined(Definition {
        code: vec![
            Instruction {
                opcode: Opcode::Call,
                ty: ValueType::I32,
                dst: None,
                src0: None,
                src1: None,
                immediate: 0,
            },
            Instruction {
                opcode: Opcode::Return,
                ty: ValueType::I32,
                dst: None,
                src0: None,
                src1: None,
                immediate: 0,
            },
        ],
        name: "caller".into(),
        params: vec![],
        registers: vec![],
        result: None,
    }));
    let mut image = executable::decode(&module.sections[0]).unwrap();
    image.push_function(executable::Function::defined(DefinedFunction {
        alignment: 1,
        call_conv: CallingConvention::SystemV,
        linkage: Linkage::Hidden,
        name: "caller".into(),
        params: vec![],
        relocations: vec![],
        returns: vec![],
        stream: InstructionStream::try_encoded(&[InstructionRecord {
            advance: 1,
            opcode: executable::Opcode::Ret,
            operand_offset: 1,
            operands: vec![],
        }])
        .unwrap(),
    }));
    module.sections[0] = executable::encode(&image).unwrap();
    assert_eq!(verify(&module).unwrap_err().kind(), ErrorKind::InvalidCall,);
}

#[test]
fn aggregate_entry_requires_a_canonical_portable_transfer() {
    let mut module = module(portable(Signature {
        params: vec![destination(ScalarType::I32)],
        returns: vec![],
    }));
    module.functions[0].code_mut()[0].opcode = Opcode::Return;
    assert_eq!(verify(&module).unwrap_err().kind(), ErrorKind::InvalidType,);
    module.functions[0].code_mut()[0].opcode = Opcode::PortableFallback;
    module.functions[0].code_mut()[0].immediate = 1;
    assert_eq!(verify(&module).unwrap_err().kind(), ErrorKind::InvalidCall,);
    module.functions[0].code_mut()[0].immediate = 0;
    module.functions[0].code_mut()[0].src0 = Register::named(0);
    assert!(verify(&module).is_err());
}

/// Reads the real `polyverse-palette-example` built with Cranelift, retaining
/// its named Rust `Color` return and its `Always` proof function.
#[test]
#[ignore = "POLYASM_AGGREGATE_ARTIFACT must name the built palette .poly"]
fn rust_color_artifact_preserves_its_aggregate_boundary() {
    let path = std::env::var_os("POLYASM_AGGREGATE_ARTIFACT")
        .expect("name the actual Cranelift palette artifact");
    let bytes = std::fs::read(path).expect("read the compiled palette");
    let module = decode(&bytes).expect("decode the actual Rust artifact");
    let section = module
        .sections
        .iter()
        .find(|section| {
            section.standardized_kind()
                == polyasm::SectionKind::PolytimeExecutable
        })
        .expect("the compiler preserves its executable");
    let image = executable::decode(section).unwrap();
    let entry = usize::try_from(image.entry().unwrap()).unwrap();
    let function = &image.functions()[entry];
    assert!(function.name().contains("polyasm_entry"));
    assert_eq!(
        aggregate_return(function).unwrap(),
        Some(AggregateReturn {
            parameter_index: 0,
            pointer_type: ValueType::U32,
        }),
    );
    assert_eq!(
        function.params(),
        &[
            destination(ScalarType::I32),
            AbiParam::normal(ScalarType::F32),
        ],
    );
    assert!(function.returns().is_empty());
    assert!(
        image
            .functions()
            .iter()
            .any(|function| function.name().contains("prove_color"))
    );
    // The scalar domain cannot express caller-owned aggregate storage.
    // It must transfer to the portable function, keeping that ABI intact.
    assert!(module.functions[entry].params().is_empty());
    assert_eq!(
        module.functions[entry].code()[0].opcode,
        Opcode::PortableFallback,
    );
    let encoded = encode(&module).unwrap();
    assert_eq!(encoded, bytes);
    assert_eq!(decode(&encoded).unwrap(), module);
}
