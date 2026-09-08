//! Symbolic data ordinals resolve only through authoritative linked placements.

use polyasm_format::{
    bank::IntegerFile,
    operands::{self, OpCode},
    register::{Banked, Register},
};
use polytime_core::machine::{Emitter, Finishing, Labeled, Selecting};
use polytime_machine_ebpf::Insn;
use polytime_machine_ubpf::{
    DataSymbol, DataSymbols, Environment, Selected, UbpfMachine,
};

const fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

struct Installing<'a> {
    program: &'a [OpCode<'a>],
    selected: bool,
}

fn install(
    machine: &mut UbpfMachine<'_, 10, 64, 2>,
    installing: Installing<'_>,
) {
    if installing.selected {
        let mut selected = vec![Selected::default(); installing.program.len()];
        for (opcode, slot) in installing.program.iter().zip(&mut selected) {
            machine
                .select(Selecting {
                    opcode,
                    into: core::slice::from_mut(slot),
                })
                .unwrap();
        }
        let mut bytes = [0; 512];
        let length = machine
            .finish(Finishing {
                emits: &selected,
                into: &mut bytes,
            })
            .unwrap();
        let words: Vec<_> = bytes[..length]
            .chunks_exact(8)
            .map(|word| Insn::from_bytes(word.try_into().unwrap()))
            .collect();
        machine.adopt(0, &words).unwrap();
    } else {
        machine.open(0).unwrap();
        for (index, opcode) in installing.program.iter().enumerate() {
            machine.emit_label(Labeled { step: index as u32 }).unwrap();
            machine.emit(opcode).unwrap();
        }
        machine.close().unwrap();
    }
}

#[test]
fn sparse_symbol_ordinals_offsets_and_all_registers_resolve_in_both_paths() {
    let symbols = [
        DataSymbol {
            target_index: 0xfedc_ba98,
            guest_address: 0x8000_0001,
            byte_length: 31,
        },
        DataSymbol {
            target_index: 7,
            guest_address: u32::MAX - 8,
            byte_length: 8,
        },
    ];
    for selected in [false, true] {
        for into in [
            Register::R0,
            Register::R1,
            Register::R2,
            Register::R3,
            Register::R4,
            Register::R5,
            Register::R6,
            Register::R7,
            Register::R8,
            Register::R9,
        ] {
            for symbol in symbols {
                for target_offset in [0, 1, symbol.byte_length] {
                    let mut memory = [0; 64];
                    let mut machine = UbpfMachine::<10, 64, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    machine
                        .bind_data_symbols(DataSymbols { symbols: &symbols })
                        .unwrap();
                    let program = [
                        OpCode::DataAddress(operands::DataAddress {
                            into: integer(into),
                            target_index: symbol.target_index,
                            target_offset,
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    assert_eq!(machine.instructions().len(), 3);
                    assert_eq!(machine.instructions()[0].opcode, 0x18);
                    assert_eq!(machine.instructions()[1].opcode, 0);
                    let mut expected = [0x1234_5678_9abc_def0; 10];
                    machine.registers().copy_from_slice(&expected);
                    expected[into.number() as usize] =
                        u64::from(symbol.guest_address + target_offset);
                    machine.enter(0).unwrap();
                    assert_eq!(machine.registers(), expected);
                }
            }
        }
    }
}

#[test]
fn missing_symbols_and_out_of_object_offsets_are_refused_before_direct_emission()
 {
    let symbols = [DataSymbol {
        target_index: 37,
        guest_address: 24,
        byte_length: 8,
    }];
    for (target_index, target_offset) in [(24, 0), (37, 9), (37, u32::MAX)] {
        let mut memory = [0; 64];
        let mut machine =
            UbpfMachine::<10, 64, 2>::new(&mut memory, Default::default());
        machine
            .bind_data_symbols(DataSymbols { symbols: &symbols })
            .unwrap();
        let opcode = OpCode::DataAddress(operands::DataAddress {
            into: integer(Register::R0),
            target_index,
            target_offset,
        });
        machine.open(0).unwrap();
        assert!(machine.emit(&opcode).is_err());
        assert!(machine.instructions().is_empty());
        let mut selected = [Selected::default()];
        machine
            .select(Selecting {
                opcode: &opcode,
                into: &mut selected,
            })
            .unwrap();
        assert!(
            machine
                .finish(Finishing {
                    emits: &selected,
                    into: &mut [0; 32]
                })
                .is_err()
        );
    }
    let mut memory = [0; 64];
    let mut machine =
        UbpfMachine::<10, 64, 2>::new(&mut memory, Default::default());
    machine.open(0).unwrap();
    assert!(
        machine
            .emit(&OpCode::DataAddress(operands::DataAddress {
                into: integer(Register::R0),
                target_index: 0,
                target_offset: 0,
            }))
            .is_err()
    );
    assert!(machine.instructions().is_empty());
}

#[test]
fn bindings_are_transactional_and_frozen_until_forget() {
    let symbols = [DataSymbol {
        target_index: 19,
        guest_address: 24,
        byte_length: 8,
    }];
    let duplicates = [symbols[0], symbols[0]];
    let overflowing = [DataSymbol {
        target_index: 19,
        guest_address: u32::MAX,
        byte_length: 1,
    }];
    let replacement = [DataSymbol {
        target_index: 19,
        guest_address: 40,
        byte_length: 8,
    }];
    let mut memory = [0; 64];
    let mut machine =
        UbpfMachine::<10, 64, 2>::new(&mut memory, Default::default());
    machine
        .bind_data_symbols(DataSymbols { symbols: &symbols })
        .unwrap();
    assert!(
        machine
            .bind_data_symbols(DataSymbols {
                symbols: &duplicates
            })
            .is_err()
    );
    assert!(
        machine
            .bind_data_symbols(DataSymbols {
                symbols: &overflowing
            })
            .is_err()
    );
    machine.open(0).unwrap();
    assert!(
        machine
            .bind_data_symbols(DataSymbols {
                symbols: &replacement
            })
            .is_err()
    );
    machine
        .emit(&OpCode::DataAddress(operands::DataAddress {
            into: integer(Register::R0),
            target_index: 19,
            target_offset: 0,
        }))
        .unwrap();
    machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    machine.close().unwrap();
    assert!(
        machine
            .bind_data_symbols(DataSymbols {
                symbols: &replacement
            })
            .is_err()
    );
    assert_eq!(machine.enter(0).unwrap(), 24);
    machine.forget();
    machine
        .bind_data_symbols(DataSymbols {
            symbols: &replacement,
        })
        .unwrap();
    let program = [
        OpCode::DataAddress(operands::DataAddress {
            into: integer(Register::R0),
            target_index: 19,
            target_offset: 0,
        }),
        OpCode::Ret(operands::Ret {}),
    ];
    install(
        &mut machine,
        Installing {
            program: &program,
            selected: false,
        },
    );
    assert_eq!(machine.enter(0).unwrap(), 40);
}

#[test]
fn zero_length_symbols_form_only_their_start() {
    let symbols = [DataSymbol {
        target_index: 5,
        guest_address: 63,
        byte_length: 0,
    }];
    let mut memory = [0; 64];
    let mut machine =
        UbpfMachine::<10, 64, 2>::new(&mut memory, Default::default());
    machine
        .bind_data_symbols(DataSymbols { symbols: &symbols })
        .unwrap();
    machine.open(0).unwrap();
    assert!(
        machine
            .emit(&OpCode::DataAddress(operands::DataAddress {
                into: integer(Register::R0),
                target_index: 5,
                target_offset: 1,
            }))
            .is_err()
    );
    machine
        .emit(&OpCode::DataAddress(operands::DataAddress {
            into: integer(Register::R0),
            target_index: 5,
            target_offset: 0,
        }))
        .unwrap();
    machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    machine.close().unwrap();
    assert_eq!(machine.enter(0).unwrap(), 63);
}

#[test]
fn linked_data_is_loaded_and_mutated_without_confusing_symbol_indices() {
    let symbols = [
        DataSymbol {
            target_index: 117,
            guest_address: 24,
            byte_length: 8,
        },
        DataSymbol {
            target_index: 3,
            guest_address: 40,
            byte_length: 8,
        },
    ];
    for selected in [false, true] {
        let mut memory = [0xa5; 64];
        memory[24..32].copy_from_slice(&7_u64.to_le_bytes());
        let mut expected = memory;
        expected[40..48].copy_from_slice(&7_u64.to_le_bytes());
        let mut machine =
            UbpfMachine::<10, 64, 2>::new(&mut memory, Default::default());
        machine
            .bind_data_symbols(DataSymbols { symbols: &symbols })
            .unwrap();
        let program = [
            OpCode::DataAddress(operands::DataAddress {
                into: integer(Register::R1),
                target_index: 117,
                target_offset: 0,
            }),
            OpCode::XLoad64LeO64(operands::XLoad64LeO64 {
                value: integer(Register::R0),
                base: integer(Register::R1),
                displacement: 0,
            }),
            OpCode::DataAddress(operands::DataAddress {
                into: integer(Register::R1),
                target_index: 3,
                target_offset: 0,
            }),
            OpCode::XStore64LeO64(operands::XStore64LeO64 {
                value: integer(Register::R0),
                base: integer(Register::R1),
                displacement: 0,
            }),
            OpCode::Ret(operands::Ret {}),
        ];
        install(
            &mut machine,
            Installing {
                program: &program,
                selected,
            },
        );
        assert_eq!(machine.enter(0).unwrap(), 7);
        assert_eq!(machine.linear(), expected);
    }
}

#[test]
fn branches_count_both_words_of_a_symbolic_address() {
    let symbols = [DataSymbol {
        target_index: 99,
        guest_address: 24,
        byte_length: 8,
    }];
    for selected in [false, true] {
        let mut memory = [0; 64];
        let mut machine =
            UbpfMachine::<10, 64, 2>::new(&mut memory, Default::default());
        machine
            .bind_data_symbols(DataSymbols { symbols: &symbols })
            .unwrap();
        let program = [
            OpCode::Jump(operands::Jump { target: 2 }),
            OpCode::DataAddress(operands::DataAddress {
                into: integer(Register::R0),
                target_index: 99,
                target_offset: 0,
            }),
            OpCode::DataAddress(operands::DataAddress {
                into: integer(Register::R0),
                target_index: 99,
                target_offset: 8,
            }),
            OpCode::Ret(operands::Ret {}),
        ];
        install(
            &mut machine,
            Installing {
                program: &program,
                selected,
            },
        );
        assert_eq!(machine.enter(0).unwrap(), 32);
        assert_eq!(machine.instructions()[0].offset, 2);
    }
}

/// Uses only the compiler's existing artifact and the production linker.
/// The complete guest is not executed: private frame admission is outside
/// this test. Every absolute code-to-data relocation is materialized through
/// DataAddress and checked against the linker's patched value.
#[test]
#[ignore = "requires POLYTIME_UBPF_DATA_ADDRESS_GUEST and POLYTIME_UBPF_DATA_ADDRESS_EVIDENCE"]
fn existing_llvm_artifact_relocations_agree_with_symbolic_emission() {
    use polyasm_format::{
        SectionKind,
        executable::{self, RelocationKind, RelocationTarget},
    };
    use polytime_core::portable::{container, link};
    let source = std::env::var("POLYTIME_UBPF_DATA_ADDRESS_GUEST").unwrap();
    let evidence =
        std::env::var("POLYTIME_UBPF_DATA_ADDRESS_EVIDENCE").unwrap();
    assert!(
        evidence
            .starts_with("/mnt/build/landscape/.cache/polytime-validation/")
    );
    let bytes = std::fs::read(&source).unwrap();
    let opened = container::decode(&bytes).unwrap();
    let section = opened
        .sections
        .iter()
        .find(|section| {
            section.standardized_kind() == SectionKind::PolytimeExecutable
        })
        .unwrap();
    let image = executable::decode(section).unwrap();
    let linked = link::link(link::Linkable {
        sections: &opened.sections,
        header: opened.header,
        heap_end: polytime_core::geometry::stack_base(),
    })
    .unwrap();
    let mut observations = Vec::new();
    let mut checks = 0;
    let mut different_index_and_address = false;
    let mut names = std::collections::BTreeSet::new();
    for function in &linked.functions {
        let original = &image.functions()[function.record as usize];
        for relocation in original.relocations() {
            if relocation.target != RelocationTarget::Data
                || !matches!(
                    relocation.kind,
                    RelocationKind::Absolute32 | RelocationKind::Absolute64
                )
            {
                continue;
            }
            let position = relocation.offset as usize;
            let resolved = u32::from_le_bytes(
                function.code[position..position + 4].try_into().unwrap(),
            );
            let target_offset = u32::try_from(
                i128::from(relocation.target_offset)
                    + i128::from(relocation.addend),
            )
            .unwrap();
            let guest_address = resolved.checked_sub(target_offset).unwrap();
            let object = &image.data()[relocation.target_index as usize];
            let symbols = [DataSymbol {
                target_index: relocation.target_index,
                guest_address,
                byte_length: u32::try_from(object.bytes.len()).unwrap(),
            }];
            different_index_and_address |=
                relocation.target_index != guest_address;
            names.insert(object.name.as_str());
            for selected in [false, true] {
                let mut linear = linked.data.clone();
                linear.resize(linear.len().max(64), 0);
                let mut machine = UbpfMachine::<10, 64, 2>::new(
                    &mut linear,
                    Default::default(),
                );
                machine
                    .bind_data_symbols(DataSymbols { symbols: &symbols })
                    .unwrap();
                let program = [
                    OpCode::DataAddress(operands::DataAddress {
                        into: integer(Register::R0),
                        target_index: relocation.target_index,
                        target_offset,
                    }),
                    OpCode::Ret(operands::Ret {}),
                ];
                install(
                    &mut machine,
                    Installing {
                        program: &program,
                        selected,
                    },
                );
                machine.enter(0).unwrap();
                assert_eq!(machine.registers()[0], u64::from(resolved));
                checks += 1;
            }
            observations.push(format!(
                "{{\"record\":{},\"symbol\":{:?},\"targetIndex\":{},\"guestAddress\":{},\"targetOffset\":{},\"byteLength\":{},\"resolved\":{}}}",
                function.record, object.name, relocation.target_index, guest_address,
                target_offset, object.bytes.len(), resolved,
            ));
        }
    }
    std::fs::write(evidence, format!(
        "{{\"source\":{source:?},\"relocations\":[{}],\"materializationChecks\":{checks},\"differentIndexAndAddress\":{different_index_and_address}}}",
        observations.join(","),
    )).unwrap();
    assert!(
        checks > 0,
        "the supplied artifact must contain actual data relocations"
    );
    assert!(different_index_and_address);
    assert!(names.contains("SEED"));
    assert!(names.contains("TOTAL"));
}

#[test]
fn xpcadd_keeps_its_resolved_address_without_a_symbol_binding() {
    let mut memory = [0; 64];
    let mut machine =
        UbpfMachine::<10, 64, 2>::new(&mut memory, Default::default());
    let program = [
        OpCode::Xpcadd(operands::Xpcadd {
            into: integer(Register::R0),
            address: 0x8000_0042,
        }),
        OpCode::Ret(operands::Ret {}),
    ];
    install(
        &mut machine,
        Installing {
            program: &program,
            selected: false,
        },
    );
    machine.enter(0).unwrap();
    assert_eq!(machine.registers()[0], 0x8000_0042);
}
