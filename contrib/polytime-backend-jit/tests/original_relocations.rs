//! Exact original wire-site identity and effective symbolic emission.

use polyasm_format::{
    Header, SectionKind,
    bank::IntegerFile,
    container::Container,
    encode_container,
    executable::{
        self, CallingConvention, Data, DefinedFunction, Function, Image,
        InstructionRecord, InstructionStream, Linkage, Opcode, OperandSite,
        Relocation, RelocationKind, RelocationTarget,
    },
    ir::{Program, Site},
    operands::{self, OpCode},
    register::{Banked, Register},
};
use polytime_backend_jit::{
    Capabilities,
    allocation::{self, Allocating, Target},
    analysis::{
        recording::{Directive, RecordingMachine},
        steps::Bodies,
    },
    walk,
};
use polytime_core::portable::{container, link};

struct Case {
    opcode: Opcode,
    offset: u32,
    addend: i64,
    kind: Option<RelocationKind>,
    alias: bool,
    empty: bool,
}

fn guest(case: &Case) -> Vec<u8> {
    let mut records = Vec::new();
    // A preceding row makes the wire site different from the virtual PC.
    records.push(InstructionRecord {
        advance: 2,
        opcode: Opcode::Nop,
        operand_offset: 2,
        operands: Vec::new(),
    });
    let mut fields = vec![Register::R2.number()];
    fields.extend_from_slice(&1_u32.to_le_bytes());
    fields.extend_from_slice(&case.offset.to_le_bytes());
    records.push(InstructionRecord {
        advance: 11,
        opcode: case.opcode,
        operand_offset: 2,
        operands: fields,
    });
    records.push(InstructionRecord {
        advance: 2,
        opcode: Opcode::Ret,
        operand_offset: 2,
        operands: Vec::new(),
    });
    let stream = InstructionStream::try_encoded(&records).unwrap();
    let offset = stream
        .operand_wire_offset(OperandSite {
            instruction: 1,
            operand: 1,
        })
        .unwrap();
    let relocations = case
        .kind
        .map(|kind| {
            vec![Relocation {
                addend: case.addend,
                kind,
                name: String::new(),
                offset,
                place_offset: 3,
                target: match case.opcode {
                    Opcode::DataAddress => RelocationTarget::Data,
                    Opcode::FunctionAddress => RelocationTarget::Function,
                    _ => unreachable!(),
                },
                target_index: 1,
                target_offset: case.offset,
            }]
        })
        .unwrap_or_default();
    let mut image = Image::empty(Some(0));
    image.push_function(Function::defined(DefinedFunction {
        alignment: 4,
        call_conv: CallingConvention::Fast,
        linkage: Linkage::Export,
        name: String::from("entry"),
        params: Vec::new(),
        returns: Vec::new(),
        relocations,
        stream,
    }));
    image.push_function(Function::defined(DefinedFunction {
        alignment: 4,
        call_conv: CallingConvention::Fast,
        linkage: Linkage::Export,
        name: String::from("target"),
        params: Vec::new(),
        returns: Vec::new(),
        relocations: Vec::new(),
        stream: InstructionStream::try_encoded(&records[2..]).unwrap(),
    }));
    for ordinal in 0..3 {
        image.push_data(Data {
            alignment: Some(16),
            bytes: if case.empty && ordinal == 1 {
                Vec::new()
            } else {
                vec![7; 16]
            },
            linkage: Linkage::Export,
            name: format!("data_{ordinal}"),
            relocations: Vec::new(),
            tls: false,
            writable: !case.alias,
        });
    }
    let section = executable::encode(&image).unwrap();
    encode_container(Container {
        domain: &[],
        header: Header {
            entry: Some(0),
            function_count: 2,
            memory_bytes: 64 << 10,
            source_count: 0,
        },
        sections: &[section],
    })
    .unwrap()
}

fn check(case: &Case) {
    let bytes = guest(case);
    let bodies = Bodies::open(&bytes).unwrap();
    let opened = container::decode(&bytes).unwrap();
    let linked = link::link(link::Linkable {
        sections: &opened.sections,
        header: opened.header,
        heap_end: polytime_core::geometry::stack_base(),
    })
    .unwrap();
    let expected =
        u32::try_from(i128::from(case.offset) + i128::from(case.addend))
            .unwrap();
    let site = Site {
        record: 0,
        index: 1,
    };
    let original = bodies.address_relocations();
    if let Some(kind) = case.kind {
        assert_eq!(original.len(), 1);
        let named = &original[0];
        assert_eq!(named.site, site);
        assert_eq!(named.relocation.target_index, 1);
        assert_eq!(named.relocation.target_offset, case.offset);
        assert_eq!(named.relocation.addend, case.addend);
        assert_eq!(named.relocation.kind, kind);
        assert_eq!(named.relocation.offset, 21);
        let start = match case.opcode {
            Opcode::DataAddress => {
                let placement = linked
                    .data_placement(link::DataOrdinal { ordinal: 1 })
                    .unwrap();
                if case.alias {
                    assert_eq!(
                        placement.start,
                        linked
                            .data_placement(link::DataOrdinal { ordinal: 0 })
                            .unwrap()
                            .start
                    );
                }
                if !case.alias && (expected == 16 || case.empty) {
                    let next = linked
                        .data_placement(link::DataOrdinal { ordinal: 2 })
                        .unwrap();
                    assert_eq!(
                        placement.start.address + expected,
                        next.start.address
                    );
                }
                placement.start.address
            }
            Opcode::FunctionAddress => {
                linked
                    .functions
                    .iter()
                    .find(|f| f.record == 1)
                    .unwrap()
                    .start
            }
            _ => unreachable!(),
        };
        assert_ne!(start, 1);
        assert_eq!(named.effective_address, start + expected);
        assert_eq!(bodies.steps()[1].address, start + expected);
        assert_eq!(bodies.linked_address(site), Some(start + expected));
        assert_eq!(
            Bodies::from_ir(&bodies).unwrap().linked_address(site),
            Some(start + expected)
        );
    } else {
        assert!(original.is_empty());
        assert_eq!(bodies.linked_address(site), None);
    }
    let row = bodies.at(site).unwrap();
    match row {
        OpCode::DataAddress(row) => {
            assert_eq!((row.target_index, row.target_offset), (1, expected));
            assert_eq!(row.into.register, Register::R2);
        }
        OpCode::FunctionAddress(row) => {
            assert_eq!((row.target_index, row.target_offset), (1, expected));
            assert_eq!(row.into.register, Register::R2);
        }
        _ => panic!("address opcode changed"),
    }
    let allocated = allocation::allocate(Allocating {
        program: &bodies,
        target: Target::IndependentBpf,
        entry: 0,
    })
    .unwrap();
    let carried = allocated
        .program
        .steps()
        .iter()
        .find(|step| step.opcode == case.opcode)
        .unwrap();
    assert_eq!((carried.target_index, carried.target_offset), (1, expected));
    let issued = allocated.program.clone();
    let register = carried.regs[0].expect("allocated address destination");
    let mut recorder = RecordingMachine::<32>::default();
    recorder.capabilities = Capabilities::NATIVE;
    walk::direct(walk::Directing {
        bodies: &issued,
        body: &issued.bodies()[0],
        plugin: &(),
        machine: &mut recorder,
        scratch: &mut Vec::new(),
        placed: &[],
        here: 0,
        forwarding: true,
        widening: true,
        turning: true,
        ending: true,
    })
    .unwrap();
    let directed = match case.opcode {
        Opcode::DataAddress => Directive::DataAddress(operands::DataAddress {
            into: Banked {
                register,
                file: IntegerFile,
            },
            target_index: 1,
            target_offset: expected,
        }),
        Opcode::FunctionAddress => {
            Directive::FunctionAddress(operands::FunctionAddress {
                into: Banked {
                    register,
                    file: IntegerFile,
                },
                target_index: 1,
                target_offset: expected,
            })
        }
        _ => unreachable!(),
    };
    assert!(
        recorder.directives.contains(&directed),
        "{:?}",
        recorder.directives
    );
    let mut replaced = bodies.clone();
    let replacement = match case.opcode {
        Opcode::DataAddress => OpCode::DataAddress(operands::DataAddress {
            into: Banked {
                register: Register::R3,
                file: IntegerFile,
            },
            target_index: 2,
            target_offset: 4,
        }),
        Opcode::FunctionAddress => {
            OpCode::FunctionAddress(operands::FunctionAddress {
                into: Banked {
                    register: Register::R3,
                    file: IntegerFile,
                },
                target_index: 0,
                target_offset: 1,
            })
        }
        _ => unreachable!(),
    };
    replaced.replace(site, &replacement).unwrap();
    assert_eq!(replaced.at(site), Some(replacement));
    assert_eq!(replaced.linked_address(site), None);
    assert_eq!(replaced.address_relocations(), original);
    let roundtrip = Bodies::from_ir(&replaced).unwrap();
    assert_eq!(roundtrip.at(site), Some(replacement));
}

#[test]
fn aliases_addends_boundaries_and_unrelocated_operands() {
    for kind in [
        Some(RelocationKind::Absolute32),
        Some(RelocationKind::Absolute64),
    ] {
        for (offset, addend, alias, empty) in [
            (0, 0, true, false),
            (8, 3, true, false),
            (8, -3, true, false),
            (16, 0, false, false),
            (0, 0, false, true),
            (8, 8, false, false),
        ] {
            check(&Case {
                opcode: Opcode::DataAddress,
                offset,
                addend,
                kind,
                alias,
                empty,
            });
        }
        for (offset, addend) in [(0, 0), (0, 1), (2, -1)] {
            check(&Case {
                opcode: Opcode::FunctionAddress,
                offset,
                addend,
                kind,
                alias: false,
                empty: false,
            });
        }
    }
    for opcode in [Opcode::DataAddress, Opcode::FunctionAddress] {
        check(&Case {
            opcode,
            offset: 0,
            addend: 0,
            kind: None,
            alias: false,
            empty: false,
        });
    }
}

#[test]
fn actual_llvm_address_operands_equal_original_relocations() {
    let bytes = std::fs::read(
        std::env::var_os("POLYTIME_LLVM_GUEST_POLY")
            .expect("LLVM artifact required"),
    )
    .unwrap();
    let opened = container::decode(&bytes).unwrap();
    let image = executable::decode(
        opened
            .sections
            .iter()
            .find(|s| s.standardized_kind() == SectionKind::PolytimeExecutable)
            .unwrap(),
    )
    .unwrap();
    let bodies = Bodies::open(&bytes).unwrap();
    let mut functions = 0;
    let mut expected_relocations = 0;
    for function in image.functions() {
        for instruction in function.instructions() {
            if !matches!(
                instruction.opcode(),
                Opcode::DataAddress | Opcode::FunctionAddress
            ) {
                continue;
            }
            let wire = instruction.operands().as_ptr().addr()
                - function.code().as_ptr().addr()
                + 1;
            if function
                .relocations()
                .iter()
                .any(|r| r.offset as usize == wire)
            {
                expected_relocations += 1;
            }
        }
    }
    assert_eq!(bodies.address_relocations().len(), expected_relocations);
    for named in bodies.address_relocations() {
        let function = &image.functions()[named.site.record as usize];
        let original = function
            .relocations()
            .iter()
            .find(|r| r.offset == named.relocation.offset)
            .unwrap();
        assert_eq!(&named.relocation, original);
        let expected = u32::try_from(
            i128::from(original.target_offset) + i128::from(original.addend),
        )
        .unwrap();
        // Provenance names the original image record. Program sites index
        // defined bodies, so imports may separate these two numberings.
        let site = Site {
            record: u32::try_from(
                bodies
                    .bodies()
                    .iter()
                    .position(|body| body.record == named.site.record)
                    .unwrap(),
            )
            .unwrap(),
            index: named.site.index,
        };
        assert_eq!(bodies.linked_address(site), Some(named.effective_address));
        let (ordinal, offset) = match bodies.at(site).unwrap() {
            OpCode::DataAddress(row) => (row.target_index, row.target_offset),
            OpCode::FunctionAddress(row) => {
                functions += 1;
                (row.target_index, row.target_offset)
            }
            _ => panic!("original relocation has no address operand"),
        };
        assert_eq!((ordinal, offset), (original.target_index, expected));
        assert_ne!(ordinal, named.effective_address);
    }
    assert!(functions > 0, "real LLVM input must carry FunctionAddress");
    assert!(
        bodies
            .address_relocations()
            .iter()
            .any(|named| named.effective_address == 93306
                && named.relocation.target == RelocationTarget::Function),
        "the supplied LLVM regression must include linked PC 93306"
    );
}
