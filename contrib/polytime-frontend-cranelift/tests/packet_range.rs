//! Packet range selection retains its unsigned immediate and packet proof.

use cranelift_codegen::{
    Context as ClifContext,
    control::ControlPlane,
    ir::{
        ExternalName, Function as ClifFunction, InstructionData,
        UserExternalName,
    },
};
use cranelift_reader::parse_functions;
use polyasm_format::{
    Container, Header,
    bank::IntegerFile,
    encode_container,
    executable::{
        AbiParam, CallingConvention, DefinedFunction, Function, Image,
        InstructionStream, Linkage, Opcode, ScalarType, encode,
    },
    operands::{self, OpCode},
    register::{Banked, Register},
};
use polytime_backend_interpret::{InterpretBackend, InterpretOptions, Reach};
use polytime_backend_jit::analysis::{Bodies, ShapeOptions};
use polytime_core::{
    Result,
    capability::{Capabilities, Windows},
    environment::{Calling, Environment},
    machine::Emitter,
    packet::{
        Context, ContextAddress, Fragment, Identity, Lookup, Storage,
        StorageAddress, StorageOffset,
    },
};
use polytime_frontend_cranelift::{
    Options,
    build::target,
    lower::{Lowered, lower},
    options::ExternalSymbol,
};
use polytime_machine_polyasm::Body;

const REGISTERS: usize = 32;
const CONTEXT: ContextAddress = ContextAddress {
    value: 0x8123_4567_89ab_cdef,
};
const SYMBOL: &str = "__polyasm_packet_data_range";

fn parsed(text: &str) -> ClifFunction {
    let mut functions = parse_functions(text).unwrap();
    assert_eq!(functions.len(), 1);
    functions.remove(0)
}

fn predicate(length: &str) -> ClifFunction {
    parsed(&format!(
        "function %range(i64, i64) -> i8 fast {{
    sig0 = (i64, i64, i32) -> i8 preserve_all
    fn0 = %{SYMBOL} sig0
block0(v0: i64, v1: i64):
    v2 = iconst.i32 {length}
    v3 = call fn0(v0, v1, v2)
    return v3
}}"
    ))
}

fn range_record(
    lowered: &Lowered,
) -> &polyasm_format::executable::InstructionRecord {
    let found: Vec<_> = lowered
        .records
        .iter()
        .filter(|record| record.opcode == Opcode::PacketDataRange)
        .collect();
    assert_eq!(found.len(), 1);
    assert!(
        lowered.relocations.is_empty(),
        "a dedicated instruction leaves no relocation"
    );
    assert!(!lowered.records.iter().any(|record| matches!(
        record.opcode,
        Opcode::Call
            | Opcode::Call1
            | Opcode::Call2
            | Opcode::Call3
            | Opcode::Call4
            | Opcode::CallIndirect
            | Opcode::CallIndirectHost
    )));
    found[0]
}

#[test]
fn unsigned_lengths_and_module_symbol_references_select_one_opcode() {
    for (literal, expected) in [
        ("0", 0),
        ("1", 1),
        ("14", 14),
        ("16", 16),
        ("2147483648", 0x8000_0000),
        ("4294967295", u32::MAX),
        ("-1", u32::MAX),
        ("-2147483648", 0x8000_0000),
    ] {
        for numeric in [false, true] {
            let mut function = predicate(literal);
            let mut options = Options::default();
            if numeric {
                let reference = UserExternalName {
                    namespace: 17,
                    index: 5396,
                };
                let name =
                    function.declare_imported_user_function(reference.clone());
                function.dfg.ext_funcs.values_mut().next().unwrap().name =
                    ExternalName::User(name);
                options.symbols.push(ExternalSymbol {
                    reference,
                    name: SYMBOL.into(),
                });
            }
            let lowered = lower::<REGISTERS>(&function, &options).unwrap();
            let record = range_record(&lowered);
            assert_eq!(record.operands.len(), 7);
            assert_eq!(
                u32::from_le_bytes(record.operands[3..7].try_into().unwrap()),
                expected
            );
        }
    }
}

#[test]
fn dynamic_lengths_and_wrong_signature_types_are_refused() {
    let base = "function %range(i64, i64, i32) -> i8 fast {
    sig0 = (i64, i64, i32) -> i8 preserve_all
    fn0 = %__polyasm_packet_data_range sig0
block0(v0: i64, v1: i64, v2: i32):
    v3 = call fn0(v0, v1, v2)
    return v3
}";
    let dynamic = parsed(base);
    assert!(lower::<REGISTERS>(&dynamic, &Options::default()).is_err());
    for (from, into) in [
        ("i64, i64", "i32, i64"),
        ("i64, i64", "i64, i32"),
        ("i32", "i64"),
        ("i8", "i32"),
        ("i8", "i16"),
        ("i8", "i64"),
    ] {
        let mut function = predicate("14");
        let text = function.display().to_string().replace(from, into);
        function = parsed(&text);
        assert!(
            lower::<REGISTERS>(&function, &Options::default()).is_err(),
            "{text}"
        );
    }
    for immediate in [i64::from(u32::MAX) + 1, i64::from(i32::MIN) - 1] {
        let mut function = predicate("14");
        let instructions: Vec<_> = function
            .layout
            .blocks()
            .flat_map(|block| function.layout.block_insts(block))
            .collect();
        for instruction in instructions {
            if let InstructionData::UnaryImm { imm, .. } =
                &mut function.dfg.insts[instruction]
            {
                *imm = immediate.into();
            }
        }
        assert!(lower::<REGISTERS>(&function, &Options::default()).is_err());
    }
}

#[test]
fn invalid_arity_or_result_count_cannot_become_a_generic_call() {
    for text in [
        "function %bad(i64, i64) -> i64 fast {
    sig0 = (i64, i64, i32) -> i8 preserve_all
    fn0 = %__polyasm_packet_data_range sig0
block0(v0: i64, v1: i64):
    v2 = call fn0(v0, v1)
    return v0
}",
        "function %bad(i64, i64) -> i64 fast {
    sig0 = (i64, i64, i32) preserve_all
    fn0 = %__polyasm_packet_data_range sig0
block0(v0: i64, v1: i64):
    v2 = iconst.i32 14
    call fn0(v0, v1, v2)
    return v0
}",
        "function %bad(i64, i64) -> i64 fast {
    sig0 = (i64, i64, i32) -> i8, i8 preserve_all
    fn0 = %__polyasm_packet_data_range sig0
block0(v0: i64, v1: i64):
    v2 = iconst.i32 14
    v3, v4 = call fn0(v0, v1, v2)
    return v0
}",
    ] {
        assert!(
            lower::<REGISTERS>(&parsed(text), &Options::default()).is_err()
        );
    }
    let mut unknown = predicate("14");
    let reference = unknown.declare_imported_user_function(UserExternalName {
        namespace: 17,
        index: 5396,
    });
    unknown.dfg.ext_funcs.values_mut().next().unwrap().name =
        ExternalName::User(reference);
    assert!(lower::<REGISTERS>(&unknown, &Options::default()).is_err());
    let mut conflicting = Options::default();
    conflicting.symbols = vec![
        ExternalSymbol {
            reference: UserExternalName {
                namespace: 17,
                index: 5396,
            },
            name: SYMBOL.into(),
        },
        ExternalSymbol {
            reference: UserExternalName {
                namespace: 17,
                index: 5396,
            },
            name: "another_module_symbol".into(),
        },
    ];
    assert!(lower::<REGISTERS>(&unknown, &conflicting).is_err());
}

#[test]
fn unused_answer_remains_effectful_after_cranelift_optimization() {
    let function = parsed(
        "function %range(i64, i64) -> i64 fast {
    sig0 = (i64, i64, i32) -> i8 preserve_all
    fn0 = %__polyasm_packet_data_range sig0
block0(v0: i64, v1: i64):
    v2 = iconst.i32 16
    v3 = call fn0(v0, v1, v2)
    v4 = iconst.i64 99
    return v4
}",
    );
    let options = Options::default();
    let isa = target(&options).unwrap();
    let mut context = ClifContext::for_function(function);
    context
        .optimize(isa.as_ref(), &mut ControlPlane::default())
        .unwrap();
    range_record(&lower::<REGISTERS>(&context.func, &options).unwrap());
}

struct Packet {
    registers: [u64; polyasm_format::executable::REGISTER_SET_WIDTH],
    linear: Vec<u8>,
    bytes: Vec<u8>,
    storage: StorageAddress,
    fragments: [Fragment<'static>; 1],
}

impl Environment for Packet {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            windows: Windows {
                linear_bytes: self.linear.len() as u64,
                stack_base: (self.linear.len() / 2) as u64,
                stack_bytes: (self.linear.len() / 2) as u64,
                read_only_bytes: 0,
                max_access_bytes: 8,
            },
            ..Default::default()
        }
    }

    fn linear(&mut self) -> &mut [u8] {
        &mut self.linear
    }

    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    fn enter(&mut self, _: u32) -> Result<u32> {
        Ok(0)
    }

    fn call(&mut self, _: Calling<'_>) -> Result<usize> {
        panic!("no helper call may remain")
    }

    fn packet(&mut self, lookup: Lookup) -> Option<Context<'_>> {
        (lookup.address == CONTEXT).then_some(Context {
            identity: Identity { value: 73 },
            address: CONTEXT,
            storage: Storage {
                address: self.storage,
                bytes: &self.bytes,
            },
            data_start: StorageOffset { bytes: 8 },
            network_start: StorageOffset { bytes: 8 },
            mac_start: Some(StorageOffset { bytes: 0 }),
            fragments: &self.fragments,
        })
    }
}

struct Program<'a> {
    lowered: &'a Lowered,
    swapped: bool,
}

fn program(input: Program<'_>) -> Vec<u8> {
    let mut caller = Body::new(1);
    caller
        .emit(&OpCode::PacketDataStart(operands::PacketDataStart {
            answer: Banked {
                register: if input.swapped {
                    Register::R1
                } else {
                    Register::R0
                },
                file: IntegerFile,
            },
            context: Banked {
                register: Register::R6,
                file: IntegerFile,
            },
        }))
        .unwrap();
    caller
        .emit(&OpCode::PacketDataEnd(operands::PacketDataEnd {
            answer: Banked {
                register: if input.swapped {
                    Register::R0
                } else {
                    Register::R1
                },
                file: IntegerFile,
            },
            context: Banked {
                register: Register::R6,
                file: IntegerFile,
            },
        }))
        .unwrap();
    caller
        .emit(&OpCode::Call2(operands::Call2 {
            argument0: Banked {
                register: Register::R0,
                file: IntegerFile,
            },
            argument1: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            record: 1,
        }))
        .unwrap();
    caller.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    let caller = caller.finish().unwrap();
    let mut image = Image::empty(Some(0));
    image.push_function(Function::defined(DefinedFunction {
        alignment: 1,
        call_conv: CallingConvention::Fast,
        linkage: Linkage::Export,
        name: "entry".into(),
        params: Vec::new(),
        returns: vec![AbiParam::normal(ScalarType::I64)],
        stream: caller.stream,
        relocations: caller.relocations,
    }));
    image.push_function(Function::defined(DefinedFunction {
        alignment: 1,
        call_conv: CallingConvention::Fast,
        linkage: Linkage::Export,
        name: "range".into(),
        params: vec![AbiParam::normal(ScalarType::I64); 2],
        returns: vec![AbiParam::normal(ScalarType::I64)],
        stream: InstructionStream::try_encoded(&input.lowered.records).unwrap(),
        relocations: input.lowered.relocations.clone(),
    }));
    let section = encode(&image).unwrap();
    encode_container(Container {
        domain: &[],
        header: Header {
            entry: Some(0),
            function_count: 2,
            memory_bytes: 4096,
            source_count: 0,
        },
        sections: &[section],
    })
    .unwrap()
}

struct Execution<'a> {
    lowered: &'a Lowered,
    packet_length: usize,
    near_overflow: bool,
    shape: ShapeOptions,
    swapped: bool,
}

fn execute(input: Execution<'_>) -> u64 {
    let bytes = program(Program {
        lowered: input.lowered,
        swapped: input.swapped,
    });
    let bodies = Bodies::open(&bytes).unwrap();
    let storage = if input.near_overflow {
        u64::MAX - (input.packet_length + 8) as u64
    } else {
        0x7654_3210_8000_0000
    };
    let mut environment = Packet {
        registers: [u64::MAX; polyasm_format::executable::REGISTER_SET_WIDTH],
        linear: vec![0; 4096],
        bytes: vec![0x73; input.packet_length + 8],
        storage: StorageAddress { value: storage },
        fragments: [Fragment {
            offset: StorageOffset {
                bytes: (input.packet_length + 8) as u64,
            },
            storage: Storage {
                address: StorageAddress {
                    value: 0x5555_0000_0000_0000,
                },
                bytes: &[0; 64],
            },
        }],
    };
    environment.registers[usize::from(Register::R6.number())] = CONTEXT.value;
    InterpretBackend::new(InterpretOptions {
        shape: input.shape,
        ..Default::default()
    })
    .perform(&bodies, Reach::Entered(0), &mut environment)
    .unwrap();
    environment.registers[0]
}

#[test]
fn full_width_boundaries_cross_calls_and_answer_with_canonical_booleans() {
    for length in [0, 1, 14, 16, 0x8000_0000, u32::MAX] {
        let lowered = lower::<REGISTERS>(
            &predicate(&length.to_string()),
            &Options::default(),
        )
        .unwrap();
        for packet_length in [0, 1, 13, 14, 15, 16, 64] {
            for near_overflow in [false, true] {
                for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
                    assert_eq!(
                        execute(Execution {
                            lowered: &lowered,
                            packet_length,
                            near_overflow,
                            shape,
                            swapped: false
                        }),
                        u64::from(packet_length as u64 >= u64::from(length))
                    );
                }
            }
        }
    }
}

#[test]
fn reversed_boundaries_continue_with_false() {
    let lowered =
        lower::<REGISTERS>(&predicate("14"), &Options::default()).unwrap();
    for packet_length in [0, 13, 14, 64] {
        for near_overflow in [false, true] {
            for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
                assert_eq!(
                    execute(Execution {
                        lowered: &lowered,
                        packet_length,
                        near_overflow,
                        shape,
                        swapped: true
                    }),
                    0
                );
            }
        }
    }
}

#[test]
fn false_continues_and_true_keeps_original_pointer_readable() {
    let function = parsed(
        "function %range(i64, i64) -> i64 fast {
    sig0 = (i64, i64, i32) -> i8 preserve_all
    fn0 = %__polyasm_packet_data_range sig0
block0(v0: i64, v1: i64):
    v2 = iconst.i32 14
    v3 = call fn0(v0, v1, v2)
    brif v3, block1(v0), block2
block1(v4: i64):
    v5 = uload8.i64 v4+13
    return v5
block2:
    v6 = iconst.i64 199
    return v6
}",
    );
    let lowered = lower::<REGISTERS>(&function, &Options::default()).unwrap();
    for packet_length in [0, 1, 13, 14, 15, 16, 64] {
        for near_overflow in [false, true] {
            for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
                assert_eq!(
                    execute(Execution {
                        lowered: &lowered,
                        packet_length,
                        near_overflow,
                        shape,
                        swapped: false
                    }),
                    if packet_length < 14 { 199 } else { 0x73 }
                );
            }
        }
    }
}

#[test]
fn spilled_original_boundaries_and_boolean_preserve_the_true_path() {
    let function = parsed(
        "function %range(i64, i64) -> i64 fast {
    sig0 = (i64, i64, i32) -> i8 preserve_all
    fn0 = %__polyasm_packet_data_range sig0
block0(v0: i64, v1: i64):
    v2 = iconst.i64 8
    store v0, v2
    store v1, v2+8
    v3 = load.i64 v2
    v4 = load.i64 v2+8
    v5 = iconst.i32 14
    v6 = call fn0(v3, v4, v5)
    store v6, v2+16
    v7 = load.i8 v2+16
    brif v7, block1, block2
block1:
    v8 = load.i64 v2
    v9 = uload8.i64 v8+13
    return v9
block2:
    v10 = iconst.i64 199
    return v10
}",
    );
    let lowered = lower::<REGISTERS>(&function, &Options::default()).unwrap();
    for packet_length in [0, 1, 13, 14, 15, 16, 64] {
        for near_overflow in [false, true] {
            for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
                assert_eq!(
                    execute(Execution {
                        lowered: &lowered,
                        packet_length,
                        near_overflow,
                        shape,
                        swapped: false
                    }),
                    if packet_length < 14 { 199 } else { 0x73 }
                );
            }
        }
    }
}

/// Keeps the actual Rust context constructors and callers while replacing
/// exactly the seven predicate bodies with this frontend's CLIF lowering.
/// This exercises randomized field layout without reconstructing its ABI.
#[test]
#[ignore = "requires POLYTIME_CRANELIFT_PACKET_RANGE_FIXTURES from the custom rustc build"]
fn actual_rust_callers_and_randomized_layouts_execute_frontend_bodies() {
    let base = std::path::PathBuf::from(
        std::env::var_os("POLYTIME_CRANELIFT_PACKET_RANGE_FIXTURES").unwrap(),
    );
    let names = [
        "zero",
        "one",
        "fourteen",
        "sixteen",
        "high_bit",
        "maximum",
        "discarded",
    ];
    let mut executions = 0;
    for seed in ["default", "1", "17"] {
        for optimization in [0, 3] {
            let directory =
                base.join(format!("rust-layout-{seed}-o{optimization}"));
            let bytes =
                std::fs::read(directory.join("packet_range_frontend.poly"))
                    .unwrap();
            let view = polyasm_format::decode_container(&bytes).unwrap();
            let mut sections = polyasm::decode(&bytes).unwrap().sections;
            let section_index = sections
                .iter()
                .position(|section| {
                    section.standardized_kind()
                        == polyasm_format::SectionKind::PolytimeExecutable
                })
                .unwrap();
            let original =
                polyasm_format::executable::decode(&sections[section_index])
                    .unwrap();
            let mut replaced = Image::empty(original.entry());
            let mut selected = 0;
            for function in original.functions() {
                if names.contains(&function.name()) {
                    let clif = std::fs::read_to_string(
                        directory
                            .join("packet_range_frontend.clif")
                            .join(format!("{}.opt.clif", function.name())),
                    )
                    .unwrap();
                    let clif = parsed(&clif[clif.find("function ").unwrap()..]);
                    let mut options = Options::default();
                    // The compiler carries this dedicated call's immediate
                    // in namespace two before its own instruction selection.
                    for reference in clif.params.user_named_funcs().values() {
                        if reference.namespace == 2 {
                            options.symbols.push(ExternalSymbol {
                                reference: reference.clone(),
                                name: SYMBOL.into(),
                            });
                        }
                    }
                    let lowered = lower::<REGISTERS>(&clif, &options).unwrap();
                    range_record(&lowered);
                    replaced.push_function(Function::defined(
                        DefinedFunction {
                            alignment: function.alignment(),
                            call_conv: function.call_conv(),
                            linkage: function.linkage(),
                            name: function.name().into(),
                            params: function.params().to_vec(),
                            returns: function.returns().to_vec(),
                            stream: InstructionStream::try_encoded(
                                &lowered.records,
                            )
                            .unwrap(),
                            relocations: lowered.relocations,
                        },
                    ));
                    selected += 1;
                } else {
                    replaced.push_function(function.clone());
                }
            }
            assert_eq!(selected, names.len());
            for data in original.data() {
                replaced.push_data(data.clone());
            }
            sections[section_index] = encode(&replaced).unwrap();
            let header = Header {
                source_count: 0,
                ..view.header()
            };
            let encoded = encode_container(Container {
                domain: &[],
                header,
                sections: &sections,
            })
            .unwrap();
            std::fs::write(directory.join("frontend.poly"), &encoded).unwrap();
            let bodies = Bodies::open(&encoded).unwrap();
            for (name, prefix) in [
                ("zero", 0),
                ("one", 1),
                ("fourteen", 14),
                ("sixteen", 16),
                ("high_bit", 0x8000_0000),
                ("maximum", u32::MAX),
                ("discarded", 16),
            ] {
                let record = replaced
                    .functions()
                    .iter()
                    .position(|function| {
                        function.name() == format!("context_{name}")
                    })
                    .unwrap();
                for packet_length in [0, 1, 13, 14, 15, 16, 64] {
                    for near_overflow in [false, true] {
                        for shape in
                            [ShapeOptions::inert(), ShapeOptions::default()]
                        {
                            let storage = if near_overflow {
                                u64::MAX - (packet_length + 8) as u64
                            } else {
                                0x7654_3210_8000_0000
                            };
                            let mut environment = Packet {
                                registers: [u64::MAX; polyasm_format::executable::REGISTER_SET_WIDTH],
                                linear: vec![0; header.memory_bytes as usize], bytes: vec![0x73; packet_length + 8],
                                storage: StorageAddress { value: storage },
                                fragments: [Fragment {
                                    offset: StorageOffset { bytes: (packet_length + 8) as u64 },
                                    storage: Storage { address: StorageAddress { value: 0x5555_0000_0000_0000 }, bytes: &[0; 64] },
                                }],
                            };
                            environment.registers[0] = CONTEXT.value;
                            InterpretBackend::new(InterpretOptions {
                                shape,
                                ..Default::default()
                            })
                            .perform(
                                &bodies,
                                Reach::Entered(record as u32),
                                &mut environment,
                            )
                            .unwrap();
                            assert_eq!(
                                environment.registers[0],
                                if name == "discarded" {
                                    99
                                } else {
                                    u64::from(
                                        packet_length as u64
                                            >= u64::from(prefix),
                                    )
                                },
                                "layout {seed}, O{optimization}, {name}, packet length {packet_length}, near overflow {near_overflow}"
                            );
                            executions += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(executions, 1176);
    std::fs::write(base.join("rust-frontend-executions.json"), format!(
        "{{\"layouts\":3,\"optimization_levels\":2,\"predicate_bodies\":42,\"executions\":{executions},\"passed\":{executions},\"actual_rust_callers_preserved\":true}}\n"
    )).unwrap();
}
