//! Packet effects survive Rust, LLVM optimization, the container and execution.

#![feature(const_trait_impl)]

use std::{fs, path::PathBuf, process::Command};

use polyasm_format::{
    decode_container, decode_sections,
    executable::{self, Opcode, OperandLayout},
    register::Register,
};
use polytime_backend_interpret::{
    Environment, InterpretBackend, InterpretOptions, Reach,
};
use polytime_backend_jit::analysis::{Bodies, ShapeOptions};
use polytime_core::{
    Result,
    capability::{Capabilities, Windows},
    environment::Calling,
    packet::{
        Context, ContextAddress, Fragment, Identity, Lookup, Storage,
        StorageAddress, StorageOffset,
    },
    portable::{
        abi::REGISTER_SET_WIDTH,
        link::{Linkable, link},
    },
};
use polytime_frontend_llvm::{LlvmFrontend, options::LlvmFrontendOptions};

const CONTEXT: ContextAddress = ContextAddress {
    value: 0x8123_4567_89ab_cdef,
};
const STORAGE: StorageAddress = StorageAddress {
    value: 0x7654_3210_8000_0000,
};
const BYTES: &[u8] = &[0xf1, 0xe2, 0xd3, 0xc4, 0xb5, 0xa6, 0x97, 0x88];
const TAIL: &[u8] = &[0x79, 0x6a, 0x5b, 0x4c];
const FRAGMENTS: &[Fragment<'static>] = &[Fragment {
    offset: StorageOffset { bytes: 8 },
    storage: Storage {
        address: StorageAddress {
            value: 0x2222_0000_0000_0000,
        },
        bytes: TAIL,
    },
}];
const PACKET: Context<'static> = Context {
    identity: Identity { value: 73 },
    address: CONTEXT,
    storage: Storage {
        address: STORAGE,
        bytes: BYTES,
    },
    data_start: StorageOffset { bytes: 6 },
    network_start: StorageOffset { bytes: 8 },
    mac_start: Some(StorageOffset { bytes: 2 }),
    fragments: FRAGMENTS,
};
const OBSERVED: usize = 4096;
const MEMORY: usize = 65536;

struct Lent {
    packet: Option<Context<'static>>,
    registers: [u64; REGISTER_SET_WIDTH],
    linear: Vec<u8>,
    lookups: usize,
}

impl Default for Lent {
    fn default() -> Self {
        Self {
            packet: Some(PACKET),
            registers: [0; REGISTER_SET_WIDTH],
            linear: vec![0; MEMORY],
            lookups: 0,
        }
    }
}

impl Environment for Lent {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            windows: Windows {
                linear_bytes: MEMORY as u64,
                stack_base: 32768,
                stack_bytes: 16384,
                max_access_bytes: 8,
                read_only_bytes: 0,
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

    fn enter(&mut self, _record: u32) -> Result<u32> {
        Ok(0)
    }

    fn call(&mut self, _calling: Calling<'_>) -> Result<usize> {
        panic!("a packet instruction must never call a host binding")
    }

    fn packet(&mut self, lookup: Lookup) -> Option<Context<'_>> {
        self.lookups += 1;
        (lookup.address == CONTEXT).then_some(self.packet).flatten()
    }
}

struct Lower<'source> {
    source: &'source str,
    level: u8,
}

fn lower(input: Lower<'_>) -> Vec<u8> {
    let options = LlvmFrontendOptions {
        entry: String::new(),
        opt_level: input.level,
        stub_unlowerable: false,
        memory_bytes: MEMORY as u64,
        ..Default::default()
    };
    LlvmFrontend::new(options)
        .image(input.source.as_bytes())
        .expect("packet IR lowers")
}

struct Run<'input> {
    bytes: &'input [u8],
    entry: &'input str,
    arguments: &'input [(Register, u64)],
    packet: Option<Context<'static>>,
    shape: ShapeOptions,
}

fn run(input: Run<'_>) -> Lent {
    let bodies = Bodies::open(input.bytes).unwrap();
    let record = bodies
        .bodies()
        .iter()
        .find(|body| bodies.name(body) == input.entry.as_bytes())
        .unwrap_or_else(|| panic!("{} exists", input.entry))
        .record;
    let container = decode_container(input.bytes).unwrap();
    let sections = decode_sections(container.payload()).unwrap();
    let linked = link(Linkable {
        sections: &sections,
        header: container.header(),
        heap_end: None,
    })
    .unwrap();
    assert!(linked.data.len() < OBSERVED);
    let mut lent = Lent {
        packet: input.packet,
        ..Default::default()
    };
    lent.linear[..linked.data.len()].copy_from_slice(&linked.data);
    for &(register, value) in input.arguments {
        lent.registers[usize::from(register.number())] = value;
    }
    InterpretBackend::new(InterpretOptions {
        shape: input.shape,
        ..Default::default()
    })
    .perform(&bodies, Reach::Entered(record), &mut lent)
    .unwrap_or_else(|error| panic!("{} executes: {error:?}", input.entry));
    lent
}

fn instructions(bytes: &[u8], entry: &str) -> Vec<Opcode> {
    let container = decode_container(bytes).unwrap();
    let sections = decode_sections(container.payload()).unwrap();
    let mut opcodes = Vec::new();
    for section in sections {
        let Ok(image) = executable::decode(&section) else {
            continue;
        };
        assert!(
            image.functions().iter().all(|function| !function
                .name()
                .starts_with("__polyasm_packet_"))
        );
        for function in image
            .functions()
            .iter()
            .filter(|function| function.name() == entry)
        {
            opcodes.extend(
                function
                    .instructions()
                    .map(|instruction| instruction.opcode()),
            );
        }
    }
    assert!(!opcodes.is_empty(), "{entry} is present");
    opcodes
}

#[test]
fn absolute_displacement_and_unused_access_are_not_calls() {
    let source = r#"
        target triple = "wasm64-unknown-unknown"
        declare i64 @__polyasm_packet_data_load8_abs(ptr, i32)
        define i64 @access(ptr %packet, ptr %observed) {
            store i64 11, ptr %observed
            %unused = call i64 @__polyasm_packet_data_load8_abs(ptr %packet, i32 -2147483648)
            store i64 22, ptr %observed
            ret i64 91
        }
    "#;
    for level in [0, 3] {
        let bytes = lower(Lower { source, level });
        let selected = instructions(&bytes, "access");
        assert_eq!(
            selected
                .iter()
                .filter(|opcode| **opcode == Opcode::PacketDataLoad8Abs)
                .count(),
            1
        );
        assert!(!selected.contains(&Opcode::PushFrameSave));
        let bodies = Bodies::open(&bytes).unwrap();
        let body = bodies
            .bodies()
            .iter()
            .find(|body| bodies.name(body) == b"access")
            .unwrap();
        assert_eq!(
            bodies
                .window(body)
                .iter()
                .find(|step| step.opcode == Opcode::PacketDataLoad8Abs)
                .unwrap()
                .immediate,
            i64::from(i32::MIN)
        );
        for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
            let lent = run(Run {
                bytes: &bytes,
                entry: "access",
                arguments: &[
                    (Register::R0, CONTEXT.value),
                    (Register::R1, OBSERVED as u64),
                ],
                packet: Some(PACKET),
                shape,
            });
            assert_eq!(lent.registers[0], 0);
            assert_eq!(
                u64::from_le_bytes(
                    lent.linear[OBSERVED..OBSERVED + 8].try_into().unwrap()
                ),
                11
            );
        }
    }
}

#[test]
fn malformed_packet_contracts_are_refused_before_optimization() {
    let declarations = [
        "declare i32 @__polyasm_packet_data_load8_abs(ptr, i32)",
        "declare i64 @__polyasm_packet_data_load8_abs(ptr, i64)",
        "declare i64 @__polyasm_packet_data_load8_abs(i64, i32)",
        "declare i64 @__polyasm_packet_data_load8_ind(ptr, i32)",
        "declare i64 @__polyasm_packet_data_end(ptr)",
        "declare ptr @__polyasm_packet_data_end(ptr, ...)",
        "declare ptr @__polyasm_packet_data_end(ptr addrspace(1))",
        "declare i64 @__polyasm_packet_unknown(ptr, i64)",
        "define i64 @__polyasm_packet_data_load8_abs(ptr %packet, i32 %offset) { ret i64 7 }",
        "declare i64 @__polyasm_packet_data_load8_abs(ptr, i32) nounwind",
        "declare i64 @__polyasm_packet_data_load8_abs(ptr, i32) noreturn",
        "declare i64 @__polyasm_packet_data_load8_abs(ptr, i32) memory(none)",
        "declare i64 @__polyasm_packet_data_load8_abs(ptr, i32) memory(read)",
        "declare i64 @__polyasm_packet_data_load8_abs(ptr, i32) willreturn",
        "declare i64 @__polyasm_packet_data_load8_abs(ptr, i32) speculatable",
    ];
    for declaration in declarations {
        let source = format!(
            "target triple = \"wasm64-unknown-unknown\"\n{declaration}\ndefine i64 @entry() {{ ret i64 0 }}"
        );
        for level in [0, 3] {
            let options = LlvmFrontendOptions {
                entry: "entry".into(),
                opt_level: level,
                ..Default::default()
            };
            assert!(
                LlvmFrontend::new(options).image(source.as_bytes()).is_err(),
                "{declaration}, O{level}"
            );
        }
    }
    for body in [
        "define i64 @entry(ptr %packet, i32 %offset) { %answer = call i64 @__polyasm_packet_data_load8_abs(ptr %packet, i32 %offset) ret i64 %answer }",
        "define i64 @entry(ptr %packet) { %answer = call i32 @__polyasm_packet_data_load8_abs(ptr %packet, i32 0) ret i64 0 }",
        "define i64 @entry(ptr %packet) { %answer = call i64 @__polyasm_packet_data_load8_abs(ptr %packet, i32 0) nounwind ret i64 0 }",
        "define i64 @entry(ptr %packet) nounwind { %answer = call i64 @__polyasm_packet_data_load8_abs(ptr %packet, i32 0) ret i64 0 }",
        "define i64 @child(ptr %packet) { %answer = call i64 @__polyasm_packet_data_load8_abs(ptr %packet, i32 0) ret i64 0 } define i64 @entry(ptr %packet) nounwind { %answer = call i64 @child(ptr %packet) ret i64 %answer }",
    ] {
        let source = format!(
            "target triple = \"wasm64-unknown-unknown\"\ndeclare i64 @__polyasm_packet_data_load8_abs(ptr, i32)\n{body}"
        );
        for level in [0, 3] {
            let options = LlvmFrontendOptions {
                entry: "entry".into(),
                opt_level: level,
                ..Default::default()
            };
            assert!(
                LlvmFrontend::new(options).image(source.as_bytes()).is_err(),
                "{body}, O{level}"
            );
        }
    }
    let source = "target triple = \"wasm32-unknown-unknown\"\ndeclare ptr @__polyasm_packet_data_start(ptr)\ndefine ptr @entry(ptr %packet) { %answer = call ptr @__polyasm_packet_data_start(ptr %packet) ret ptr %answer }";
    assert!(LlvmFrontend::default().image(source.as_bytes()).is_err());
}

struct Operation {
    name: &'static str,
    opcode: Opcode,
    origin: usize,
    width: usize,
    indirect: bool,
}

fn operations() -> [Operation; 18] {
    [
        Operation {
            name: "packet_data_load8_abs_probe",
            opcode: Opcode::PacketDataLoad8Abs,
            origin: 6,
            width: 1,
            indirect: false,
        },
        Operation {
            name: "packet_data_load8_ind_probe",
            opcode: Opcode::PacketDataLoad8Ind,
            origin: 6,
            width: 1,
            indirect: true,
        },
        Operation {
            name: "packet_data_load16be_abs_probe",
            opcode: Opcode::PacketDataLoad16BeAbs,
            origin: 6,
            width: 2,
            indirect: false,
        },
        Operation {
            name: "packet_data_load16be_ind_probe",
            opcode: Opcode::PacketDataLoad16BeInd,
            origin: 6,
            width: 2,
            indirect: true,
        },
        Operation {
            name: "packet_data_load32be_abs_probe",
            opcode: Opcode::PacketDataLoad32BeAbs,
            origin: 6,
            width: 4,
            indirect: false,
        },
        Operation {
            name: "packet_data_load32be_ind_probe",
            opcode: Opcode::PacketDataLoad32BeInd,
            origin: 6,
            width: 4,
            indirect: true,
        },
        Operation {
            name: "packet_mac_load8_abs_probe",
            opcode: Opcode::PacketMacLoad8Abs,
            origin: 2,
            width: 1,
            indirect: false,
        },
        Operation {
            name: "packet_mac_load8_ind_probe",
            opcode: Opcode::PacketMacLoad8Ind,
            origin: 2,
            width: 1,
            indirect: true,
        },
        Operation {
            name: "packet_mac_load16be_abs_probe",
            opcode: Opcode::PacketMacLoad16BeAbs,
            origin: 2,
            width: 2,
            indirect: false,
        },
        Operation {
            name: "packet_mac_load16be_ind_probe",
            opcode: Opcode::PacketMacLoad16BeInd,
            origin: 2,
            width: 2,
            indirect: true,
        },
        Operation {
            name: "packet_mac_load32be_abs_probe",
            opcode: Opcode::PacketMacLoad32BeAbs,
            origin: 2,
            width: 4,
            indirect: false,
        },
        Operation {
            name: "packet_mac_load32be_ind_probe",
            opcode: Opcode::PacketMacLoad32BeInd,
            origin: 2,
            width: 4,
            indirect: true,
        },
        Operation {
            name: "packet_network_load8_abs_probe",
            opcode: Opcode::PacketNetworkLoad8Abs,
            origin: 8,
            width: 1,
            indirect: false,
        },
        Operation {
            name: "packet_network_load8_ind_probe",
            opcode: Opcode::PacketNetworkLoad8Ind,
            origin: 8,
            width: 1,
            indirect: true,
        },
        Operation {
            name: "packet_network_load16be_abs_probe",
            opcode: Opcode::PacketNetworkLoad16BeAbs,
            origin: 8,
            width: 2,
            indirect: false,
        },
        Operation {
            name: "packet_network_load16be_ind_probe",
            opcode: Opcode::PacketNetworkLoad16BeInd,
            origin: 8,
            width: 2,
            indirect: true,
        },
        Operation {
            name: "packet_network_load32be_abs_probe",
            opcode: Opcode::PacketNetworkLoad32BeAbs,
            origin: 8,
            width: 4,
            indirect: false,
        },
        Operation {
            name: "packet_network_load32be_ind_probe",
            opcode: Opcode::PacketNetworkLoad32BeInd,
            origin: 8,
            width: 4,
            indirect: true,
        },
    ]
}

/// This runs the actual compiler rather than substituting external packet
/// bindings. The metadata must match the selected compiler's packet core.
#[test]
#[ignore = "requires POLYTIME_PACKET_LLVM_RUSTC, POLYTIME_PACKET_LLVM_METADATA and POLYTIME_PACKET_LLVM_OUTPUT"]
fn actual_rust_packet_instructions_execute_after_both_llvm_levels() {
    let variable = |name| {
        PathBuf::from(
            std::env::var_os(name)
                .unwrap_or_else(|| panic!("{name} must be set")),
        )
    };
    let compiler = variable("POLYTIME_PACKET_LLVM_RUSTC");
    let metadata = variable("POLYTIME_PACKET_LLVM_METADATA");
    let output = variable("POLYTIME_PACKET_LLVM_OUTPUT");
    fs::create_dir_all(&output).unwrap();
    let source = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/packet.rs");
    let logical: Vec<u8> = BYTES.iter().chain(TAIL).copied().collect();
    let mut executions = 0;
    for rust_level in [0, 3] {
        let llvm = output.join(format!("packet-o{rust_level}.ll"));
        let compiled = Command::new(&compiler)
            .arg(&source)
            .args([
                "--edition=2024",
                "--crate-type=rlib",
                "--target=polyasm64-unknown-unknown",
                "-Zcodegen-backend=llvm",
                "-Cpanic=abort",
                "-Ccodegen-units=1",
                "--emit=llvm-ir",
            ])
            .arg(format!("-Copt-level={rust_level}"))
            .arg(format!(
                "--extern=core={}",
                metadata.join("libcore.rmeta").display()
            ))
            .arg(format!(
                "--extern=compiler_builtins={}",
                metadata.join("libcompiler_builtins.rmeta").display()
            ))
            .arg(format!("-Ldependency={}", metadata.display()))
            .arg("-o")
            .arg(&llvm)
            .env("TMPDIR", &output)
            .output()
            .unwrap();
        fs::write(
            output.join(format!("packet-o{rust_level}-compiler.log")),
            &compiled.stderr,
        )
        .unwrap();
        assert!(
            compiled.status.success(),
            "actual Rust compiler: {}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let ir = fs::read_to_string(&llvm).unwrap();
        for frontend_level in [0, 3] {
            let bytes = lower(Lower {
                source: &ir,
                level: frontend_level,
            });
            fs::write(
                output.join(format!(
                    "packet-rust{rust_level}-frontend{frontend_level}.poly"
                )),
                &bytes,
            )
            .unwrap();
            for operation in operations() {
                let selected = instructions(&bytes, operation.name);
                assert_eq!(
                    selected
                        .iter()
                        .filter(|opcode| **opcode == operation.opcode)
                        .count(),
                    1,
                    "{}: {selected:?}",
                    operation.name
                );
                assert!(
                    !selected.iter().any(|opcode| matches!(
                        opcode.operand_layout(),
                        OperandLayout::Record
                            | OperandLayout::OneRegisterRecord
                            | OperandLayout::TwoRegistersRecord
                            | OperandLayout::ThreeRegistersRecord
                            | OperandLayout::FourRegistersRecord
                            | OperandLayout::RegisterIndirect
                            | OperandLayout::SyscallId
                    )),
                    "{}: {selected:?}",
                    operation.name
                );
                let offsets: &[i64] = if operation.indirect {
                    &[
                        -9,
                        -1,
                        0,
                        3,
                        0x1_0000_0001,
                        -0x1_0000_0001,
                        i64::MIN,
                        i64::MAX,
                    ]
                } else {
                    &[-1]
                };
                for &offset in offsets {
                    let expected = (operation.origin as i64)
                        .checked_add(offset)
                        .and_then(|start| usize::try_from(start).ok())
                        .and_then(|start| {
                            start
                                .checked_add(operation.width)
                                .and_then(|end| logical.get(start..end))
                        })
                        .map(|bytes| {
                            bytes.iter().fold(0_u64, |value, byte| {
                                (value << 8) | u64::from(*byte)
                            })
                        })
                        .unwrap_or(0);
                    for shape in
                        [ShapeOptions::inert(), ShapeOptions::default()]
                    {
                        let lent = run(Run {
                            bytes: &bytes,
                            entry: operation.name,
                            arguments: &[
                                (Register::R0, CONTEXT.value),
                                (Register::R1, offset as u64),
                            ],
                            packet: Some(PACKET),
                            shape,
                        });
                        assert_eq!(
                            lent.registers[0], expected,
                            "{}, offset {offset}, rust O{rust_level}, frontend O{frontend_level}",
                            operation.name
                        );
                        executions += 1;
                    }
                }
                if operation.name.starts_with("packet_mac_") {
                    let lent = run(Run {
                        bytes: &bytes,
                        entry: operation.name,
                        arguments: &[
                            (Register::R0, CONTEXT.value),
                            (Register::R1, 0),
                        ],
                        packet: Some(Context {
                            mac_start: None,
                            ..PACKET
                        }),
                        shape: ShapeOptions::default(),
                    });
                    assert_eq!(lent.registers[0], 0);
                    executions += 1;
                }
            }
            for (entry, opcode) in [
                ("packet_data_start_probe", Opcode::PacketDataStart),
                ("packet_data_end_probe", Opcode::PacketDataEnd),
            ] {
                assert_eq!(
                    instructions(&bytes, entry)
                        .iter()
                        .filter(|selected| **selected == opcode)
                        .count(),
                    1
                );
            }
            for (entry, expected) in [
                ("packet_data_start_probe", STORAGE.value + 6),
                ("packet_data_end_probe", STORAGE.value + 8),
                ("packet_bytes_length", 2),
                ("minimum_displacement", 0),
                ("maximum_displacement", 0),
            ] {
                for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
                    let lent = run(Run {
                        bytes: &bytes,
                        entry,
                        arguments: &[(Register::R0, CONTEXT.value)],
                        packet: Some(PACKET),
                        shape,
                    });
                    assert_eq!(lent.registers[0], expected, "{entry}");
                    executions += 1;
                }
            }
            for (entry, argument, answer, observed) in [
                ("unused", -1_i64, 91, 22),
                ("unused", 0x1_0000_0001, 0, 11),
                ("nested", -1, 77, 33),
                ("nested", 0x1_0000_0001, 0, 11),
                ("conditional", 0, 91, 22),
                ("conditional", 1, 0, 11),
                ("repeated", 0, 91, 22),
                ("discarded", 0, 91, 22),
            ] {
                for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
                    let lent = run(Run {
                        bytes: &bytes,
                        entry,
                        arguments: &[
                            (Register::R0, CONTEXT.value),
                            (Register::R1, OBSERVED as u64),
                            (Register::R2, argument as u64),
                        ],
                        packet: Some(PACKET),
                        shape,
                    });
                    assert_eq!(
                        lent.registers[0], answer,
                        "{entry}, input {argument}, rust O{rust_level}, frontend O{frontend_level}"
                    );
                    assert_eq!(
                        u64::from_le_bytes(
                            lent.linear[OBSERVED..OBSERVED + 8]
                                .try_into()
                                .unwrap()
                        ),
                        observed,
                        "{entry}, rust O{rust_level}, frontend O{frontend_level}"
                    );
                    if entry == "repeated" {
                        assert_eq!(lent.lookups, 2);
                    }
                    if entry == "discarded" {
                        assert_eq!(lent.lookups, 20);
                    }
                    executions += 1;
                }
            }
        }
    }
    fs::write(output.join("execution-results.json"), format!("{{\"rust_levels\":[0,3],\"frontend_levels\":[0,3],\"packet_opcodes\":20,\"executions\":{executions},\"passed\":{executions},\"host_packet_bindings\":0}}\n")).unwrap();
}
