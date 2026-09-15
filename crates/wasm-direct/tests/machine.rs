//! The command-line machine ABI is exercised through the actual executable.

#![cfg(feature = "machine-targets")]

use polyasm_format::{
    bank::IntegerFile,
    executable::{
        AbiParam, DefinedFunction, Function, Image, InstructionRecord,
        InstructionStream, ScalarType,
    },
    operands::{self, OpCode},
    register::{Banked, Register},
};
use polytime_core::machine::{Emitter, Labeled};
use polytime_machine_polyasm::{PolyasmMachine, PolyasmMachineOptions, image};
use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
};

fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

struct Fixture<'a> {
    directory: &'a Path,
    name: &'a str,
    returns: &'a [ScalarType],
    rows: &'a [OpCode<'a>],
}

fn fixture(fixture: Fixture<'_>) -> PathBuf {
    let Fixture {
        directory,
        name,
        returns,
        rows,
    } = fixture;
    let mut machine =
        PolyasmMachine::<32, 4096, 128>::new(PolyasmMachineOptions {
            memory_bytes: 65536,
            ..PolyasmMachineOptions::default()
        });
    machine.open(0).unwrap();
    for (step, opcode) in (0_u32..).zip(rows) {
        machine.emit_label(Labeled { step }).unwrap();
        machine.emit(opcode).unwrap();
    }
    machine.close().unwrap();
    let source = directory.join(name).with_extension("poly");
    let emitted = image::image(&machine).unwrap();
    assert_eq!(emitted.functions().len(), 1);
    let function = &emitted.functions()[0];
    let records: Vec<_> = function
        .instructions()
        .map(|instruction| InstructionRecord {
            advance: instruction.advance(),
            opcode: instruction.opcode(),
            operand_offset: instruction.operand_offset(),
            operands: instruction.operands().to_vec(),
        })
        .collect();
    let mut declared = Image::empty(Some(0));
    declared.push_function(Function::defined(DefinedFunction {
        alignment: function.alignment(),
        call_conv: function.call_conv(),
        linkage: function.linkage(),
        name: function.name().to_owned(),
        params: function.params().to_vec(),
        relocations: function.relocations().to_vec(),
        returns: returns.iter().copied().map(AbiParam::normal).collect(),
        stream: InstructionStream::try_encoded(&records).unwrap(),
    }));
    std::fs::write(
        &source,
        image::envelope(&declared, machine.options().memory_bytes).unwrap(),
    )
    .unwrap();
    if let Some(directory) = std::env::var_os("WASM_DIRECT_TEST_FIXTURES") {
        let retained =
            PathBuf::from(directory).join(source.file_name().unwrap());
        std::fs::copy(&source, retained).unwrap();
    }
    source
}

struct Run<'a> {
    source: &'a Path,
    arguments: &'a [&'a str],
}

fn run(run: Run<'_>) -> Output {
    let Run { source, arguments } = run;
    // A caller can bind this test to an immutable, configuration-specific
    // executable instead of Cargo's shared output path.
    let executable = std::env::var_os("WASM_DIRECT_TEST_BINARY")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_wasm-direct").into());
    Command::new(executable)
        .env("WGPU_BACKEND", "vulkan")
        .args(arguments)
        .arg(source)
        .output()
        .unwrap()
}

fn success(output: Output) {
    assert!(
        output.status.success(),
        "status={:?}, stdout={}, stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn available(program: &str) -> bool {
    Command::new(program).arg("--version").output().is_ok()
}

#[test]
fn ubpf_frames_use_a_disjoint_stack_in_polyasm_and_raw_artifacts() {
    let directory = tempfile::tempdir().unwrap();
    let original = 0xfedc_ba98_7654_3210_u64;
    let extent = core::num::NonZeroU32::new(16);
    let source = fixture(Fixture {
        directory: directory.path(),
        name: "ubpf-disjoint-stack",
        returns: &[ScalarType::I64],
        rows: &[
            OpCode::PushFrameSave(operands::PushFrameSave {
                extent,
                preserved: 0,
            }),
            OpCode::Xconst64(operands::Xconst64 {
                into: integer(Register::R2),
                immediate: original.cast_signed(),
            }),
            OpCode::XmovFp(operands::XmovFp {
                into: integer(Register::R1),
            }),
            OpCode::XStore64LeO32(operands::XStore64LeO32 {
                value: integer(Register::R2),
                base: integer(Register::R1),
                displacement: 0,
            }),
            OpCode::XLoad64LeO32(operands::XLoad64LeO32 {
                value: integer(Register::R0),
                base: integer(Register::R1),
                displacement: 0,
            }),
            OpCode::PopFrameRestore(operands::PopFrameRestore {
                extent,
                preserved: 0,
            }),
            OpCode::Ret(operands::Ret {}),
        ],
    });
    let initial = vec![0xa5; 65536];
    let memory = directory.path().join("linear.bin");
    let output = directory.path().join("after.bin");
    std::fs::write(&memory, &initial).unwrap();
    success(run(Run {
        source: &source,
        arguments: &["build", "--machine", "ubpf"],
    }));
    let expected = format!("r0={original}");
    for input in [&source, &source.with_extension("bpf")] {
        let arguments = vec![
            "run",
            "--machine",
            "ubpf",
            "--machine-expect",
            &expected,
            "--machine-memory",
            memory.to_str().unwrap(),
            "--machine-memory-output",
            output.to_str().unwrap(),
        ];
        success(run(Run {
            source: input,
            arguments: &arguments,
        }));
        assert_eq!(std::fs::read(&output).unwrap(), initial);
    }
}

#[test]
fn ubpf_and_verilog_execute_and_check_actual_register_results() {
    let directory = tempfile::tempdir().unwrap();
    let source = fixture(Fixture {
        directory: directory.path(),
        name: "answer",
        returns: &[ScalarType::I64],
        rows: &[
            OpCode::Xconst32(operands::Xconst32 {
                into: integer(Register::R0),
                immediate: 42,
            }),
            OpCode::Ret(operands::Ret {}),
        ],
    });
    for machine in ["ubpf", "verilog"] {
        success(run(Run {
            source: &source,
            arguments: &[
                "run",
                "--machine",
                machine,
                "--machine-expect",
                "r0=42",
            ],
        }));
        assert!(
            !run(Run {
                source: &source,
                arguments: &[
                    "run",
                    "--machine",
                    machine,
                    "--machine-expect",
                    "r0=41",
                ]
            })
            .status
            .success()
        );
    }
}

#[test]
fn independent_bpf_packet_context_survives_artifact_roundtrips() {
    let directory = tempfile::tempdir().unwrap();
    let source = fixture(Fixture {
        directory: directory.path(),
        name: "ubpf-packet",
        returns: &[ScalarType::I64],
        rows: &[
            OpCode::PacketDataStart(operands::PacketDataStart {
                answer: integer(Register::R1),
                context: integer(Register::R0),
            }),
            OpCode::PacketDataEnd(operands::PacketDataEnd {
                answer: integer(Register::R2),
                context: integer(Register::R0),
            }),
            OpCode::PacketDataRange(operands::PacketDataRange {
                answer: integer(Register::R3),
                start: integer(Register::R1),
                end: integer(Register::R2),
                length: 14,
            }),
            OpCode::Xconst32(operands::Xconst32 {
                into: integer(Register::R0),
                immediate: 1,
            }),
            OpCode::BrIfNot(operands::BrIfNot {
                condition: integer(Register::R3),
                target: 6,
            }),
            OpCode::XLoad8U32O64(operands::XLoad8U32O64 {
                value: integer(Register::R0),
                base: integer(Register::R1),
                displacement: 13,
            }),
            OpCode::Ret(operands::Ret {}),
        ],
    });
    success(run(Run {
        source: &source,
        arguments: &["build", "--machine", "ubpf"],
    }));
    let artifact = source.with_extension("bpf");
    let packet = directory.path().join("packet.bin");
    let output = directory.path().join("returned.bin");
    for source in [&source, &artifact] {
        assert!(
            !run(Run {
                source,
                arguments: &["run", "--machine", "ubpf"],
            })
            .status
            .success()
        );
        for length in [0, 13, 14] {
            let bytes = vec![42; length];
            std::fs::write(&packet, &bytes).unwrap();
            let expected = if length == 14 { "r0=42" } else { "r0=1" };
            let mut arguments = vec![
                "run",
                "--machine",
                "ubpf",
                "--machine-packet",
                packet.to_str().unwrap(),
                "--machine-packet-output",
                output.to_str().unwrap(),
                "--machine-expect",
                expected,
            ];
            success(run(Run {
                source,
                arguments: &arguments,
            }));
            assert_eq!(std::fs::read(&output).unwrap(), bytes);
            #[cfg(feature = "bench")]
            {
                let measurements = directory.path().join("PERF.csv");
                let mut benchmarking = arguments.clone();
                benchmarking[0] = "bench";
                benchmarking.extend_from_slice(&[
                    "--sample-size",
                    "3",
                    "--machine-perf",
                    measurements.to_str().unwrap(),
                ]);
                success(run(Run {
                    source,
                    arguments: &benchmarking,
                }));
                assert_eq!(std::fs::read(&output).unwrap(), bytes);
            }
            arguments.extend_from_slice(&["--machine-register", "r0=0"]);
            assert!(
                !run(Run {
                    source,
                    arguments: &arguments
                })
                .status
                .success()
            );
        }
    }
}

#[test]
fn independent_bpf_artifacts_preserve_inputs_and_memory() {
    let directory = tempfile::tempdir().unwrap();
    let source = fixture(Fixture {
        directory: directory.path(),
        name: "ubpf-counter",
        returns: &[ScalarType::I64],
        rows: &[
            OpCode::XLoad64LeO64(operands::XLoad64LeO64 {
                value: integer(Register::R0),
                base: integer(Register::R1),
                displacement: 0,
            }),
            OpCode::Xadd64U8(operands::Xadd64U8 {
                into: integer(Register::R0),
                from: integer(Register::R0),
                immediate: 1,
            }),
            OpCode::XStore64LeO64(operands::XStore64LeO64 {
                value: integer(Register::R0),
                base: integer(Register::R1),
                displacement: 0,
            }),
            OpCode::Ret(operands::Ret {}),
        ],
    });
    success(run(Run {
        source: &source,
        arguments: &["build", "--machine", "ubpf"],
    }));
    let artifact = source.with_extension("bpf");
    let memory = directory.path().join("input.bin");
    let output = directory.path().join("output.bin");
    let mut bytes = [0; 16];
    bytes[8..].copy_from_slice(&41_u64.to_le_bytes());
    std::fs::write(&memory, bytes).unwrap();
    // Virtual input R1 already belongs to the native argument bank and stays
    // R1.
    let arguments = vec![
        "run",
        "--machine",
        "ubpf",
        "--machine-register",
        "r1=8",
        "--machine-expect",
        "r0=42",
        "--machine-memory",
        memory.to_str().unwrap(),
        "--machine-memory-output",
        output.to_str().unwrap(),
    ];
    success(run(Run {
        source: &artifact,
        arguments: &arguments,
    }));
    bytes[8..].copy_from_slice(&42_u64.to_le_bytes());
    let actual = std::fs::read(&output).unwrap();
    let artifact_bytes = std::fs::read(&artifact).unwrap();
    let decoded =
        polytime_machine_linux::Program::decode(&artifact_bytes).unwrap();
    let mut expected = decoded.linked_data().unwrap().bytes.clone();
    expected[..bytes.len()].copy_from_slice(&bytes);
    assert_eq!(actual.len(), expected.len());
    assert!(
        actual == expected,
        "the full owned window must preserve its prefix and tail"
    );
    success(run(Run {
        source: &source,
        arguments: &arguments,
    }));
    assert!(
        std::fs::read(&output).unwrap() == actual,
        "direct and artifact execution must save the same window"
    );
    #[cfg(feature = "bench")]
    for input in [&source, &artifact] {
        let measurements = directory.path().join("PERF.csv");
        let mut benchmarking = arguments.clone();
        benchmarking[0] = "bench";
        benchmarking.extend_from_slice(&[
            "--sample-size",
            "3",
            "--machine-perf",
            measurements.to_str().unwrap(),
        ]);
        success(run(Run {
            source: input,
            arguments: &benchmarking,
        }));
        assert!(
            std::fs::read(&output).unwrap() == expected,
            "each sample must restart from the initial memory"
        );
    }
    let malformed = directory.path().join("incomplete.bpf");
    let mut raw = std::fs::read(&artifact).unwrap();
    raw.pop();
    std::fs::write(&malformed, raw).unwrap();
    assert!(
        !run(Run {
            source: &malformed,
            arguments: &["run", "--machine", "ubpf"],
        })
        .status
        .success()
    );
}

#[test]
fn ubpf_and_verilog_apply_typed_initial_integer_registers() {
    let directory = tempfile::tempdir().unwrap();
    let source = fixture(Fixture {
        directory: directory.path(),
        name: "initial-registers",
        returns: &[ScalarType::I64],
        rows: &[
            OpCode::Xadd64(operands::Xadd64 {
                into: integer(Register::R0),
                lhs: integer(Register::R0),
                rhs: integer(Register::R1),
            }),
            OpCode::Ret(operands::Ret {}),
        ],
    });
    for machine in ["ubpf", "verilog"] {
        success(run(Run {
            source: &source,
            arguments: &[
                "run",
                "--machine",
                machine,
                "--machine-register",
                "r0=40",
                "--machine-register",
                "r1=2",
                "--machine-expect",
                "r0=42",
            ],
        }));
    }
}

#[test]
fn ubpf_binds_virtual_inputs_before_native_register_placement() {
    let directory = tempfile::tempdir().unwrap();
    let source = fixture(Fixture {
        directory: directory.path(),
        name: "virtual-inputs",
        returns: &[ScalarType::I64],
        rows: &[
            OpCode::Xadd64(operands::Xadd64 {
                into: integer(Register::R0),
                lhs: integer(Register::R12),
                rhs: integer(Register::R31),
            }),
            OpCode::Ret(operands::Ret {}),
        ],
    });
    success(run(Run {
        source: &source,
        arguments: &[
            "run",
            "--machine",
            "ubpf",
            "--machine-register",
            "r12=40",
            "--machine-register",
            "r31=2",
            "--machine-expect",
            "r0=42",
        ],
    }));
    success(run(Run {
        source: &source,
        arguments: &["build", "--machine", "ubpf"],
    }));
    success(run(Run {
        source: &source.with_extension("bpf"),
        arguments: &[
            "run",
            "--machine",
            "ubpf",
            "--machine-register",
            "r0=40",
            "--machine-register",
            "r1=2",
            "--machine-expect",
            "r0=42",
        ],
    }));
    assert!(
        !run(Run {
            source: &source,
            arguments: &[
                "run",
                "--machine",
                "ubpf",
                "--machine-register",
                "r0=40",
            ],
        })
        .status
        .success()
    );
}

#[test]
fn machine_builds_write_real_artifacts() {
    let directory = tempfile::tempdir().unwrap();
    let source = fixture(Fixture {
        directory: directory.path(),
        name: "answer",
        returns: &[ScalarType::I64],
        rows: &[
            OpCode::Xconst32(operands::Xconst32 {
                into: integer(Register::R0),
                immediate: 42,
            }),
            OpCode::Ret(operands::Ret {}),
        ],
    });
    for (machine, extension, expected) in [
        ("ebpf", "bpf", b"".as_slice()),
        ("xdp", "bpf", b"".as_slice()),
        ("ubpf", "bpf", b"".as_slice()),
        ("verilog", "v", b"module".as_slice()),
        ("ptx", "ptx", b".entry".as_slice()),
        ("dpu", "s", b"ret".as_slice()),
        ("shader", "wgsl", b"@compute".as_slice()),
    ] {
        success(run(Run {
            source: &source,
            arguments: &["build", "--machine", machine],
        }));
        let artifact = std::fs::read(source.with_extension(extension)).unwrap();
        assert!(!artifact.is_empty());
        if expected.is_empty() {
            let decoded =
                polytime_machine_linux::Program::decode(&artifact).unwrap();
            assert_eq!(decoded.instructions().last().unwrap().opcode, 0x95);
            if machine == "ubpf" {
                assert_eq!(decoded.linked_data().unwrap().bytes.len(), 65536);
            }
        } else {
            assert!(
                artifact
                    .windows(expected.len())
                    .any(|bytes| bytes == expected)
            );
        }
    }
}

#[test]
fn bpf_build_refuses_unbound_data_symbols_before_publishing() {
    use polyasm_format::executable::{CallingConvention, Data, Linkage};
    use polytime_machine_polyasm::{Body, OPERAND_OFFSET, RECORD_ALIGNMENT};

    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("symbolic.poly");
    let output = directory.path().join("symbolic.bpf");
    let mut body = Body::new(OPERAND_OFFSET);
    body.emit(&OpCode::DataAddress(operands::DataAddress {
        into: integer(Register::R0),
        target_index: 99,
        target_offset: 0,
    }))
    .unwrap();
    body.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    let emitted = body.finish().unwrap();
    let mut declared = Image::empty(Some(0));
    declared.push_function(Function::defined(DefinedFunction {
        alignment: RECORD_ALIGNMENT,
        call_conv: CallingConvention::Fast,
        linkage: Linkage::Export,
        name: "entry".to_owned(),
        params: Vec::new(),
        // Deliberately omit the symbol relocation: no linker placement
        // can justify the address field carried by this malformed body.
        relocations: Vec::new(),
        returns: vec![AbiParam::normal(ScalarType::I64)],
        stream: emitted.stream,
    }));
    declared.push_data(Data {
        alignment: Some(8),
        bytes: 42_u64.to_le_bytes().to_vec(),
        linkage: Linkage::Local,
        name: "answer".to_owned(),
        relocations: Vec::new(),
        tls: false,
        writable: true,
    });
    std::fs::write(&source, image::envelope(&declared, 65536).unwrap())
        .unwrap();
    for target in ["linux-ebpf", "xdp"] {
        for existing in [false, true] {
            if existing {
                std::fs::write(&output, b"previous artifact").unwrap();
            }
            let result = run(Run {
                source: &source,
                arguments: &[
                    "build",
                    "--machine",
                    target,
                    "--machine-output",
                    output.to_str().unwrap(),
                ],
            });
            assert!(!result.status.success(), "{result:?}");
            if existing {
                assert_eq!(
                    std::fs::read(&output).unwrap(),
                    b"previous artifact"
                );
                std::fs::remove_file(&output).unwrap();
            } else {
                assert!(!output.exists());
            }
        }
    }
}

#[test]
fn bpf_symbolic_data_uses_distinct_linked_objects_and_offsets() {
    use polyasm_format::executable::{CallingConvention, Data, Linkage};
    use polytime_machine_polyasm::{Body, OPERAND_OFFSET, RECORD_ALIGNMENT};

    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("symbol-offsets.poly");
    let mut body = Body::new(OPERAND_OFFSET);
    for opcode in [
        OpCode::DataAddress(operands::DataAddress {
            into: integer(Register::R1),
            target_index: 0,
            target_offset: 4,
        }),
        OpCode::XLoad32LeO64(operands::XLoad32LeO64 {
            value: integer(Register::R2),
            base: integer(Register::R1),
            displacement: 0,
        }),
        OpCode::DataAddress(operands::DataAddress {
            into: integer(Register::R1),
            target_index: 1,
            target_offset: 4,
        }),
        OpCode::XLoad32LeO64(operands::XLoad32LeO64 {
            value: integer(Register::R0),
            base: integer(Register::R1),
            displacement: 0,
        }),
        OpCode::Xadd32(operands::Xadd32 {
            into: integer(Register::R0),
            lhs: integer(Register::R0),
            rhs: integer(Register::R2),
        }),
        OpCode::XStore32LeO64(operands::XStore32LeO64 {
            value: integer(Register::R0),
            base: integer(Register::R1),
            displacement: 0,
        }),
        OpCode::Ret(operands::Ret {}),
    ] {
        body.emit(&opcode).unwrap();
    }
    let emitted = body.finish().unwrap();
    let mut declared = Image::empty(Some(0));
    declared.push_function(Function::defined(DefinedFunction {
        alignment: RECORD_ALIGNMENT,
        call_conv: CallingConvention::Fast,
        linkage: Linkage::Export,
        name: "entry".to_owned(),
        params: Vec::new(),
        relocations: emitted.relocations,
        returns: vec![AbiParam::normal(ScalarType::I64)],
        stream: emitted.stream,
    }));
    for (name, value) in [("seed", 40_u32), ("total", 2_u32)] {
        declared.push_data(Data {
            alignment: Some(8),
            bytes: [0xa5_u32.to_le_bytes(), value.to_le_bytes()].concat(),
            linkage: Linkage::Local,
            name: name.to_owned(),
            relocations: Vec::new(),
            tls: false,
            writable: true,
        });
    }
    let original = image::envelope(&declared, 65536).unwrap();
    std::fs::write(&source, &original).unwrap();
    for target in ["linux-ebpf", "xdp", "ubpf"] {
        success(run(Run {
            source: &source,
            arguments: &["build", "--machine", target],
        }));
        let artifact_path = source.with_extension("bpf");
        let artifact = std::fs::read(&artifact_path).unwrap();
        let decoded =
            polytime_machine_linux::Program::decode(&artifact).unwrap();
        let data = decoded.linked_data().unwrap();
        assert_eq!(&data.bytes[12..16], &40_u32.to_le_bytes());
        assert_eq!(&data.bytes[20..24], &2_u32.to_le_bytes());
        if target != "ubpf" {
            assert_eq!(
                data.relocations
                    .iter()
                    .map(|site| site.data_offset)
                    .collect::<Vec<_>>(),
                [12, 20]
            );
            continue;
        }
        assert!(data.relocations.is_empty());
        let mut expected = data.bytes.clone();
        expected[20..24].copy_from_slice(&42_u32.to_le_bytes());
        for input in [&source, &artifact_path] {
            let output = directory.path().join("memory.bin");
            success(run(Run {
                source: input,
                arguments: &[
                    "run",
                    "--machine",
                    "ubpf",
                    "--machine-expect",
                    "r0=42",
                    "--machine-memory-output",
                    output.to_str().unwrap(),
                ],
            }));
            assert_eq!(std::fs::read(output).unwrap(), expected);
        }
        assert_eq!(std::fs::read(artifact_path).unwrap(), artifact);
    }
    assert_eq!(std::fs::read(source).unwrap(), original);
}

#[test]
fn bpf_artifacts_preserve_linked_data_and_typed_address_sites() {
    use polyasm_format::executable::{
        self, CallingConvention, Data, Linkage, Opcode, OperandSite,
        Relocation, RelocationKind, RelocationTarget,
    };
    use polytime_core::portable::{container, link};
    use polytime_machine_polyasm::{Body, OPERAND_OFFSET, RECORD_ALIGNMENT};

    let directory = tempfile::tempdir().unwrap();
    for referenced in [false, true] {
        let mut rows = Vec::new();
        if referenced {
            rows.push(OpCode::Xpcadd(operands::Xpcadd {
                into: integer(Register::R1),
                address: 0,
            }));
            rows.push(OpCode::XLoad32LeO64(operands::XLoad32LeO64 {
                value: integer(Register::R0),
                base: integer(Register::R1),
                displacement: 0,
            }));
            rows.push(OpCode::Xadd32U8(operands::Xadd32U8 {
                into: integer(Register::R0),
                from: integer(Register::R0),
                immediate: 1,
            }));
            rows.push(OpCode::XStore32LeO64(operands::XStore32LeO64 {
                value: integer(Register::R0),
                base: integer(Register::R1),
                displacement: 0,
            }));
            rows.push(OpCode::Xpcadd(operands::Xpcadd {
                into: integer(Register::R2),
                address: 0,
            }));
            rows.push(OpCode::XLoad32LeO64(operands::XLoad32LeO64 {
                value: integer(Register::R0),
                base: integer(Register::R2),
                displacement: 0,
            }));
        } else {
            rows.push(OpCode::Xconst32(operands::Xconst32 {
                into: integer(Register::R0),
                immediate: 42,
            }));
        }
        rows.push(OpCode::Ret(operands::Ret {}));
        let source = directory
            .path()
            .join(if referenced {
                "data-address"
            } else {
                "unreferenced-data"
            })
            .with_extension("poly");
        // The executable linker owns data addresses; both Xpcadd operands
        // carry a PC-relative relocation to the same data object.
        let mut body = Body::new(OPERAND_OFFSET);
        for row in &rows {
            body.emit(row).unwrap();
        }
        let mut emitted = body.finish().unwrap();
        let mut place_offset = 0;
        for (index, instruction) in executable::instructions(
            emitted.stream.bytes(),
            emitted.stream.code_size(),
        )
        .unwrap()
        .enumerate()
        {
            if instruction.opcode() == Opcode::Xpcadd {
                emitted.relocations.push(Relocation {
                    addend: 0,
                    kind: RelocationKind::PcRelative32,
                    name: "answer".to_owned(),
                    offset: emitted
                        .stream
                        .operand_wire_offset(OperandSite {
                            instruction: index,
                            operand: 1,
                        })
                        .unwrap(),
                    place_offset,
                    target: RelocationTarget::Data,
                    target_index: 0,
                    target_offset: 0,
                });
            }
            place_offset += u32::from(instruction.advance());
        }
        let definition = DefinedFunction {
            alignment: RECORD_ALIGNMENT,
            call_conv: CallingConvention::Fast,
            linkage: Linkage::Export,
            name: "entry".to_owned(),
            params: Vec::new(),
            relocations: emitted.relocations,
            returns: vec![AbiParam::normal(ScalarType::I64)],
            stream: emitted.stream,
        };
        if referenced {
            let mut missing = Image::empty(Some(0));
            missing.push_function(Function::defined(DefinedFunction {
                relocations: Vec::new(),
                ..definition.clone()
            }));
            std::fs::write(&source, image::envelope(&missing, 65536).unwrap())
                .unwrap();
            assert!(
                !run(Run {
                    source: &source,
                    arguments: &["build", "--machine", "linux-ebpf"],
                })
                .status
                .success()
            );
            assert!(!source.with_extension("bpf").exists());
        }
        let mut declared = Image::empty(Some(0));
        declared.push_function(Function::defined(definition));
        declared.push_data(Data {
            alignment: Some(8),
            bytes: 42_u64.to_le_bytes().to_vec(),
            linkage: Linkage::Local,
            name: "answer".to_owned(),
            relocations: Vec::new(),
            tls: false,
            writable: true,
        });
        let bytes = image::envelope(&declared, 65536).unwrap();
        let opened = container::decode(&bytes).unwrap();
        let linked = link::link(link::Linkable {
            sections: &opened.sections,
            header: opened.header,
            heap_end: polytime_core::geometry::stack_base(),
        })
        .unwrap();
        assert_eq!(&linked.data[8..16], &42_u64.to_le_bytes());
        std::fs::write(&source, &bytes).unwrap();
        for target in ["linux-ebpf", "xdp", "ubpf"] {
            success(run(Run {
                source: &source,
                arguments: &["build", "--machine", target],
            }));
            let artifact = std::fs::read(source.with_extension("bpf")).unwrap();
            assert!(artifact.starts_with(b"\x7fELF"));
            let decoded =
                polytime_machine_linux::Program::decode(&artifact).unwrap();
            let data = decoded.linked_data().unwrap();
            if target == "ubpf" {
                assert_eq!(data.bytes.len(), 65536);
                assert_eq!(&data.bytes[..linked.data.len()], &linked.data);
                assert!(
                    data.bytes[linked.data.len()..]
                        .iter()
                        .all(|&byte| byte == 0)
                );
                assert!(data.relocations.is_empty());
            } else {
                assert_eq!(data.bytes, linked.data);
                assert_eq!(data.relocations.len(), 2 * usize::from(referenced));
                if referenced {
                    assert!(
                        !run(Run {
                            source: &source.with_extension("bpf"),
                            arguments: &["run", "--machine", "ubpf"],
                        })
                        .status
                        .success()
                    );
                }
            }
            for relocation in &data.relocations {
                assert_eq!(relocation.data_offset, 8);
                let pair =
                    &decoded.instructions()[relocation.instruction..][..2];
                assert_eq!(pair[0].opcode, 0x18);
                assert_eq!(pair[0].source(), 0);
                assert_eq!(pair[0].immediate, 0);
                assert_eq!(pair[1], polytime_machine_ebpf::Insn::EMPTY);
            }
            assert_eq!(decoded.encode(), artifact);
            if target == "ubpf" {
                for input in [&source, &source.with_extension("bpf")] {
                    success(run(Run {
                        source: input,
                        arguments: &[
                            "run",
                            "--machine",
                            target,
                            "--machine-expect",
                            if referenced { "r0=43" } else { "r0=42" },
                        ],
                    }));
                    // A short explicit prefix must not truncate the stored
                    // allocation or erase its initialized data at offset 8.
                    let prefix = directory.path().join("prefix.bin");
                    std::fs::write(&prefix, [0_u8; 8]).unwrap();
                    success(run(Run {
                        source: input,
                        arguments: &[
                            "run",
                            "--machine",
                            target,
                            "--machine-memory",
                            prefix.to_str().unwrap(),
                            "--machine-expect",
                            if referenced { "r0=43" } else { "r0=42" },
                        ],
                    }));
                }
                continue;
            }
            // Both address sites must refer to the same initialized allocation.
            // Each CLI invocation owns a fresh load; no sample reset is
            // implied.
            #[cfg(target_os = "linux")]
            for input in [&source, &source.with_extension("bpf")] {
                success(
                    Command::new("sudo")
                        .args([
                            "-n",
                            env!("CARGO_BIN_EXE_wasm-direct"),
                            "run",
                            "--machine",
                            target,
                            "--machine-expect",
                            if referenced { "r0=43" } else { "r0=42" },
                        ])
                        .arg(input)
                        .output()
                        .unwrap(),
                );
            }
        }
    }
}

#[test]
fn dpu_runs_real_aarch64_code_in_qemu() {
    if ![
        "aarch64-linux-gnu-as",
        "aarch64-linux-gnu-ld",
        "qemu-aarch64",
    ]
    .into_iter()
    .all(available)
    {
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let source = fixture(Fixture {
        directory: directory.path(),
        name: "dpu-answer",
        returns: &[ScalarType::I64],
        rows: &[
            OpCode::Xconst32(operands::Xconst32 {
                into: integer(Register::R0),
                immediate: 42,
            }),
            OpCode::Ret(operands::Ret {}),
        ],
    });
    success(run(Run {
        source: &source,
        arguments: &["run", "--machine", "dpu", "--machine-expect-exit", "42"],
    }));
    #[cfg(feature = "bench")]
    {
        let measurements = directory.path().join("PERF.csv");
        success(run(Run {
            source: &source,
            arguments: &[
                "bench",
                "--machine",
                "dpu",
                "--machine-expect-exit",
                "42",
                "--sample-size",
                "3",
                "--machine-perf",
                measurements.to_str().unwrap(),
            ],
        }));
        let csv = std::fs::read_to_string(measurements).unwrap();
        let mut lines = csv.lines();
        let header: Vec<_> = lines.next().unwrap().split(',').collect();
        let row: Vec<_> = lines.next().unwrap().split(',').collect();
        assert_eq!(row.len(), header.len());
        assert_eq!(
            row[header
                .iter()
                .position(|column| *column == "samples")
                .unwrap()],
            "3"
        );
        assert!(lines.next().is_none());
    }
}

#[test]
fn dpu_qemu_owns_deadlines_and_refuses_conflicting_runner_options() {
    assert!(
        [
            "aarch64-linux-gnu-as",
            "aarch64-linux-gnu-ld",
            "qemu-aarch64",
        ]
        .into_iter()
        .all(available),
        "DPU execution requires the AArch64 assembler, linker and QEMU"
    );
    let directory = tempfile::tempdir().unwrap();
    let source = fixture(Fixture {
        directory: directory.path(),
        name: "dpu-infinite-loop",
        returns: &[],
        rows: &[
            OpCode::Jump(operands::Jump { target: 0 }),
            OpCode::Ret(operands::Ret {}),
        ],
    });
    let started = std::time::Instant::now();
    let output = run(Run {
        source: &source,
        arguments: &["run", "--machine", "dpu", "--machine-timeout-ms", "100"],
    });
    assert!(!output.status.success());
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
    #[cfg(feature = "tracing")]
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("TimedOut")
            || String::from_utf8_lossy(&output.stderr).contains("TimedOut"),
        "timeout diagnostic: {output:?}"
    );

    for arguments in [
        &[
            "run",
            "--machine",
            "dpu",
            "--machine-device-runner",
            "/usr/bin/true",
            "--machine-expect-exit",
            "42",
        ][..],
        &[
            "run",
            "--machine",
            "dpu",
            "--machine-executor",
            "qemu-system",
        ],
    ] {
        assert!(
            !run(Run {
                source: &source,
                arguments,
            })
            .status
            .success()
        );
    }
}

#[test]
fn p4_build_and_run_cross_explicit_compiler_and_switch_boundaries() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("filter.p4");
    std::fs::write(&source, "// vendor compiler fixture\n").unwrap();
    success(run(Run {
        source: &source,
        arguments: &[
            "build",
            "--machine",
            "p4",
            "--machine-device-compiler",
            "/bin/cp",
        ],
    }));
    let pipeline = source.with_extension("json");
    assert_eq!(
        std::fs::read_to_string(&pipeline).unwrap(),
        "// vendor compiler fixture\n"
    );
    success(run(Run {
        source: &pipeline,
        arguments: &[
            "run",
            "--machine",
            "p4",
            "--machine-device-runner",
            "/usr/bin/test",
            "--machine-device-runner-arg=-s",
            "--machine-device-place",
            "bare-metal",
        ],
    }));
}

#[cfg(unix)]
#[test]
fn ptx_is_assembled_and_crosses_an_inventory_checked_cuda_launcher() {
    use std::os::unix::fs::PermissionsExt;

    if !available("ptxas") {
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let inventory = directory.path().join("nvidia-smi");
    std::fs::write(
        &inventory,
        "#!/bin/sh\nprintf '0, Test CUDA Device, 7.0, 16384\\n'\n",
    )
    .unwrap();
    std::fs::set_permissions(
        &inventory,
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let source = fixture(Fixture {
        directory: directory.path(),
        name: "cuda-answer",
        returns: &[ScalarType::I64],
        rows: &[
            OpCode::Xconst32(operands::Xconst32 {
                into: integer(Register::R0),
                immediate: 42,
            }),
            OpCode::Ret(operands::Ret {}),
        ],
    });
    success(run(Run {
        source: &source,
        arguments: &["build", "--machine", "cuda"],
    }));
    let cubin = std::fs::read(source.with_extension("cubin")).unwrap();
    assert_eq!(&cubin[..4], b"\x7fELF");
    for machine in ["ptx", "gpu"] {
        success(run(Run {
            source: &source,
            arguments: &[
                "run",
                "--machine",
                machine,
                "--machine-nvidia-smi",
                inventory.to_str().unwrap(),
                "--machine-device-runner",
                "/bin/true",
            ],
        }));
    }
    assert!(
        !run(Run {
            source: &source,
            arguments: &["run", "--machine", "cuda"],
        })
        .status
        .success()
    );
}

#[test]
fn fpga_build_and_run_reach_synthesis_bitstream_and_programmer_boundaries() {
    if !available("yosys") {
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let source = fixture(Fixture {
        directory: directory.path(),
        name: "fpga-answer",
        returns: &[ScalarType::I64],
        rows: &[
            OpCode::Xconst32(operands::Xconst32 {
                into: integer(Register::R0),
                immediate: 42,
            }),
            OpCode::Ret(operands::Ret {}),
        ],
    });
    success(run(Run {
        source: &source,
        arguments: &[
            "build",
            "--machine",
            "fpga-atomics",
            "--machine-device-compiler",
            "/bin/cp",
        ],
    }));
    assert!(
        !std::fs::read(source.with_extension("bit"))
            .unwrap()
            .is_empty()
    );
    success(run(Run {
        source: &source,
        arguments: &[
            "run",
            "--machine",
            "fpga",
            "--machine-device-compiler",
            "/bin/cp",
            "--machine-device-runner",
            "/usr/bin/test",
            "--machine-device-runner-arg=-s",
            "--machine-device-place",
            "bare-metal",
        ],
    }));
}

#[test]
fn shader_dispatch_checks_the_values_returned_from_wgpu() {
    let directory = tempfile::tempdir().unwrap();
    let source = fixture(Fixture {
        directory: directory.path(),
        name: "addition",
        returns: &[ScalarType::I64],
        rows: &[
            OpCode::Xadd32(operands::Xadd32 {
                into: integer(Register::R0),
                lhs: integer(Register::R0),
                rhs: integer(Register::R1),
            }),
            OpCode::Ret(operands::Ret {}),
        ],
    });
    success(run(Run {
        source: &source,
        arguments: &[
            "run",
            "--machine",
            "shader",
            "--shader-fallback-adapter",
            "--shader-invocations",
            "257",
            "--machine-register",
            "r0=4294967295",
            "--machine-register",
            "r1=43",
            "--machine-expect",
            "r0=42",
        ],
    }));
    success(run(Run {
        source: &source,
        arguments: &[
            "build",
            "--machine",
            "shader",
            "--shader-workgroup-size",
            "32",
        ],
    }));
    success(run(Run {
        source: &source.with_extension("wgsl"),
        arguments: &[
            "run",
            "--machine",
            "shader",
            "--shader-fallback-adapter",
            "--shader-invocations",
            "257",
            "--machine-register",
            "r0=4294967295",
            "--machine-register",
            "r1=43",
            "--machine-expect",
            "r0=42",
        ],
    }));
    assert!(
        !run(Run {
            source: &source,
            arguments: &[
                "run",
                "--machine",
                "shader",
                "--shader-fallback-adapter",
                "--machine-expect",
                "r0=42",
            ]
        })
        .status
        .success()
    );
}

#[test]
fn shader_artifacts_preserve_full_width_inputs_and_private_slots() {
    let directory = tempfile::tempdir().unwrap();
    let original = 0xfedc_ba98_7654_002a_u64;
    let slot = polyasm_format::spill::Slot { index: u16::MAX };
    let source = fixture(Fixture {
        directory: directory.path(),
        name: "shader-bswap-private",
        returns: &[ScalarType::I64],
        rows: &[
            OpCode::XSpill64(operands::XSpill64 {
                slot,
                value: integer(Register::R0),
            }),
            OpCode::Bswap16(operands::Bswap16 {
                into: integer(Register::R0),
                from: integer(Register::R0),
            }),
            OpCode::XRestore64(operands::XRestore64 {
                answer: integer(Register::R1),
                slot,
            }),
            OpCode::Bswap64(operands::Bswap64 {
                into: integer(Register::R2),
                from: integer(Register::R1),
            }),
            OpCode::Ret(operands::Ret {}),
        ],
    });
    success(run(Run {
        source: &source,
        arguments: &["build", "--machine", "shader"],
    }));
    let initial = format!("r0={original}");
    let restored = format!("r1={original}");
    let reversed = format!("r2={}", original.swap_bytes());
    let truncated = format!("r1={}", original as u32);
    for input in [&source, &source.with_extension("wgsl")] {
        success(run(Run {
            source: input,
            arguments: &[
                "run",
                "--machine",
                "shader",
                "--shader-fallback-adapter",
                "--shader-invocations",
                "257",
                "--machine-register",
                &initial,
                "--machine-expect",
                "r0=10752",
                "--machine-expect",
                &restored,
                "--machine-expect",
                &reversed,
            ],
        }));
        assert!(
            !run(Run {
                source: input,
                arguments: &[
                    "run",
                    "--machine",
                    "shader",
                    "--shader-fallback-adapter",
                    "--machine-register",
                    &initial,
                    "--machine-expect",
                    &truncated,
                ],
            })
            .status
            .success()
        );
    }
}

#[cfg(feature = "polyverse")]
#[test]
fn polyverse_jit_and_aot_present_real_frames() {
    use polyasm_format::bank::FloatFile;
    let directory = tempfile::tempdir().unwrap();
    let source = fixture(Fixture {
        directory: directory.path(),
        name: "gradient",
        returns: &[ScalarType::F32],
        rows: &[
            OpCode::Fmul32(operands::Fmul32 {
                into: Banked {
                    register: Register::R0,
                    file: FloatFile,
                },
                lhs: Banked {
                    register: Register::R0,
                    file: FloatFile,
                },
                rhs: Banked {
                    register: Register::R0,
                    file: FloatFile,
                },
            }),
            OpCode::Ret(operands::Ret {}),
        ],
    });
    success(run(Run {
        source: &source,
        arguments: &["build", "--gui"],
    }));
    let artifact = source.with_extension("wgsl");
    assert!(
        std::fs::read_to_string(&artifact)
            .unwrap()
            .contains("@fragment")
    );
    for input in [&source, &artifact] {
        let output = Command::new("xvfb-run")
            .args([
                "-a",
                env!("CARGO_BIN_EXE_wasm-direct"),
                "run",
                "--gui-engine",
                "polyverse",
                "--gui-frames",
                "2",
                "--gui-width",
                "64",
                "--gui-height",
                "64",
                "--gui-fallback-adapter",
            ])
            .env("WGPU_BACKEND", "vulkan")
            .arg(input)
            .output()
            .unwrap();
        success(output);
    }
}

#[test]
fn atomic_execution_changes_the_memory_that_the_cli_saves() {
    let directory = tempfile::tempdir().unwrap();
    let source = fixture(Fixture {
        directory: directory.path(),
        name: "atomic",
        returns: &[ScalarType::I64],
        rows: &[
            OpCode::Xconst64(operands::Xconst64 {
                into: integer(Register::R2),
                immediate: 1,
            }),
            OpCode::AtomicAddI64Little(operands::AtomicAddI64Little {
                into: integer(Register::R0),
                base: integer(Register::R1),
                displacement: 0,
                operand: integer(Register::R2),
            }),
            OpCode::Ret(operands::Ret {}),
        ],
    });
    let input = directory.path().join("input.bin");
    let output = directory.path().join("output.bin");
    std::fs::write(&input, 7_u64.to_le_bytes()).unwrap();
    for machine in ["ubpf", "verilog"] {
        success(run(Run {
            source: &source,
            arguments: &[
                "run",
                "--machine",
                machine,
                "--machine-expect",
                "r0=7",
                "--machine-memory",
                input.to_str().unwrap(),
                "--machine-memory-output",
                output.to_str().unwrap(),
            ],
        }));
        let changed = std::fs::read(&output).unwrap();
        assert_eq!(&changed[..8], &8_u64.to_le_bytes());
    }
}

#[test]
fn run_rejects_an_incorrect_expected_result() {
    let directory = tempfile::tempdir().unwrap();
    let source = fixture(Fixture {
        directory: directory.path(),
        name: "answer",
        returns: &[ScalarType::I64],
        rows: &[
            OpCode::Xconst32(operands::Xconst32 {
                into: integer(Register::R0),
                immediate: 42,
            }),
            OpCode::Ret(operands::Ret {}),
        ],
    });
    for machine in ["ubpf", "verilog"] {
        success(run(Run {
            source: &source,
            arguments: &[
                "run",
                "--machine",
                machine,
                "--machine-expect",
                "r0=42",
            ],
        }));
        assert!(
            !run(Run {
                source: &source,
                arguments: &[
                    "run",
                    "--machine",
                    machine,
                    "--machine-expect",
                    "r0=41"
                ],
            })
            .status
            .success()
        );
    }
    assert!(!directory.path().join("PERF.csv").exists());
    assert!(!directory.path().join("criterion").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn linux_bpf_allocates_full_width_values_before_native_emission() {
    let directory = tempfile::tempdir().unwrap();
    let registers = [
        Register::R12,
        Register::R13,
        Register::R14,
        Register::R15,
        Register::R16,
        Register::R17,
        Register::R18,
        Register::R19,
        Register::R20,
        Register::R21,
        Register::R22,
        Register::R23,
    ];
    let mut rows = Vec::new();
    for (index, register) in registers.into_iter().enumerate() {
        rows.push(OpCode::Xconst64(operands::Xconst64 {
            into: integer(register),
            immediate: (1_i64 << 32) | (index as i64 + 1),
        }));
    }
    rows.push(OpCode::Xconst64(operands::Xconst64 {
        into: integer(Register::R0),
        immediate: 0,
    }));
    for register in registers {
        rows.push(OpCode::Xadd64(operands::Xadd64 {
            into: integer(Register::R0),
            lhs: integer(Register::R0),
            rhs: integer(register),
        }));
    }
    rows.extend([
        OpCode::Xshr64UU6(operands::Xshr64UU6 {
            into: integer(Register::R1),
            from: integer(Register::R0),
            by: 32,
        }),
        OpCode::Xadd32(operands::Xadd32 {
            into: integer(Register::R0),
            lhs: integer(Register::R0),
            rhs: integer(Register::R1),
        }),
        OpCode::Ret(operands::Ret {}),
    ]);
    let source = fixture(Fixture {
        directory: directory.path(),
        name: "native-pressure",
        returns: &[ScalarType::I64],
        rows: &rows,
    });
    let artifact = source.with_extension("bpf");
    for target in ["linux-ebpf", "ubpf"] {
        success(run(Run {
            source: &source,
            arguments: &["build", "--machine", target],
        }));
        for input in [&source, &artifact] {
            success(
                Command::new("sudo")
                    .args([
                        "-n",
                        env!("CARGO_BIN_EXE_wasm-direct"),
                        "run",
                        "--machine",
                        target,
                        "--machine-expect",
                        "r0=90",
                    ])
                    .arg(input)
                    .output()
                    .unwrap(),
            );
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn linux_xdp_loads_the_emitted_program_and_checks_the_kernel_result() {
    let directory = tempfile::tempdir().unwrap();
    let source = fixture(Fixture {
        directory: directory.path(),
        name: "xdp-pass",
        returns: &[ScalarType::I64],
        rows: &[
            OpCode::Xconst32(operands::Xconst32 {
                into: integer(Register::R0),
                immediate: 2,
            }),
            OpCode::Ret(operands::Ret {}),
        ],
    });
    success(run(Run {
        source: &source,
        arguments: &["build", "--machine", "xdp"],
    }));
    let artifact = source.with_extension("bpf");
    for input in [&source, &artifact] {
        for machine in ["xdp", "linux-ebpf"] {
            success(
                Command::new("sudo")
                    .args([
                        "-n",
                        env!("CARGO_BIN_EXE_wasm-direct"),
                        "run",
                        "--machine",
                        machine,
                        "--machine-expect",
                        "r0=2",
                    ])
                    .arg(input)
                    .output()
                    .unwrap(),
            );
        }
    }
    assert!(
        !run(Run {
            source: &artifact,
            arguments: &["run", "--machine", "xdp", "--machine-record", "0"],
        })
        .status
        .success()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn cpu_polyasm_and_elf_preserve_full_width_byte_reversal_and_private_slots() {
    let directory = tempfile::tempdir().unwrap();
    let original = 0xfedc_ba98_7654_002a_u64;
    let slot = polyasm_format::spill::Slot { index: u16::MAX };
    let source = fixture(Fixture {
        directory: directory.path(),
        name: "cpu-bswap-private",
        returns: &[ScalarType::I64],
        rows: &[
            OpCode::Xconst64(operands::Xconst64 {
                into: integer(Register::R1),
                immediate: original.cast_signed(),
            }),
            OpCode::XSpill64(operands::XSpill64 {
                slot,
                value: integer(Register::R1),
            }),
            OpCode::Bswap16(operands::Bswap16 {
                into: integer(Register::R1),
                from: integer(Register::R1),
            }),
            OpCode::Xconst64(operands::Xconst64 {
                into: integer(Register::R2),
                immediate: 0x2a00,
            }),
            OpCode::Xeq64(operands::Xeq64 {
                into: integer(Register::R0),
                lhs: integer(Register::R1),
                rhs: integer(Register::R2),
            }),
            OpCode::BrIfNot(operands::BrIfNot {
                condition: integer(Register::R0),
                target: 12,
            }),
            OpCode::XRestore64(operands::XRestore64 {
                answer: integer(Register::R3),
                slot,
            }),
            OpCode::Xconst64(operands::Xconst64 {
                into: integer(Register::R4),
                immediate: original.cast_signed(),
            }),
            OpCode::Xeq64(operands::Xeq64 {
                into: integer(Register::R0),
                lhs: integer(Register::R3),
                rhs: integer(Register::R4),
            }),
            OpCode::BrIfNot(operands::BrIfNot {
                condition: integer(Register::R0),
                target: 12,
            }),
            OpCode::Xconst32(operands::Xconst32 {
                into: integer(Register::R0),
                immediate: 42,
            }),
            OpCode::Ret(operands::Ret {}),
            OpCode::Xconst32(operands::Xconst32 {
                into: integer(Register::R0),
                immediate: 99,
            }),
            OpCode::Ret(operands::Ret {}),
        ],
    });
    for machine in ["x86_64", "aarch64", "rv64"] {
        success(run(Run {
            source: &source,
            arguments: &["build", "--machine", machine],
        }));
        let artifact = source.with_extension("elf");
        for input in [&source, &artifact] {
            success(run(Run {
                source: input,
                arguments: &[
                    "run",
                    "--machine",
                    machine,
                    "--machine-expect-exit",
                    "42",
                ],
            }));
            assert!(
                !run(Run {
                    source: input,
                    arguments: &[
                        "run",
                        "--machine",
                        machine,
                        "--machine-expect-exit",
                        "41",
                    ],
                })
                .status
                .success()
            );
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn cpu_elf_inputs_reject_invalid_headers_and_architecture_before_launch() {
    let directory = tempfile::tempdir().unwrap();
    let source = fixture(Fixture {
        directory: directory.path(),
        name: "elf-input",
        returns: &[ScalarType::I64],
        rows: &[
            OpCode::Xconst64(operands::Xconst64 {
                into: integer(Register::R0),
                immediate: 42,
            }),
            OpCode::Ret(operands::Ret {}),
        ],
    });
    let mut accepted = Vec::new();
    for machine in ["x86_64", "aarch64", "rv64"] {
        let image = directory.path().join(machine).with_extension("elf");
        success(run(Run {
            source: &source,
            arguments: &[
                "build",
                "--machine",
                machine,
                "--machine-output",
                image.to_str().unwrap(),
            ],
        }));
        let original = std::fs::read(&image).unwrap();
        success(run(Run {
            source: &image,
            arguments: &[
                "run",
                "--machine",
                machine,
                "--machine-expect-exit",
                "42",
            ],
        }));
        let mut cases = Vec::new();
        for (name, offset, value) in [
            ("magic", 0, 0),
            ("class32", 4, 1),
            ("big-endian", 5, 2),
            ("identity-version", 6, 0),
            ("no-type", 16, 0),
            ("relocatable", 16, 1),
            ("core-dump", 16, 4),
            ("header-version", 20, 0),
            ("header-size", 52, 0),
        ] {
            let mut bytes = original.clone();
            bytes[offset] = value;
            cases.push((name, bytes, machine));
        }
        for size in [0, 4, 19, 20, 63] {
            cases.push(("truncated", original[..size].to_vec(), machine));
        }
        for other in ["x86_64", "aarch64", "rv64"] {
            if other != machine {
                cases.push(("architecture", original.clone(), other));
            }
        }
        for (name, bytes, target) in cases {
            let input = directory.path().join("input.raw");
            let stdout = directory.path().join("stdout");
            std::fs::write(&input, &bytes).unwrap();
            std::fs::write(&stdout, b"previous output").unwrap();
            let output = run(Run {
                source: &input,
                arguments: &[
                    "run",
                    "--machine",
                    target,
                    "--machine-runner",
                    "/usr/bin/true",
                    "--machine-stdout",
                    stdout.to_str().unwrap(),
                ],
            });
            if output.status.success() {
                accepted
                    .push(format!("{machine}/{target}/{name}/{}", bytes.len()));
            } else {
                assert_eq!(std::fs::read(&stdout).unwrap(), b"previous output");
                #[cfg(feature = "tracing")]
                if name == "architecture" {
                    assert!(
                        format!(
                            "{}{}",
                            String::from_utf8_lossy(&output.stdout),
                            String::from_utf8_lossy(&output.stderr)
                        )
                        .contains("does not match")
                    );
                }
            }
            assert_eq!(std::fs::read(input).unwrap(), bytes);
        }
        assert_eq!(std::fs::read(image).unwrap(), original);
    }
    assert!(
        accepted.is_empty(),
        "invalid ELF reached the runner: {accepted:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn cpu_elf_inputs_preserve_native_position_independent_execution() {
    let machine = match std::env::consts::ARCH {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        "riscv64" => "rv64",
        _ => return,
    };
    let source = Path::new("/usr/bin/true");
    let original = std::fs::read(source).unwrap();
    assert_eq!(u16::from_le_bytes([original[16], original[17]]), 3);
    for executor in ["native", "qemu-user"] {
        success(run(Run {
            source,
            arguments: &[
                "run",
                "--machine",
                machine,
                "--machine-executor",
                executor,
            ],
        }));
    }
    assert_eq!(std::fs::read(source).unwrap(), original);
}

#[cfg(target_os = "linux")]
#[test]
fn qemu_cpu_targets_execute_their_own_elf_instructions() {
    struct Cpu<'a> {
        machine: &'a str,
        target: &'a str,
        linker: &'a str,
        assembly: &'a str,
    }
    for cpu in [
        Cpu {
            machine: "x86_64",
            target: "x86_64-unknown-linux-gnu",
            linker: "x86_64-linux-gnu-gcc",
            assembly: ".global _start\n_start:\nmov eax,60\nmov edi,42\nsyscall",
        },
        Cpu {
            machine: "aarch64",
            target: "aarch64-unknown-linux-gnu",
            linker: "aarch64-linux-gnu-gcc",
            assembly: ".global _start\n_start:\nmov x0,#42\nmov x8,#93\nsvc #0",
        },
        Cpu {
            machine: "rv64",
            target: "riscv64gc-unknown-linux-gnu",
            linker: "riscv64-linux-gnu-gcc",
            assembly: ".global _start\n_start:\nli a0,42\nli a7,93\necall",
        },
    ] {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("guest.rs");
        let image = directory.path().join("guest.elf");
        std::fs::write(&source, format!("#![no_std]\n#![no_main]\ncore::arch::global_asm!({:?});\n#[panic_handler]\nfn panic(_: &core::panic::PanicInfo<'_>) -> ! {{ loop {{ core::hint::spin_loop(); }} }}", cpu.assembly)).unwrap();
        success(
            Command::new("rustc")
                .arg(source)
                .args([
                    "--edition=2024",
                    "--target",
                    cpu.target,
                    "-C",
                    "panic=abort",
                    "-C",
                    "relocation-model=static",
                    "-C",
                    "opt-level=2",
                ])
                .args([
                    "-C",
                    &format!("linker={}", cpu.linker),
                    "-C",
                    "link-arg=-nostdlib",
                    "-C",
                    "link-arg=-static",
                    "-C",
                    "link-arg=-no-pie",
                ])
                .arg("-o")
                .arg(&image)
                .output()
                .unwrap(),
        );
        success(run(Run {
            source: &image,
            arguments: &[
                "run",
                "--machine",
                cpu.machine,
                "--machine-expect-exit",
                "42",
            ],
        }));
        assert!(
            !run(Run {
                source: &image,
                arguments: &[
                    "run",
                    "--machine",
                    cpu.machine,
                    "--machine-expect-exit",
                    "41"
                ]
            })
            .status
            .success()
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn qemu_system_boots_bare_metal_and_preserves_the_input_disk() {
    let directory = tempfile::tempdir().unwrap();
    let image = directory.path().join("disk,with,commas.raw");
    let mut bytes = vec![0_u8; 1024 * 1024];
    bytes[..8].copy_from_slice(&[0xba, 0xf4, 0x00, 0xb8, 42, 0x00, 0xef, 0xf4]);
    bytes[510..512].copy_from_slice(&[0x55, 0xaa]);
    std::fs::write(&image, &bytes).unwrap();
    success(run(Run {
        source: &image,
        arguments: &[
            "run",
            "--machine",
            "x86_64",
            "--machine-executor",
            "qemu-system",
            "--machine-boot",
            "disk",
            "--machine-device",
            "isa-debug-exit,iobase=0xf4,iosize=0x04",
            "--machine-expect-exit",
            "85",
        ],
    }));
    assert_eq!(std::fs::read(image).unwrap(), bytes);
}

#[test]
fn entry_selection_lowers_reachable_callees_and_skips_unrelated_records() {
    let directory = tempfile::tempdir().unwrap();
    let mut machine =
        PolyasmMachine::<8, 4096, 128>::new(PolyasmMachineOptions {
            memory_bytes: 65536,
            ..PolyasmMachineOptions::default()
        });
    machine.open(0).unwrap();
    machine
        .emit(&OpCode::Call(operands::Call { record: 2 }))
        .unwrap();
    machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    machine.close().unwrap();
    machine.open(1).unwrap();
    machine
        .emit(&OpCode::FConst64(operands::FConst64 {
            into: Banked {
                register: Register::R0,
                file: polyasm_format::bank::FloatFile,
            },
            immediate: 1.0_f64.to_bits().cast_signed(),
        }))
        .unwrap();
    machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    machine.close().unwrap();
    machine.open(2).unwrap();
    machine
        .emit(&OpCode::Xconst32(operands::Xconst32 {
            into: integer(Register::R0),
            immediate: 42,
        }))
        .unwrap();
    machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    machine.close().unwrap();
    let source = directory.path().join("called.poly");
    std::fs::write(&source, image::encode(&machine).unwrap()).unwrap();
    for target in ["ubpf", "verilog"] {
        success(run(Run {
            source: &source,
            arguments: &[
                "run",
                "--machine",
                target,
                "--machine-expect",
                "r0=42",
            ],
        }));
    }
    success(run(Run {
        source: &source,
        arguments: &[
            "run",
            "--machine",
            "shader",
            "--shader-fallback-adapter",
            "--machine-expect",
            "r0=42",
        ],
    }));
}

#[cfg(target_os = "linux")]
#[test]
fn qemu_system_rejects_user_sysroot_instead_of_ignoring_it() {
    let directory = tempfile::tempdir().unwrap();
    let image = directory.path().join("boot.raw");
    let mut bytes = vec![0_u8; 1024 * 1024];
    bytes[..8].copy_from_slice(&[0xba, 0xf4, 0x00, 0xb8, 42, 0x00, 0xef, 0xf4]);
    bytes[510..512].copy_from_slice(&[0x55, 0xaa]);
    std::fs::write(&image, &bytes).unwrap();
    let output = run(Run {
        source: &image,
        arguments: &[
            "run",
            "--machine",
            "x86_64",
            "--machine-executor",
            "qemu-system",
            "--machine-boot",
            "disk",
            "--machine-device",
            "isa-debug-exit,iobase=0xf4,iosize=0x04",
            "--machine-expect-exit",
            "85",
            "--machine-sysroot",
            directory.path().to_str().unwrap(),
        ],
    });
    assert!(
        !output.status.success(),
        "system execution silently ignored the user sysroot"
    );
    #[cfg(feature = "tracing")]
    assert!(
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
        .contains("--machine-sysroot requires qemu-user")
    );
    assert_eq!(std::fs::read(image).unwrap(), bytes);
}

#[cfg(target_os = "linux")]
#[test]
fn qemu_system_rejects_linux_elf_entries_before_launch() {
    let directory = tempfile::tempdir().unwrap();
    let source = fixture(Fixture {
        directory: directory.path(),
        name: "linux-elf-entry",
        returns: &[ScalarType::I64],
        rows: &[
            OpCode::Xconst64(operands::Xconst64 {
                into: integer(Register::R0),
                immediate: 42,
            }),
            OpCode::Ret(operands::Ret {}),
        ],
    });
    for machine in ["x86_64", "aarch64", "rv64"] {
        let image = directory.path().join(machine).with_extension("elf");
        success(run(Run {
            source: &source,
            arguments: &[
                "build",
                "--machine",
                machine,
                "--machine-output",
                image.to_str().unwrap(),
            ],
        }));
        let bytes = std::fs::read(&image).unwrap();
        assert_eq!(&bytes[..4], b"\x7fELF");
        assert_eq!(bytes[7], 3, "Linux producer must declare its ELF ABI");
        let renamed = directory.path().join("renamed-boot.raw");
        std::fs::copy(&image, &renamed).unwrap();
        for input in [&image, &renamed] {
            for boot in ["kernel", "disk", "firmware"] {
                let stdout = directory.path().join("stdout");
                std::fs::write(&stdout, b"previous output").unwrap();
                let output = run(Run {
                    source: input,
                    arguments: &[
                        "run",
                        "--machine",
                        machine,
                        "--machine-executor",
                        "qemu-system",
                        "--machine-boot",
                        boot,
                        "--machine-runner",
                        "/usr/bin/true",
                        "--machine-stdout",
                        stdout.to_str().unwrap(),
                    ],
                });
                assert!(
                    !output.status.success(),
                    "{machine}/{boot} accepted a Linux ELF as a system image"
                );
                #[cfg(feature = "tracing")]
                assert!(
                    format!(
                        "{}{}",
                        String::from_utf8_lossy(&output.stdout),
                        String::from_utf8_lossy(&output.stderr)
                    )
                    .contains("Linux ELF entries use Linux syscalls")
                );
                assert_eq!(std::fs::read(&stdout).unwrap(), b"previous output");
                assert_eq!(std::fs::read(input).unwrap(), bytes);
            }
            success(run(Run {
                source: input,
                arguments: &[
                    "run",
                    "--machine",
                    machine,
                    "--machine-expect-exit",
                    "42",
                ],
            }));
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn qemu_system_rejects_polyasm_linux_entries_before_launch() {
    let directory = tempfile::tempdir().unwrap();
    let source = fixture(Fixture {
        directory: directory.path(),
        name: "linux-entry",
        returns: &[ScalarType::I64],
        rows: &[
            OpCode::Xconst64(operands::Xconst64 {
                into: integer(Register::R0),
                immediate: 42,
            }),
            OpCode::Ret(operands::Ret {}),
        ],
    });
    let bytes = std::fs::read(&source).unwrap();
    for machine in ["x86_64", "aarch64", "rv64"] {
        for boot in ["kernel", "disk", "firmware"] {
            // A successful runner must never turn a Linux process entry into
            // an accepted system boot. No QEMU process is needed for refusal.
            let output = run(Run {
                source: &source,
                arguments: &[
                    "run",
                    "--machine",
                    machine,
                    "--machine-executor",
                    "qemu-system",
                    "--machine-boot",
                    boot,
                    "--machine-runner",
                    "/usr/bin/true",
                ],
            });
            assert!(
                !output.status.success(),
                "{machine}/{boot} accepted a Linux entry as a system image"
            );
            #[cfg(feature = "tracing")]
            assert!(
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                )
                .contains("CPU .poly entries use Linux syscalls; select qemu-user or native")
            );
        }
        success(run(Run {
            source: &source,
            arguments: &[
                "run",
                "--machine",
                machine,
                "--machine-expect-exit",
                "42",
            ],
        }));
        assert_eq!(std::fs::read(&source).unwrap(), bytes);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn x86_packet_loads_distinguish_aliases_bounds_and_invalid_context() {
    let directory = tempfile::tempdir().unwrap();
    let packet = directory.path().join("packet.bin");
    std::fs::write(&packet, [0xfd]).unwrap();
    for (name, displacement, invalidate, expected) in [
        ("aliased", 0, false, "253"),
        ("past-end", 1, false, "0"),
        ("negative", -1, false, "0"),
        ("wrong-context", 0, true, "125"),
    ] {
        let mut rows = vec![OpCode::Xmov(operands::Xmov {
            into: integer(Register::R7),
            from: integer(Register::R0),
        })];
        if invalidate {
            rows.push(OpCode::Xzero(operands::Xzero {
                into: integer(Register::R7),
            }));
        }
        rows.extend([
            OpCode::PacketDataLoad8Abs(operands::PacketDataLoad8Abs {
                answer: integer(Register::R7),
                context: integer(Register::R7),
                displacement,
            }),
            OpCode::Xmov(operands::Xmov {
                into: integer(Register::R0),
                from: integer(Register::R7),
            }),
            OpCode::Ret(operands::Ret {}),
        ]);
        let source = fixture(Fixture {
            directory: directory.path(),
            name,
            returns: &[ScalarType::I64],
            rows: &rows,
        });
        let artifact = directory.path().join(name).with_extension("elf");
        success(run(Run {
            source: &source,
            arguments: &[
                "build",
                "--machine",
                "x86_64",
                "--machine-packet",
                packet.to_str().unwrap(),
                "--machine-output",
                artifact.to_str().unwrap(),
            ],
        }));
        success(run(Run {
            source: &artifact,
            arguments: &[
                "run",
                "--machine",
                "x86_64",
                "--machine-expect-exit",
                expected,
            ],
        }));
        if displacement != 0 {
            assert!(
                !run(Run {
                    source: &artifact,
                    arguments: &[
                        "run",
                        "--machine",
                        "x86_64",
                        "--machine-expect-exit",
                        "253"
                    ],
                })
                .status
                .success()
            );
        }
        assert_eq!(std::fs::read(&packet).unwrap(), [0xfd]);
    }
}

#[test]
#[cfg(unix)]
fn packet_outputs_preserve_inputs_and_distinct_memory_results() {
    use std::os::unix::fs::symlink;
    let directory = tempfile::tempdir().unwrap();
    let source = fixture(Fixture {
        directory: directory.path(),
        name: "packet-output-preservation",
        returns: &[ScalarType::I64],
        rows: &[
            OpCode::Xconst32(operands::Xconst32 {
                into: integer(Register::R0),
                immediate: 42,
            }),
            OpCode::Ret(operands::Ret {}),
        ],
    });
    success(run(Run {
        source: &source,
        arguments: &["build", "--machine", "ubpf"],
    }));
    let artifact = source.with_extension("bpf");
    let packet = directory.path().join("packet.bin");
    let memory = directory.path().join("memory.bin");
    std::fs::write(&packet, [17, 34, 51]).unwrap();
    std::fs::write(&memory, [93; 64]).unwrap();
    for source in [&source, &artifact] {
        for victim in [source, &packet, &memory] {
            for kind in ["direct", "symlink", "hardlink"] {
                let alias = directory.path().join("alias");
                let output = match kind {
                    "symlink" => {
                        symlink(victim, &alias).unwrap();
                        &alias
                    }
                    "hardlink" => {
                        std::fs::hard_link(victim, &alias).unwrap();
                        &alias
                    }
                    _ => victim,
                };
                let before = std::fs::read(victim).unwrap();
                let rejected = run(Run {
                    source,
                    arguments: &[
                        "run",
                        "--machine",
                        "ubpf",
                        "--machine-packet",
                        packet.to_str().unwrap(),
                        "--machine-memory",
                        memory.to_str().unwrap(),
                        "--machine-packet-output",
                        output.to_str().unwrap(),
                        "--machine-expect",
                        "r0=42",
                    ],
                });
                let diagnostic = format!(
                    "{}{}",
                    String::from_utf8_lossy(&rejected.stdout),
                    String::from_utf8_lossy(&rejected.stderr)
                );
                assert!(!rejected.status.success(), "{kind}: {diagnostic}");
                assert!(
                    diagnostic
                        .contains("packet output must not replace an input"),
                    "{diagnostic}"
                );
                assert_eq!(std::fs::read(victim).unwrap(), before);
                if kind != "direct" {
                    std::fs::remove_file(alias).unwrap();
                }
            }
        }
        let packet_out = directory.path().join("packet-out.bin");
        let memory_out = directory.path().join("memory-out.bin");
        for existing in [false, true] {
            if existing {
                std::fs::write(&packet_out, [71]).unwrap();
            }
            let rejected = run(Run {
                source,
                arguments: &[
                    "run",
                    "--machine",
                    "ubpf",
                    "--machine-packet",
                    packet.to_str().unwrap(),
                    "--machine-packet-output",
                    packet_out.to_str().unwrap(),
                    "--machine-memory-output",
                    packet_out.to_str().unwrap(),
                ],
            });
            assert!(!rejected.status.success());
            assert_eq!(
                std::fs::read(&packet_out).ok(),
                existing.then(|| vec![71])
            );
        }
        let base = [
            "run",
            "--machine",
            "ubpf",
            "--machine-packet",
            packet.to_str().unwrap(),
            "--machine-memory",
            memory.to_str().unwrap(),
            "--machine-packet-output",
            packet_out.to_str().unwrap(),
            "--machine-memory-output",
            memory_out.to_str().unwrap(),
        ];
        std::fs::write(&memory_out, [72]).unwrap();
        let mut wrong = base.to_vec();
        wrong.extend(["--machine-expect", "r0=41"]);
        assert!(
            !run(Run {
                source,
                arguments: &wrong
            })
            .status
            .success()
        );
        assert_eq!(std::fs::read(&packet_out).unwrap(), [71]);
        assert_eq!(std::fs::read(&memory_out).unwrap(), [72]);
        let mut right = base.to_vec();
        right.extend(["--machine-expect", "r0=42"]);
        success(run(Run {
            source,
            arguments: &right,
        }));
        assert_eq!(std::fs::read(&packet_out).unwrap(), [17, 34, 51]);
        let actual = std::fs::read(&memory_out).unwrap();
        assert_eq!(&actual[..64], &[93; 64]);
        assert!(actual[64..].iter().all(|b| *b == 0));
        assert_eq!(std::fs::read(&packet).unwrap(), [17, 34, 51]);
        assert_eq!(std::fs::read(&memory).unwrap(), [93; 64]);
        std::fs::remove_file(&packet_out).unwrap();
    }
}

#[test]
#[cfg(unix)]
fn packet_outputs_reject_cross_output_aliases_before_guest_loading() {
    use std::os::unix::fs::symlink;
    let directory = tempfile::tempdir().unwrap();
    // Deliberately invalid: a precise preflight diagnostic proves no guest
    // loading (including Linux BPF kernel loading) was needed for refusal.
    let source = directory.path().join("invalid.bpf");
    let packet = directory.path().join("packet.bin");
    std::fs::write(&source, [11; 8]).unwrap();
    std::fs::write(&packet, [17, 34]).unwrap();
    for target in ["ubpf", "ebpf", "xdp"] {
        let rejected = run(Run {
            source: &source,
            arguments: &[
                "run",
                "--machine",
                target,
                "--machine-packet",
                packet.to_str().unwrap(),
                "--machine-packet-output",
                source.to_str().unwrap(),
            ],
        });
        let diagnostic = format!(
            "{}{}",
            String::from_utf8_lossy(&rejected.stdout),
            String::from_utf8_lossy(&rejected.stderr)
        );
        assert!(!rejected.status.success());
        assert!(
            diagnostic.contains("packet output must not replace an input"),
            "{diagnostic}"
        );
        assert_eq!(std::fs::read(&source).unwrap(), [11; 8]);
    }
    for input_target in [true, false] {
        for kind in ["direct", "symlink", "hardlink"] {
            let output = directory.path().join("out.bin");
            std::fs::write(&output, [79]).unwrap();
            let victim = if input_target { &packet } else { &output };
            let alias = directory.path().join("alias.bin");
            let destination = match kind {
                "symlink" => {
                    symlink(victim, &alias).unwrap();
                    &alias
                }
                "hardlink" => {
                    std::fs::hard_link(victim, &alias).unwrap();
                    &alias
                }
                _ => victim,
            };
            let mut arguments = vec![
                "run",
                "--machine",
                "ubpf",
                "--machine-packet",
                packet.to_str().unwrap(),
                "--machine-memory-output",
                destination.to_str().unwrap(),
            ];
            if !input_target {
                arguments.extend([
                    "--machine-packet-output",
                    output.to_str().unwrap(),
                ]);
            }
            let rejected = run(Run {
                source: &source,
                arguments: &arguments,
            });
            let diagnostic = format!(
                "{}{}",
                String::from_utf8_lossy(&rejected.stdout),
                String::from_utf8_lossy(&rejected.stderr)
            );
            assert!(!rejected.status.success());
            let expected = if input_target {
                "memory output must not replace packet input"
            } else {
                "packet and memory outputs must be distinct"
            };
            assert!(diagnostic.contains(expected), "{diagnostic}");
            assert_eq!(std::fs::read(&packet).unwrap(), [17, 34]);
            assert_eq!(std::fs::read(&output).unwrap(), [79]);
            if kind != "direct" {
                std::fs::remove_file(alias).unwrap();
            }
        }
    }
    let alias_dir = directory.path().join("linked-dir");
    symlink(directory.path(), &alias_dir).unwrap();
    let output = directory.path().join("new.bin");
    let alias = alias_dir.join("new.bin");
    let dangling = directory.path().join("dangling.bin");
    symlink(&output, &dangling).unwrap();
    for alias in [&alias, &dangling] {
        let rejected = run(Run {
            source: &source,
            arguments: &[
                "run",
                "--machine",
                "ubpf",
                "--machine-packet",
                packet.to_str().unwrap(),
                "--machine-packet-output",
                output.to_str().unwrap(),
                "--machine-memory-output",
                alias.to_str().unwrap(),
            ],
        });
        let diagnostic = format!(
            "{}{}",
            String::from_utf8_lossy(&rejected.stdout),
            String::from_utf8_lossy(&rejected.stderr)
        );
        assert!(!rejected.status.success());
        assert!(
            diagnostic.contains("packet and memory outputs must be distinct")
                || diagnostic.contains("must not use dangling symlinks"),
            "{diagnostic}"
        );
        assert!(!output.exists());
    }
}

#[test]
#[cfg(unix)]
fn machine_artifact_outputs_preserve_all_inputs_before_loading() {
    use std::os::unix::fs::symlink;
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("input.poly");
    let packet = directory.path().join("packet.bin");
    let memory = directory.path().join("memory.bin");
    std::fs::write(&source, [11; 8]).unwrap();
    std::fs::write(&packet, [17, 34]).unwrap();
    std::fs::write(&memory, [93; 64]).unwrap();
    for target in ["ubpf", "x86_64", "shader", "dpu", "verilog"] {
        let inputs: Vec<_> = if target == "ubpf" {
            vec![&source, &packet, &memory]
        } else {
            vec![&source]
        };
        for victim in inputs {
            for kind in ["direct", "symlink", "hardlink"] {
                let alias = directory.path().join("alias.bin");
                let output = match kind {
                    "symlink" => {
                        symlink(victim, &alias).unwrap();
                        &alias
                    }
                    "hardlink" => {
                        std::fs::hard_link(victim, &alias).unwrap();
                        &alias
                    }
                    _ => victim,
                };
                let mut arguments = vec![
                    "build",
                    "--machine",
                    target,
                    "--machine-output",
                    output.to_str().unwrap(),
                ];
                if target == "ubpf" {
                    arguments.extend([
                        "--machine-packet",
                        packet.to_str().unwrap(),
                        "--machine-memory",
                        memory.to_str().unwrap(),
                    ]);
                }
                let rejected = run(Run {
                    source: &source,
                    arguments: &arguments,
                });
                let diagnostic = format!(
                    "{}{}",
                    String::from_utf8_lossy(&rejected.stdout),
                    String::from_utf8_lossy(&rejected.stderr)
                );
                assert!(
                    !rejected.status.success(),
                    "{target}/{kind}: {diagnostic}"
                );
                assert!(
                    diagnostic.contains(
                        "machine artifact output must not replace an input"
                    ),
                    "{target}/{kind}: {diagnostic}"
                );
                assert_eq!(std::fs::read(&source).unwrap(), [11; 8]);
                assert_eq!(std::fs::read(&packet).unwrap(), [17, 34]);
                assert_eq!(std::fs::read(&memory).unwrap(), [93; 64]);
                if kind != "direct" {
                    std::fs::remove_file(alias).unwrap();
                }
            }
        }
    }
    // A valid input still emits a separate artifact and remains byte-identical.
    let source = fixture(Fixture {
        directory: directory.path(),
        name: "build-preservation",
        returns: &[ScalarType::I64],
        rows: &[
            OpCode::Xconst32(operands::Xconst32 {
                into: integer(Register::R0),
                immediate: 42,
            }),
            OpCode::Ret(operands::Ret {}),
        ],
    });
    let before = std::fs::read(&source).unwrap();
    success(run(Run {
        source: &source,
        arguments: &["build", "--machine", "ubpf"],
    }));
    assert_eq!(std::fs::read(&source).unwrap(), before);
    success(run(Run {
        source: &source.with_extension("bpf"),
        arguments: &["run", "--machine", "ubpf", "--machine-expect", "r0=42"],
    }));
}
