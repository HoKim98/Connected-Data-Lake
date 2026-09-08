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
    source
}

struct Run<'a> {
    source: &'a Path,
    arguments: &'a [&'a str],
}

fn run(run: Run<'_>) -> Output {
    let Run { source, arguments } = run;
    Command::new(env!("CARGO_BIN_EXE_wasm-direct"))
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
        #[cfg(feature = "bench")]
        {
            let csv = directory.path().join("PERF.csv");
            let mut arguments = arguments;
            arguments[0] = "bench";
            arguments.extend_from_slice(&[
                "--sample-size",
                "3",
                "--machine-perf",
                csv.to_str().unwrap(),
            ]);
            success(run(Run {
                source: input,
                arguments: &arguments,
            }));
            assert_eq!(std::fs::read(&output).unwrap(), initial);
            assert!(
                std::fs::read_to_string(csv)
                    .unwrap()
                    .contains("polytime-machine-ubpf")
            );
        }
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
fn independent_bpf_packet_context_survives_artifact_and_sample_boundaries() {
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
                let csv = directory.path().join("PERF.csv");
                let mut benchmark = arguments.clone();
                benchmark[0] = "bench";
                benchmark.extend_from_slice(&[
                    "--sample-size",
                    "3",
                    "--machine-perf",
                    csv.to_str().unwrap(),
                ]);
                success(run(Run {
                    source,
                    arguments: &benchmark,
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
fn independent_bpf_artifacts_preserve_inputs_memory_and_sample_resets() {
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
    assert_eq!(std::fs::read(&output).unwrap(), bytes);
    #[cfg(feature = "bench")]
    {
        let csv = directory.path().join("PERF.csv");
        let mut arguments = arguments;
        arguments[0] = "bench";
        arguments.extend_from_slice(&[
            "--sample-size",
            "3",
            "--machine-perf",
            csv.to_str().unwrap(),
        ]);
        success(run(Run {
            source: &artifact,
            arguments: &arguments,
        }));
        assert_eq!(std::fs::read(&output).unwrap(), bytes);
        let report = std::fs::read_to_string(csv).unwrap();
        assert!(report.contains("bpf-independent-runtime"));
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
    #[cfg(feature = "bench")]
    {
        let csv = directory.path().join("PERF.csv");
        success(run(Run {
            source: &source,
            arguments: &[
                "bench",
                "--machine",
                "ubpf",
                "--machine-register",
                "r12=40",
                "--machine-register",
                "r31=2",
                "--machine-expect",
                "r0=42",
                "--sample-size",
                "3",
                "--machine-perf",
                csv.to_str().unwrap(),
            ],
        }));
        assert!(std::fs::read_to_string(csv).unwrap().contains(",3,"));
    }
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
            assert_eq!(artifact.len() % 8, 0);
            assert_eq!(artifact[artifact.len() - 8], 0x95);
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
fn dpu_runs_real_aarch64_code_in_qemu_and_benchmarks_the_runner() {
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
        let csv = directory.path().join("PERF.csv");
        success(run(Run {
            source: &source,
            arguments: &[
                "bench",
                "--machine",
                "dpa",
                "--machine-expect-exit",
                "42",
                "--sample-size",
                "2",
                "--machine-perf",
                csv.to_str().unwrap(),
            ],
        }));
        let recorded = std::fs::read_to_string(csv).unwrap();
        assert!(recorded.contains("polytime-machine-dpu"));
        assert!(recorded.contains(",2,"));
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
fn p4_build_run_and_bench_cross_explicit_compiler_and_switch_boundaries() {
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
    #[cfg(feature = "bench")]
    {
        let csv = directory.path().join("PERF.csv");
        success(run(Run {
            source: &source,
            arguments: &[
                "bench",
                "--machine",
                "p4",
                "--machine-device-compiler",
                "/bin/cp",
                "--machine-device-runner",
                "/usr/bin/test",
                "--machine-device-runner-arg=-s",
                "--sample-size",
                "2",
                "--machine-perf",
                csv.to_str().unwrap(),
            ],
        }));
        assert!(
            std::fs::read_to_string(csv)
                .unwrap()
                .contains("polytime-machine-p4")
        );
    }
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
    #[cfg(feature = "bench")]
    {
        let csv = directory.path().join("PERF.csv");
        for machine in ["ptx", "cuda"] {
            success(run(Run {
                source: &source,
                arguments: &[
                    "bench",
                    "--machine",
                    machine,
                    "--machine-nvidia-smi",
                    inventory.to_str().unwrap(),
                    "--machine-device-runner",
                    "/bin/true",
                    "--sample-size",
                    "2",
                    "--machine-perf",
                    csv.to_str().unwrap(),
                ],
            }));
        }
        let report = std::fs::read_to_string(csv).unwrap();
        assert!(report.contains("polytime-machine-ptx"));
        assert!(report.contains("polytime-machine-cuda"));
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
    #[cfg(feature = "bench")]
    {
        let csv = directory.path().join("PERF.csv");
        success(run(Run {
            source: &source,
            arguments: &[
                "bench",
                "--machine",
                "fpga",
                "--machine-device-compiler",
                "/bin/cp",
                "--machine-device-runner",
                "/usr/bin/test",
                "--machine-device-runner-arg=-s",
                "--machine-device-place",
                "bare-metal",
                "--sample-size",
                "2",
                "--machine-perf",
                csv.to_str().unwrap(),
            ],
        }));
        assert!(
            std::fs::read_to_string(csv)
                .unwrap()
                .contains("polytime-machine-verilog")
        );
    }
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
    #[cfg(feature = "bench")]
    {
        let csv = directory.path().join("PERF.csv");
        success(run(Run {
            source: &source,
            arguments: &[
                "bench",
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
                "--sample-size",
                "2",
                "--machine-perf",
                csv.to_str().unwrap(),
            ],
        }));
        assert!(
            std::fs::read_to_string(csv)
                .unwrap()
                .contains("polytime-machine-shader")
        );
    }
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
        #[cfg(feature = "bench")]
        {
            let csv = directory.path().join("PERF.csv");
            success(run(Run {
                source: input,
                arguments: &[
                    "bench",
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
                    "--sample-size",
                    "2",
                    "--machine-perf",
                    csv.to_str().unwrap(),
                ],
            }));
            assert!(
                std::fs::read_to_string(csv)
                    .unwrap()
                    .contains("polytime-machine-shader")
            );
        }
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

#[cfg(feature = "bench")]
#[test]
fn benchmarks_write_only_csv_after_verification_succeeds() {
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
    let csv = directory.path().join("PERF.csv");
    success(run(Run {
        source: &source,
        arguments: &[
            "bench",
            "--machine",
            "ubpf",
            "--machine-expect",
            "r0=42",
            "--sample-size",
            "3",
            "--machine-perf",
            csv.to_str().unwrap(),
        ],
    }));
    success(run(Run {
        source: &source,
        arguments: &[
            "bench",
            "--machine",
            "verilog",
            "--machine-expect",
            "r0=42",
            "--sample-size",
            "3",
            "--machine-perf",
            csv.to_str().unwrap(),
        ],
    }));
    let recorded = std::fs::read_to_string(&csv).unwrap();
    assert_eq!(recorded.lines().count(), 3);
    assert!(recorded.contains("polytime-machine-ubpf"));
    assert!(recorded.contains("polytime-machine-verilog"));
    assert!(recorded.contains(",3,"));
    assert!(!directory.path().join("criterion").exists());
    assert!(
        !run(Run {
            source: &source,
            arguments: &[
                "bench",
                "--machine",
                "ubpf",
                "--machine-expect",
                "r0=41",
                "--sample-size",
                "3",
                "--machine-perf",
                csv.to_str().unwrap(),
            ]
        })
        .status
        .success()
    );
    assert_eq!(std::fs::read_to_string(csv).unwrap(), recorded);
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
    #[cfg(feature = "bench")]
    {
        let csv = directory.path().join("PERF.csv");
        std::fs::write(&csv, []).unwrap();
        for input in [&source, &artifact] {
            for machine in ["xdp", "linux-ebpf"] {
                success(
                    Command::new("sudo")
                        .args([
                            "-n",
                            env!("CARGO_BIN_EXE_wasm-direct"),
                            "bench",
                            "--machine",
                            machine,
                            "--machine-expect",
                            "r0=2",
                            "--sample-size",
                            "2",
                            "--machine-perf",
                            csv.to_str().unwrap(),
                        ])
                        .arg(input)
                        .output()
                        .unwrap(),
                );
            }
        }
        let report = std::fs::read_to_string(csv).unwrap();
        assert!(report.contains("polytime-machine-xdp"));
        assert!(report.contains("polytime-machine-ebpf"));
        assert_eq!(report.matches("bpf-kernel-test-run").count(), 2);
    }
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
            #[cfg(feature = "bench")]
            {
                let csv = directory.path().join("PERF.csv");
                success(run(Run {
                    source: input,
                    arguments: &[
                        "bench",
                        "--machine",
                        machine,
                        "--machine-expect-exit",
                        "42",
                        "--sample-size",
                        "3",
                        "--machine-perf",
                        csv.to_str().unwrap(),
                    ],
                }));
                assert!(
                    std::fs::read_to_string(csv)
                        .unwrap()
                        .contains(&format!("polytime-machine-{machine}"))
                );
            }
        }
    }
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
