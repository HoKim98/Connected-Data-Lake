//! Both rustc backends produce the same runnable CPU images.
//! Performance runs use `wasm-direct bench` with registered `examples/<name>`
//! inputs, independently of these temporary correctness fixtures.
#![cfg(all(feature = "machine-targets", target_os = "linux"))]

use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
};

fn success(output: Output) {
    assert!(
        output.status.success(),
        "status={:?}, stdout={}, stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Backend {
    Cranelift,
    Llvm,
}
impl Backend {
    fn name(self) -> &'static str {
        match self {
            Self::Cranelift => "cranelift",
            Self::Llvm => "llvm",
        }
    }

    fn toolchain(self) -> String {
        let (variable, default) = match self {
            Self::Cranelift => {
                ("POLYASM_CRANELIFT_TOOLCHAIN", "polyasm-stage1")
            }
            Self::Llvm => ("POLYASM_LLVM_TOOLCHAIN", "polyasm-stage1-llvm"),
        };
        std::env::var(variable).unwrap_or_else(|_| default.to_owned())
    }
}
struct Compilation<'a> {
    directory: &'a Path,
    backend: Backend,
    program: &'a str,
}
fn guest(compilation: Compilation<'_>) -> PathBuf {
    let Compilation {
        directory,
        backend,
        program,
    } = compilation;
    let source = directory.join("guest.rs");
    std::fs::write(&source, program).unwrap();
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let emitter = std::env::var_os("POLYASM_LLVM_EMITTER")
        .map(PathBuf::from)
        .unwrap_or_else(|| workspace.join("target/debug/polyasm-llvm-emit"));
    success(
        Command::new("rustc")
            .arg(format!("+{}", backend.toolchain()))
            .env("POLYASM_LLVM_EMITTER", emitter)
            .arg(format!("-Zcodegen-backend={}", backend.name()))
            .args([
                "--edition=2024",
                "--crate-name",
                "polyasm_cpu_guest",
                "--crate-type",
                "cdylib",
                "--target",
                "polyasm32-unknown-unknown",
                "-Cpanic=abort",
                "-Copt-level=2",
                "--out-dir",
            ])
            .arg(directory)
            .arg(source)
            .output()
            .unwrap(),
    );
    let artifact = directory.join("polyasm_cpu_guest.poly");
    assert!(artifact.is_file(), "rustc did not publish PolyASM");
    artifact
}
const MEMORY_GUEST: &str = r#"#![no_std]
pub static mut SEED: u64 = 7;
pub static mut TOTAL: u64 = 0;
#[inline(never)]
fn sum(limit: u64) -> u64 {
    let mut index = 0;
    while index < limit {
        unsafe {
            let total = core::ptr::read_volatile(&raw const TOTAL);
            core::ptr::write_volatile(&raw mut TOTAL, total + index);
        }
        index += 1;
    }
    unsafe { core::ptr::read_volatile(&raw const TOTAL) }
}
pub fn polyasm_entry() -> u64 {
    let limit = unsafe { core::ptr::read_volatile(&raw const SEED) };
    let mut result = sum(limit);
    unsafe {
        core::ptr::write_volatile(&raw mut result, result + 21);
        core::ptr::read_volatile(&raw const result)
    }
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! { loop { core::hint::spin_loop(); } }
"#;
const TRAP_GUEST: &str = r#"#![no_std]
#![feature(core_intrinsics)]
pub fn polyasm_entry() -> u64 { core::intrinsics::abort() }
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! { core::intrinsics::abort() }
"#;
const INDIRECT_GUEST: &str = r#"#![no_std]
#[inline(never)]
fn increment(value: u64) -> u64 { value + 21 }
pub fn polyasm_entry() -> u64 {
    let target: fn(u64) -> u64 = increment;
    let loaded = unsafe { core::ptr::read_volatile(&raw const target) };
    loaded(21)
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! { loop { core::hint::spin_loop(); } }
"#;
struct Invocation<'a> {
    source: &'a Path,
    arguments: &'a [&'a str],
}
fn invoke(invocation: Invocation<'_>) -> Output {
    Command::new(env!("CARGO_BIN_EXE_wasm-direct"))
        .env("RUST_LOG", "info")
        .args(invocation.arguments)
        .arg(invocation.source)
        .output()
        .unwrap()
}
#[test]
fn llvm_rust_memory_builds_and_executes_x86_64() {
    memory_builds_and_executes(Memory {
        backend: Backend::Llvm,
        machine: "x86_64",
        number: 62,
    });
}

#[test]
fn llvm_rust_memory_builds_and_executes_aarch64() {
    memory_builds_and_executes(Memory {
        backend: Backend::Llvm,
        machine: "aarch64",
        number: 183,
    });
}

#[test]
fn llvm_rust_memory_builds_and_executes_rv64() {
    memory_builds_and_executes(Memory {
        backend: Backend::Llvm,
        machine: "rv64",
        number: 243,
    });
}

#[test]
fn cranelift_rust_memory_builds_and_executes_x86_64() {
    memory_builds_and_executes(Memory {
        backend: Backend::Cranelift,
        machine: "x86_64",
        number: 62,
    });
}

#[test]
fn cranelift_rust_memory_builds_and_executes_aarch64() {
    memory_builds_and_executes(Memory {
        backend: Backend::Cranelift,
        machine: "aarch64",
        number: 183,
    });
}

#[test]
fn cranelift_rust_memory_builds_and_executes_rv64() {
    memory_builds_and_executes(Memory {
        backend: Backend::Cranelift,
        machine: "rv64",
        number: 243,
    });
}

struct Memory {
    backend: Backend,
    machine: &'static str,
    number: u16,
}
fn memory_builds_and_executes(selection: Memory) {
    let Memory {
        backend,
        machine,
        number,
    } = selection;
    let directory = tempfile::tempdir().unwrap();
    let source = guest(Compilation {
        directory: directory.path(),
        backend,
        program: MEMORY_GUEST,
    });
    let image = directory.path().join(machine).with_extension("elf");
    success(invoke(Invocation {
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
    assert_eq!(u16::from_le_bytes([bytes[18], bytes[19]]), number);
    assert_eq!(bytes[7], 3, "Rust CPU images require the Linux ELF ABI");
    let renamed = directory.path().join("renamed-boot.raw");
    std::fs::copy(&image, &renamed).unwrap();
    for input in [&image, &renamed] {
        for boot in ["kernel", "disk", "firmware"] {
            let stdout = directory.path().join("system-output");
            std::fs::write(&stdout, b"previous output").unwrap();
            let rejected = invoke(Invocation {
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
                !rejected.status.success(),
                "{backend:?}/{machine}/{boot} accepted a Linux process image"
            );
            #[cfg(feature = "tracing")]
            assert!(
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&rejected.stdout),
                    String::from_utf8_lossy(&rejected.stderr)
                )
                .contains("Linux ELF entries use Linux syscalls")
            );
            assert_eq!(std::fs::read(&stdout).unwrap(), b"previous output");
            assert_eq!(std::fs::read(input).unwrap(), bytes);
        }
        success(invoke(Invocation {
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
    success(invoke(Invocation {
        source: &image,
        arguments: &[
            "run",
            "--machine",
            machine,
            "--machine-expect-exit",
            "42",
        ],
    }));
    success(invoke(Invocation {
        source: &source,
        arguments: &[
            "run",
            "--machine",
            machine,
            "--machine-expect-exit",
            "42",
        ],
    }));
    assert!(
        !invoke(Invocation {
            source: &source,
            arguments: &[
                "run",
                "--machine",
                machine,
                "--machine-expect-exit",
                "41",
            ]
        })
        .status
        .success()
    );
    assert!(
        !invoke(Invocation {
            source: &source,
            arguments: &[
                "build",
                "--machine",
                machine,
                "--machine-record",
                "4294967295",
                "--machine-output",
                directory.path().join("missing.elf").to_str().unwrap(),
            ]
        })
        .status
        .success()
    );
}

#[test]
fn cranelift_rust_ubpf_artifact_preserves_linked_memory_and_private_stack() {
    ubpf_artifact_preserves_linked_memory_and_private_stack(Backend::Cranelift);
}

#[test]
fn cpu_build_preserves_source_aliases_and_existing_artifacts_on_failure() {
    let directory = tempfile::tempdir().unwrap();
    let source = guest(Compilation {
        directory: directory.path(),
        backend: Backend::Cranelift,
        program: MEMORY_GUEST,
    });
    let source_bytes = std::fs::read(&source).unwrap();
    let symbolic = directory.path().join("symbolic.poly");
    std::os::unix::fs::symlink(&source, &symbolic).unwrap();
    let hard = directory.path().join("hard.poly");
    std::fs::hard_link(&source, &hard).unwrap();
    for machine in ["x86_64", "aarch64", "rv64"] {
        for output in [&source, &symbolic, &hard] {
            assert!(
                !invoke(Invocation {
                    source: &source,
                    arguments: &[
                        "build",
                        "--machine",
                        machine,
                        "--machine-output",
                        output.to_str().unwrap(),
                    ],
                })
                .status
                .success()
            );
            assert_eq!(std::fs::read(output).unwrap(), source_bytes);
            assert_eq!(std::fs::read(&source).unwrap(), source_bytes);
        }
        let artifact = directory.path().join(machine).with_extension("elf");
        success(invoke(Invocation {
            source: &source,
            arguments: &[
                "build",
                "--machine",
                machine,
                "--machine-output",
                artifact.to_str().unwrap(),
            ],
        }));
        let artifact_bytes = std::fs::read(&artifact).unwrap();
        assert!(
            !invoke(Invocation {
                source: &source,
                arguments: &[
                    "build",
                    "--machine",
                    machine,
                    "--machine-record",
                    "4294967295",
                    "--machine-output",
                    artifact.to_str().unwrap(),
                ],
            })
            .status
            .success()
        );
        assert_eq!(std::fs::read(&artifact).unwrap(), artifact_bytes);
        for _ in 0..2 {
            success(invoke(Invocation {
                source: &artifact,
                arguments: &[
                    "run",
                    "--machine",
                    machine,
                    "--machine-expect-exit",
                    "42",
                ],
            }));
        }
        assert_eq!(std::fs::read(&artifact).unwrap(), artifact_bytes);
    }
    assert_eq!(std::fs::read(&source).unwrap(), source_bytes);
    assert!(std::fs::symlink_metadata(&symbolic).unwrap().is_symlink());
}

#[test]
fn cpu_run_preserves_source_and_artifact_from_stdout_aliases() {
    let directory = tempfile::tempdir().unwrap();
    let source = guest(Compilation {
        directory: directory.path(),
        backend: Backend::Cranelift,
        program: MEMORY_GUEST,
    });
    for machine in ["x86_64", "aarch64", "rv64"] {
        let artifact = directory.path().join(machine).with_extension("elf");
        success(invoke(Invocation {
            source: &source,
            arguments: &[
                "build",
                "--machine",
                machine,
                "--machine-output",
                artifact.to_str().unwrap(),
            ],
        }));
        for input in [&source, &artifact] {
            let bytes = std::fs::read(input).unwrap();
            let aliases = tempfile::tempdir_in(directory.path()).unwrap();
            let symbolic = aliases.path().join("symbolic");
            let hard = aliases.path().join("hard");
            std::os::unix::fs::symlink(input, &symbolic).unwrap();
            std::fs::hard_link(input, &hard).unwrap();
            for output in [input, &symbolic, &hard] {
                let result = invoke(Invocation {
                    source: input,
                    arguments: &[
                        "run",
                        "--machine",
                        machine,
                        "--machine-expect-exit",
                        "42",
                        "--machine-stdout",
                        output.to_str().unwrap(),
                    ],
                });
                assert_eq!(std::fs::read(input).unwrap(), bytes);
                assert_eq!(std::fs::read(output).unwrap(), bytes);
                assert!(!result.status.success());
            }
            assert!(std::fs::symlink_metadata(symbolic).unwrap().is_symlink());
            let stdout = aliases.path().join("stdout");
            std::fs::write(&stdout, b"previous output").unwrap();
            assert!(
                !invoke(Invocation {
                    source: input,
                    arguments: &[
                        "run",
                        "--machine",
                        machine,
                        "--machine-expect-exit",
                        "41",
                        "--machine-stdout",
                        stdout.to_str().unwrap(),
                    ],
                })
                .status
                .success()
            );
            assert_eq!(std::fs::read(&stdout).unwrap(), b"previous output");
            success(invoke(Invocation {
                source: input,
                arguments: &[
                    "run",
                    "--machine",
                    machine,
                    "--machine-expect-exit",
                    "42",
                    "--machine-stdout",
                    stdout.to_str().unwrap(),
                ],
            }));
            assert!(std::fs::read(stdout).unwrap().is_empty());
            assert_eq!(std::fs::read(input).unwrap(), bytes);
        }
    }
}

#[test]
fn llvm_rust_indirect_calls_survive_cpu_artifact_reuse_x86_64() {
    indirect_calls_survive_cpu_artifact_reuse(Indirect {
        backend: Backend::Llvm,
        machine: "x86_64",
    });
}

#[test]
fn llvm_rust_indirect_calls_survive_cpu_artifact_reuse_aarch64() {
    indirect_calls_survive_cpu_artifact_reuse(Indirect {
        backend: Backend::Llvm,
        machine: "aarch64",
    });
}

#[test]
fn llvm_rust_indirect_calls_survive_cpu_artifact_reuse_rv64() {
    indirect_calls_survive_cpu_artifact_reuse(Indirect {
        backend: Backend::Llvm,
        machine: "rv64",
    });
}

#[test]
fn cranelift_rust_indirect_calls_survive_cpu_artifact_reuse_x86_64() {
    indirect_calls_survive_cpu_artifact_reuse(Indirect {
        backend: Backend::Cranelift,
        machine: "x86_64",
    });
}

#[test]
fn cranelift_rust_indirect_calls_survive_cpu_artifact_reuse_aarch64() {
    indirect_calls_survive_cpu_artifact_reuse(Indirect {
        backend: Backend::Cranelift,
        machine: "aarch64",
    });
}

#[test]
fn cranelift_rust_indirect_calls_survive_cpu_artifact_reuse_rv64() {
    indirect_calls_survive_cpu_artifact_reuse(Indirect {
        backend: Backend::Cranelift,
        machine: "rv64",
    });
}

struct Indirect {
    backend: Backend,
    machine: &'static str,
}
fn indirect_calls_survive_cpu_artifact_reuse(selection: Indirect) {
    let Indirect { backend, machine } = selection;
    let directory = tempfile::tempdir().unwrap();
    let source = guest(Compilation {
        directory: directory.path(),
        backend,
        program: INDIRECT_GUEST,
    });
    let source_bytes = std::fs::read(&source).unwrap();
    let opened =
        polytime_core::portable::container::decode(&source_bytes).unwrap();
    let image = polyasm_format::executable::decode(
        opened
            .sections
            .iter()
            .find(|section| {
                section.standardized_kind()
                    == polyasm_format::SectionKind::PolytimeExecutable
            })
            .unwrap(),
    )
    .unwrap();
    // LLVM spells a symbolic FunctionAddress; Cranelift spells Xpcadd with
    // a function relocation. Both must retain a real indirect call.
    let opcodes: Vec<_> = image
        .functions()
        .iter()
        .flat_map(|function| function.instructions())
        .map(|instruction| instruction.opcode())
        .collect();
    let address_opcode = match backend {
        Backend::Llvm => polyasm_format::executable::Opcode::FunctionAddress,
        Backend::Cranelift => polyasm_format::executable::Opcode::Xpcadd,
    };
    assert!(opcodes.contains(&address_opcode));
    assert!(
        opcodes.contains(&polyasm_format::executable::Opcode::CallIndirect)
    );
    assert!(image.functions().iter().any(|function| {
        function.relocations().iter().any(|relocation| {
            relocation.target
                == polyasm_format::executable::RelocationTarget::Function
                && image
                    .functions()
                    .get(relocation.target_index as usize)
                    .is_some_and(|target| target.is_defined())
        })
    }));
    let artifact = directory.path().join(machine).with_extension("elf");
    success(invoke(Invocation {
        source: &source,
        arguments: &[
            "build",
            "--machine",
            machine,
            "--machine-output",
            artifact.to_str().unwrap(),
        ],
    }));
    let artifact_bytes = std::fs::read(&artifact).unwrap();
    for input in [&source, &artifact, &artifact] {
        success(invoke(Invocation {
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
            !invoke(Invocation {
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
        #[cfg(target_arch = "x86_64")]
        if machine == "x86_64" {
            success(invoke(Invocation {
                source: input,
                arguments: &[
                    "run",
                    "--machine",
                    machine,
                    "--machine-executor",
                    "native",
                    "--machine-expect-exit",
                    "42",
                ],
            }));
        }
        assert_eq!(std::fs::read(&artifact).unwrap(), artifact_bytes);
        assert_eq!(std::fs::read(&source).unwrap(), source_bytes);
    }
    assert_eq!(std::fs::read(&artifact).unwrap(), artifact_bytes);
    assert_eq!(std::fs::read(&source).unwrap(), source_bytes);
}

#[test]
fn llvm_rust_ubpf_artifact_preserves_linked_memory_and_private_stack() {
    ubpf_artifact_preserves_linked_memory_and_private_stack(Backend::Llvm);
}

fn ubpf_artifact_preserves_linked_memory_and_private_stack(backend: Backend) {
    let directory = tempfile::tempdir().unwrap();
    let source = guest(Compilation {
        directory: directory.path(),
        backend,
        program: MEMORY_GUEST,
    });
    let artifact = directory.path().join("memory.bpf");
    success(invoke(Invocation {
        source: &source,
        arguments: &[
            "build",
            "--machine",
            "ubpf",
            "--machine-output",
            artifact.to_str().unwrap(),
        ],
    }));
    let bytes = std::fs::read(&artifact).unwrap();
    let image = polytime_machine_linux::Program::decode(&bytes).unwrap();
    let initial = image.linked_data().unwrap();
    assert!(initial.relocations.is_empty());
    let opened = polytime_core::portable::container::decode(
        &std::fs::read(&source).unwrap(),
    )
    .unwrap();
    assert_eq!(initial.bytes.len() as u64, opened.header.memory_bytes);
    let linked = polytime_core::portable::link::link(
        polytime_core::portable::link::Linkable {
            sections: &opened.sections,
            header: opened.header,
            heap_end: polytime_core::geometry::stack_base(),
        },
    )
    .unwrap();
    let executable = polyasm_format::executable::decode(
        opened
            .sections
            .iter()
            .find(|section| {
                section.standardized_kind()
                    == polyasm_format::SectionKind::PolytimeExecutable
            })
            .unwrap(),
    )
    .unwrap();
    // Resolve named statics through the actual linker placements. LLVM's
    // other data objects can contain the same bytes as SEED. The statics keep
    // ordinary Rust linkage, so each one is read by its demangled path.
    let static_offset = |name| {
        let path = format!("polyasm_cpu_guest::{name}");
        let records: Vec<_> = executable
            .data()
            .iter()
            .enumerate()
            .filter(|(_, object)| {
                format!("{:#}", ::rustc_demangle::demangle(&object.name))
                    == path
            })
            .collect();
        assert_eq!(records.len(), 1, "expected one static named {name}");
        let (ordinal, object) = records[0];
        assert_eq!(object.bytes.len(), 8);
        let placement = linked
            .data_placement(polytime_core::portable::link::DataOrdinal {
                ordinal: u32::try_from(ordinal).unwrap(),
            })
            .unwrap();
        assert!(placement.writable);
        usize::try_from(placement.start.address).unwrap()
    };
    let seed = static_offset("SEED");
    let total = static_offset("TOTAL");
    assert_ne!(seed, total);
    assert_eq!(&initial.bytes[seed..seed + 8], &7_u64.to_le_bytes());
    assert_eq!(&initial.bytes[total..total + 8], &0_u64.to_le_bytes());
    let mut expected_memory = initial.bytes.clone();
    expected_memory[total..total + 8].copy_from_slice(&21_u64.to_le_bytes());
    let mut results = Vec::new();
    for input in [&source, &artifact] {
        let output = directory.path().join("result.bin");
        success(invoke(Invocation {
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
        let memory = std::fs::read(&output).unwrap();
        assert_eq!(memory.len(), initial.bytes.len());
        assert_eq!(&memory[seed..seed + 8], &7_u64.to_le_bytes());
        assert_eq!(&memory[total..total + 8], &21_u64.to_le_bytes());
        // Matching paths alone could hide the same private-stack corruption
        // in both executions. Every byte outside TOTAL must stay unchanged.
        assert_eq!(memory, expected_memory);
        results.push(memory);
        std::fs::remove_file(&output).unwrap();
        // Failed result validation must not publish a successful memory dump.
        assert!(
            !invoke(Invocation {
                source: input,
                arguments: &[
                    "run",
                    "--machine",
                    "ubpf",
                    "--machine-expect",
                    "r0=41",
                    "--machine-memory-output",
                    output.to_str().unwrap(),
                ],
            })
            .status
            .success()
        );
        assert!(!output.exists());
    }
    assert_eq!(results[0], results[1]);

    for extended in [false, true] {
        let mut replacement = initial.bytes.clone();
        replacement[seed..seed + 8].copy_from_slice(&4_u64.to_le_bytes());
        if extended {
            // A caller-owned suffix must survive execution as well as the
            // initialized allocation, even when it exceeds the header.
            replacement.extend_from_slice(&[0xA5; 17]);
        } else {
            replacement.truncate(seed + 8);
        }
        let prefix = directory.path().join("replacement.bin");
        std::fs::write(&prefix, &replacement).unwrap();
        let mut expected_memory = initial.bytes.clone();
        expected_memory.resize(initial.bytes.len().max(replacement.len()), 0);
        expected_memory[..replacement.len()].copy_from_slice(&replacement);
        expected_memory[total..total + 8].copy_from_slice(&6_u64.to_le_bytes());
        let mut outputs = Vec::new();
        for input in [&source, &artifact] {
            let output = directory.path().join("replacement-result.bin");
            success(invoke(Invocation {
                source: input,
                arguments: &[
                    "run",
                    "--machine",
                    "ubpf",
                    "--machine-memory",
                    prefix.to_str().unwrap(),
                    "--machine-expect",
                    "r0=27",
                    "--machine-memory-output",
                    output.to_str().unwrap(),
                ],
            }));
            let memory = std::fs::read(&output).unwrap();
            assert_eq!(
                memory.len(),
                initial.bytes.len().max(replacement.len())
            );
            assert_eq!(&memory[seed..seed + 8], &4_u64.to_le_bytes());
            assert_eq!(&memory[total..total + 8], &6_u64.to_le_bytes());
            if extended {
                assert_eq!(&memory[initial.bytes.len()..], &[0xA5; 17]);
            }
            assert_eq!(memory, expected_memory);
            outputs.push(memory);
        }
        assert_eq!(outputs[0], outputs[1]);
        assert_eq!(std::fs::read(&prefix).unwrap(), replacement);
    }
    assert_eq!(std::fs::read(&artifact).unwrap(), bytes);
}

#[test]
fn rust_traps_report_a_failure_status_on_all_cpu_instruction_sets() {
    let directory = tempfile::tempdir().unwrap();
    for backend in [Backend::Llvm, Backend::Cranelift] {
        let backend_directory = directory.path().join(backend.name());
        std::fs::create_dir(&backend_directory).unwrap();
        let source = guest(Compilation {
            directory: &backend_directory,
            backend,
            program: TRAP_GUEST,
        });
        for machine in ["x86_64", "aarch64", "rv64"] {
            let image = backend_directory.join(machine).with_extension("elf");
            success(invoke(Invocation {
                source: &source,
                arguments: &[
                    "build",
                    "--machine",
                    machine,
                    "--machine-output",
                    image.to_str().unwrap(),
                ],
            }));
            // A CPU trap can be a process signal or a nonzero machine status.
            // Neither may be accepted as a successful return of register R0.
            let trapped = invoke(Invocation {
                source: &image,
                arguments: &["run", "--machine", machine],
            });
            assert!(!trapped.status.success());
            #[cfg(feature = "tracing")]
            assert!(
                String::from_utf8_lossy(&trapped.stdout)
                    .contains("guest ended with"),
                "the image must fail during CPU execution: {trapped:?}"
            );
        }
    }
}
