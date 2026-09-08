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
#[unsafe(no_mangle)]
pub static mut SEED: u64 = 7;
#[unsafe(no_mangle)]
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
fn rust_polyasm_builds_and_executes_on_all_cpu_instruction_sets() {
    let directory = tempfile::tempdir().unwrap();
    for backend in [Backend::Llvm, Backend::Cranelift] {
        let backend_directory = directory.path().join(backend.name());
        std::fs::create_dir(&backend_directory).unwrap();
        let source = guest(Compilation {
            directory: &backend_directory,
            backend,
            program: MEMORY_GUEST,
        });
        for (machine, number) in
            [("x86_64", 62_u16), ("aarch64", 183), ("rv64", 243)]
        {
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
            let bytes = std::fs::read(&image).unwrap();
            assert_eq!(&bytes[..4], b"\x7fELF");
            assert_eq!(u16::from_le_bytes([bytes[18], bytes[19]]), number);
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
                        backend_directory.join("missing.elf").to_str().unwrap(),
                    ]
                })
                .status
                .success()
            );
        }
    }
}

#[test]
fn cranelift_rust_ubpf_artifact_preserves_linked_memory_and_private_stack() {
    let directory = tempfile::tempdir().unwrap();
    let source = guest(Compilation {
        directory: directory.path(),
        backend: Backend::Cranelift,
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
        assert_ne!(memory, initial.bytes, "Rust must mutate its TOTAL static");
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

    // Locate the initialized Rust SEED in the linked image, rather than
    // assuming a linker order for its two independently named statics.
    let seeds: Vec<_> = initial
        .bytes
        .windows(8)
        .enumerate()
        .filter_map(|(offset, bytes)| {
            (bytes == 7_u64.to_le_bytes()).then_some(offset)
        })
        .collect();
    assert_eq!(seeds.len(), 1);
    let seed = seeds[0];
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
            if extended {
                assert_eq!(&memory[initial.bytes.len()..], &[0xA5; 17]);
            }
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
