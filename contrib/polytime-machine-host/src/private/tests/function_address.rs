//! Standalone function identity, returning dispatch, and refusal regressions.

use super::*;

#[test]
fn standalone_function_address_reaches_an_indirect_only_record_and_returns() {
    run(Running {
        records: vec![
            vec![
                Row {
                    opcode: Opcode::FunctionAddress,
                    registers: vec![Register::R1],
                    suffix: vec![0; 8],
                    call: Some(2),
                    ..Row::returning()
                },
                constant(Constant {
                    register: Register::R0,
                    value: 21,
                }),
                Row {
                    opcode: Opcode::CallIndirect,
                    registers: vec![Register::R1],
                    ..Row::returning()
                },
                Row {
                    opcode: Opcode::Xadd64U8,
                    registers: vec![Register::R0, Register::R0],
                    suffix: vec![1],
                    ..Row::returning()
                },
                Row::returning(),
            ],
            vec![
                constant(Constant {
                    register: Register::R0,
                    value: 99,
                }),
                Row::returning(),
            ],
            vec![
                Row {
                    opcode: Opcode::Xadd64U8,
                    registers: vec![Register::R0, Register::R0],
                    suffix: vec![20],
                    ..Row::returning()
                },
                Row::returning(),
            ],
        ],
        expected: Some(42),
        name: "function address, skipped ordinal, and returning indirect call",
    });
}

#[test]
fn standalone_invalid_indirect_address_returns_trapped_status() {
    run(Running {
        records: vec![vec![
            constant(Constant {
                register: Register::R1,
                value: 1,
            }),
            Row {
                opcode: Opcode::CallIndirect,
                registers: vec![Register::R1],
                ..Row::returning()
            },
            Row::returning(),
        ]],
        expected: Some(125),
        name: "invalid indirect target",
    });
}

#[test]
fn standalone_external_service_is_refused() {
    let input = image(vec![vec![
        Row {
            opcode: Opcode::EpipeRunHost,
            registers: vec![
                Register::R0,
                Register::R1,
                Register::R2,
                Register::R3,
            ],
            ..Row::returning()
        },
        Row::returning(),
    ]]);
    for architecture in [Cpu::X86_64, Cpu::Aarch64, Cpu::Riscv64] {
        let failure = Build {
            container: &input,
            architecture,
            entry: None,
        }
        .build()
        .unwrap_err();
        assert_eq!(
            failure.kind(),
            &wasm_direct_core::error::ErrorKind::Unsupported,
            "{failure:?}"
        );
    }
}

/// Explicit fixture input keeps this integration check independent of rustc.
#[test]
#[ignore = "requires POLYTIME_HOST_FIXTURE and POLYTIME_HOST_ARTIFACTS"]
fn standalone_retained_fixture_returns_42_on_repeated_artifact_execution() {
    let source = std::env::var_os("POLYTIME_HOST_FIXTURE").unwrap();
    let directory = std::path::PathBuf::from(
        std::env::var_os("POLYTIME_HOST_ARTIFACTS").unwrap(),
    );
    std::fs::create_dir_all(&directory).unwrap();
    let input = std::fs::read(&source).unwrap();
    for (cpu, architecture, name) in [
        (Cpu::X86_64, Architecture::X86_64, "x86_64"),
        (Cpu::Aarch64, Architecture::Aarch64, "aarch64"),
        (Cpu::Riscv64, Architecture::Riscv64, "rv64"),
    ] {
        let bytes = Build {
            container: &input,
            architecture: cpu,
            entry: None,
        }
        .build()
        .unwrap();
        let path = directory.join(name).with_extension("elf");
        std::fs::write(&path, &bytes).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .unwrap();
        let image = CString::new(path.as_os_str().as_bytes()).unwrap();
        for iteration in 0..3 {
            let output = User {
                architecture,
                executable: None,
                image: &image,
                arguments: &[],
                environment: &[],
                input: &[],
                sysroot: None,
                cpu: None,
                limits: Limits {
                    timeout: Duration::from_secs(15),
                    output_bytes: 1024 * 1024,
                },
            }
            .command()
            .run()
            .unwrap();
            std::fs::write(
                directory.join(format!("{name}-{iteration}.log")),
                format!("{output:?}\n"),
            )
            .unwrap();
            assert_eq!(
                output.status,
                polytime_machine_qemu::Status::Exited(42),
                "{cpu:?}: {output:?}"
            );
            if cpu == Cpu::X86_64 {
                let native =
                    std::process::Command::new(&path).output().unwrap();
                std::fs::write(
                    directory.join(format!("native-{iteration}.log")),
                    format!("{native:?}\n"),
                )
                .unwrap();
                assert_eq!(native.status.code(), Some(42), "{native:?}");
            }
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
        }
    }
    assert_eq!(std::fs::read(&source).unwrap(), input);
}

#[test]
fn standalone_invalid_indirect_status_crosses_every_direct_call_form() {
    for (opcode, registers) in [
        (Opcode::Call, vec![]),
        (Opcode::Call1, vec![Register::R0]),
        (Opcode::Call2, vec![Register::R0, Register::R1]),
        (
            Opcode::Call3,
            vec![Register::R0, Register::R1, Register::R2],
        ),
        (
            Opcode::Call4,
            vec![Register::R0, Register::R1, Register::R2, Register::R3],
        ),
    ] {
        run(Running {
            records: vec![
                vec![
                    Row {
                        opcode,
                        registers,
                        suffix: vec![0; 4],
                        call: Some(1),
                        ..Row::returning()
                    },
                    constant(Constant {
                        register: Register::R0,
                        value: 99,
                    }),
                    Row::returning(),
                ],
                vec![
                    constant(Constant {
                        register: Register::R1,
                        value: 1,
                    }),
                    Row {
                        opcode: Opcode::CallIndirect,
                        registers: vec![Register::R1],
                        ..Row::returning()
                    },
                    Row::returning(),
                ],
            ],
            expected: Some(125),
            name: "nested invalid indirect target",
        });
    }
}
