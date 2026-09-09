//! Original Rust packet switches pass through the command-line native consumer.

#![cfg(feature = "machine-targets")]

use polytime_backend_jit::analysis::Bodies;
use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
};

struct Subject {
    source: PathBuf,
    record: String,
}

fn subjects() -> [Subject; 2] {
    [
        ("POLYTIME_FIRST_SWITCH_POLY", "polyasm_entry", false),
        ("POLYTIME_LATER_SWITCH_POLY", "packet_switch", true),
    ]
    .map(|(variable, function, later)| {
        let source =
            PathBuf::from(std::env::var_os(variable).unwrap_or_else(|| {
                panic!("{variable} must name the original Rust packet switch")
            }));
        let bytes = std::fs::read(&source).unwrap();
        let bodies = Bodies::open(&bytes).unwrap();
        let body = bodies
            .bodies()
            .iter()
            .find(|body| bodies.name(body) == function.as_bytes())
            .expect("the original switch body is present");
        assert_eq!(body.first > 0, later);
        assert!(bodies.window(body).iter().any(|step| {
            step.opcode == polyasm_format::executable::Opcode::BrTable32
        }));
        Subject {
            source,
            record: body.record.to_string(),
        }
    })
}

fn invoke(source: &Path, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_wasm-direct"))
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

#[test]
#[ignore = "requires POLYTIME_FIRST_SWITCH_POLY and POLYTIME_LATER_SWITCH_POLY"]
fn rust_packet_switches_preserve_full_width_indices_in_cli_artifacts() {
    let directory = tempfile::tempdir().unwrap();
    let packet = directory.path().join("packet.bin");
    let saved = directory.path().join("packet-output.bin");
    let bytes = [17, 34, 51, 68, 85, 102, 119];
    std::fs::write(&packet, bytes).unwrap();
    for subject in subjects() {
        let artifact = directory.path().join("switch.bpf");
        success(invoke(
            &subject.source,
            &[
                "build",
                "--machine",
                "ubpf",
                "--machine-record",
                &subject.record,
                "--machine-output",
                artifact.to_str().unwrap(),
            ],
        ));
        for source in [&subject.source, &artifact] {
            for index in [
                0,
                1,
                2,
                3,
                4,
                5,
                6,
                9,
                0x7fff_ffff,
                0x8000_0000,
                0xffff_ffff,
                0x1_0000_0000,
                0x1_0000_0001,
                0x7fff_ffff_ffff_ffff,
                0x8000_0000_0000_0000,
                u64::MAX,
            ] {
                let input = format!("r1={index}");
                let expected =
                    bytes[if index < 6 { index as usize } else { 6 }];
                let expected = format!("r0={expected}");
                let mut arguments = vec![
                    "run",
                    "--machine",
                    "ubpf",
                    "--machine-register",
                    &input,
                    "--machine-packet",
                    packet.to_str().unwrap(),
                    "--machine-packet-output",
                    saved.to_str().unwrap(),
                    "--machine-expect",
                    &expected,
                ];
                if source == &subject.source {
                    arguments.extend(["--machine-record", &subject.record]);
                }
                success(invoke(source, &arguments));
                assert_eq!(std::fs::read(&saved).unwrap(), bytes);
            }
        }
    }
}

#[test]
#[ignore = "requires POLYTIME_FIRST_SWITCH_POLY and POLYTIME_LATER_SWITCH_POLY"]
fn unsupported_cpu_packet_switches_preserve_existing_outputs() {
    let directory = tempfile::tempdir().unwrap();
    for subject in subjects() {
        let original = std::fs::read(&subject.source).unwrap();
        for machine in ["x86_64", "aarch64", "rv64", "dpu"] {
            let output = directory.path().join(machine);
            std::fs::write(&output, b"previous artifact").unwrap();
            assert!(
                !invoke(
                    &subject.source,
                    &[
                        "build",
                        "--machine",
                        machine,
                        "--machine-record",
                        &subject.record,
                        "--machine-output",
                        output.to_str().unwrap(),
                    ],
                )
                .status
                .success()
            );
            assert_eq!(std::fs::read(output).unwrap(), b"previous artifact");
            assert_eq!(std::fs::read(&subject.source).unwrap(), original);
        }
    }
}

#[test]
#[ignore = "requires POLYTIME_FIRST_SWITCH_POLY and POLYTIME_LATER_SWITCH_POLY"]
fn rust_packet_switches_execute_native_x86_64_packet_segments() {
    let directory = tempfile::tempdir().unwrap();
    let packet = directory.path().join("packet.bin");
    let bytes = [17, 34, 51, 68, 85, 102, 119];
    std::fs::write(&packet, bytes).unwrap();
    for subject in subjects() {
        for index in [
            0_u64,
            1,
            2,
            3,
            4,
            5,
            6,
            9,
            0xffff_ffff,
            0x1_0000_0000,
            0x1_0000_0001,
            u64::MAX,
        ] {
            let input = format!("r1={index}");
            let expected =
                bytes[if index < 6 { index as usize } else { 6 }].to_string();
            let artifact = directory.path().join("switch.elf");
            let source_arguments = [
                "--machine-record",
                &subject.record,
                "--machine-register",
                &input,
                "--machine-packet",
                packet.to_str().unwrap(),
            ];
            let mut build = vec![
                "build",
                "--machine",
                "x86_64",
                "--machine-output",
                artifact.to_str().unwrap(),
            ];
            build.extend(source_arguments);
            success(invoke(&subject.source, &build));
            let image = std::fs::read(&artifact).unwrap();
            assert_eq!(u16::from_le_bytes([image[56], image[57]]), 3);
            assert_eq!(
                u32::from_le_bytes(image[180..184].try_into().unwrap()),
                4
            );
            let mut run = vec![
                "run",
                "--machine",
                "x86_64",
                "--machine-expect-exit",
                &expected,
            ];
            success(invoke(&artifact, &run));
            run.extend(source_arguments);
            success(invoke(&subject.source, &run));
            assert_eq!(std::fs::read(&packet).unwrap(), bytes);
            assert_eq!(std::fs::read(&artifact).unwrap(), image);
        }
    }
}
