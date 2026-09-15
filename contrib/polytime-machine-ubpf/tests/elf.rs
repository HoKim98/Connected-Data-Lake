//! The pinned upstream ELF corpus executes through the independent Rust VM.

use ::polyasm_format::register::Register;
use ::polytime_machine_ebpf::Insn;
use ::polytime_machine_ubpf::{
    Environment, HelperCalling, Result, UbpfMachine, UbpfMachineOptions,
    elf::{DataSymbol, Elf, HelperSymbol},
};

fn helper(calling: HelperCalling<'_>) -> Result<u64> {
    assert_eq!(calling.ordinal, 3);
    Ok(calling.arguments[0].isqrt())
}

#[test]
fn all_upstream_elf_objects_reach_their_expected_boundary() {
    let mut count = 0;
    let mut executed = 0;
    let mut refused = 0;
    for line in include_str!("fixtures/ubpf-elf.data")
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
    {
        let columns: Vec<_> = line.split('|').collect();
        let [name, expected, encoded] = columns.as_slice() else {
            panic!("an upstream ELF fixture has invalid columns")
        };
        let bytes: Vec<u8> = encoded
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                u8::from_str_radix(str::from_utf8(pair).unwrap(), 16).unwrap()
            })
            .collect();
        let mut instructions = [Insn::EMPTY; 128];
        let symbols = [HelperSymbol {
            name: "sqrti",
            ordinal: 3,
        }];
        let linked = Elf {
            bytes: &bytes,
            entry: None,
            helpers: &symbols,
            data: &[],
        }
        .link(&mut instructions);
        if *expected == "reject" {
            assert!(linked.is_err(), "{name} unexpectedly linked");
            refused += 1;
        } else {
            let program = linked.unwrap_or_else(|error| {
                panic!("{name} could not link: {error}")
            });
            let mut memory = [0; 4096];
            let mut machine = UbpfMachine::<10, 128, 8>::new(
                &mut memory,
                UbpfMachineOptions {
                    frame_bytes: 512,
                    ..UbpfMachineOptions::default()
                },
            );
            machine.serve_helpers(helper);
            machine.adopt(0, program).unwrap_or_else(|error| {
                panic!("{name} could not load: {error}")
            });
            machine
                .enter(0)
                .unwrap_or_else(|error| panic!("{name} stopped: {error}"));
            assert_eq!(
                machine.registers()[usize::from(Register::R0.number())],
                u64::from_str_radix(expected.trim_start_matches("0x"), 16)
                    .unwrap(),
                "{name}"
            );
            executed += 1;
        }
        count += 1;
    }
    assert_eq!((count, executed, refused), (21, 1, 20));
}

#[test]
fn upstream_unrelocated_local_call_survives_named_entry_placement() {
    let bytes = object_fixture("ubpf-unrelocated-call.s");
    let mut instructions = [Insn::EMPTY; 16];
    let linked = Elf {
        bytes: &bytes,
        entry: Some("entry"),
        helpers: &[],
        data: &[],
    }
    .link(&mut instructions)
    .unwrap();
    let mut memory = [0; 4096];
    let mut machine = UbpfMachine::<10, 16, 8>::new(
        &mut memory,
        UbpfMachineOptions {
            frame_bytes: 512,
            ..UbpfMachineOptions::default()
        },
    );
    machine.adopt(0, linked).unwrap();
    assert_eq!(machine.enter(0).unwrap(), 7);
    assert_eq!(machine.retired(), 4);
}

#[test]
fn clang_call_and_data_relocations_use_guest_addresses() {
    let bytes = object_fixture("relocations.c");
    let mut instructions = [Insn::EMPTY; 32];
    let data = [DataSymbol {
        section: ".data",
        name: "value",
        address: 8,
    }];
    let linked = Elf {
        bytes: &bytes,
        entry: Some("entry"),
        helpers: &[],
        data: &data,
    }
    .link(&mut instructions)
    .unwrap();
    let mut memory = [0; 4096];
    memory[8..12].copy_from_slice(&11_u32.to_le_bytes());
    let mut machine = UbpfMachine::<10, 32, 8>::new(
        &mut memory,
        UbpfMachineOptions {
            frame_bytes: 512,
            ..UbpfMachineOptions::default()
        },
    );
    machine.adopt(0, linked).unwrap();
    assert_eq!(machine.enter(0).unwrap(), 22);
}

#[test]
fn every_truncated_object_and_overflowing_section_table_is_refused() {
    let bytes = object_fixture("ubpf-unrelocated-call.s");
    for length in 0..bytes.len() {
        let mut instructions = [Insn::EMPTY; 16];
        assert!(
            Elf {
                bytes: &bytes[..length],
                entry: Some("entry"),
                helpers: &[],
                data: &[]
            }
            .link(&mut instructions)
            .is_err(),
            "truncated at {length}"
        );
    }
    for offset in [u64::MAX, u64::MAX - 63, bytes.len() as u64] {
        let mut invalid = bytes.to_vec();
        invalid[40..48].copy_from_slice(&offset.to_le_bytes());
        let mut instructions = [Insn::EMPTY; 16];
        assert!(
            Elf {
                bytes: &invalid,
                entry: Some("entry"),
                helpers: &[],
                data: &[]
            }
            .link(&mut instructions)
            .is_err()
        );
    }
}

// Compile source fixtures into a temporary directory, never into the source
// tree.
fn object_fixture(source: &str) -> Vec<u8> {
    let directory =
        tempfile::tempdir().expect("temporary ELF fixture directory");
    let output = directory.path().join("fixture.o");
    let compiler =
        std::env::var_os("BPF_CLANG").unwrap_or_else(|| "clang-18".into());
    let result = std::process::Command::new(compiler)
        .args(["-target", "bpf", "-O2", "-c"])
        .arg(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/source")
                .join(source),
        )
        .arg("-o")
        .arg(&output)
        .output()
        .expect("BPF Clang is required for ELF source fixtures");
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    std::fs::read(output).expect("compiled ELF fixture")
}
