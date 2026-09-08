//! The real Linux verifier and test-run boundary judge data-map ownership.

#![cfg(all(feature = "std", target_os = "linux"))]

use ::polytime_machine_linux::{
    DataUpdate, Insn, LinkedData, LinkedProgram, LinuxProgram, Load,
    MapValueRelocation, Program, ProgramType, TestRun,
};
use ::std::{collections::BTreeSet, path::PathBuf, process::Command};

#[derive(Clone, Copy)]
#[repr(u8)]
enum Register {
    Return = 0,
    Argument = 1,
    Second = 2,
    Third = 3,
    Fourth = 4,
    Fifth = 5,
    SavedFirst = 6,
    SavedSecond = 7,
    SavedThird = 8,
    SavedFourth = 9,
}

struct DataProgram {
    initial: Vec<u8>,
    offset: u32,
    destination: Register,
    increment: bool,
    load_byte: bool,
}

fn image(request: DataProgram) -> Program {
    let mut instructions = vec![
        Insn {
            opcode: 0x18,
            registers: request.destination as u8,
            ..Insn::EMPTY
        },
        Insn::EMPTY,
        Insn {
            opcode: if request.load_byte { 0x71 } else { 0x61 },
            registers: (request.destination as u8) << 4,
            ..Insn::EMPTY
        },
    ];
    if request.increment {
        instructions.extend([
            Insn {
                opcode: 0x04,
                immediate: 1,
                ..Insn::EMPTY
            },
            Insn {
                opcode: 0x63,
                registers: request.destination as u8,
                ..Insn::EMPTY
            },
        ]);
    }
    instructions.push(Insn {
        opcode: 0x95,
        ..Insn::EMPTY
    });
    Program::linked(LinkedProgram {
        instructions,
        data: LinkedData {
            bytes: request.initial,
            relocations: vec![MapValueRelocation {
                instruction: 0,
                data_offset: request.offset,
            }],
        },
    })
    .unwrap()
}

fn load(program: &Program) -> LinuxProgram {
    LinuxProgram::load(Load {
        program,
        program_type: ProgramType::Xdp,
    })
    .expect("Linux verifies real map-value provenance")
}

fn run(program: &LinuxProgram) -> u32 {
    program
        .test_run(TestRun {
            input: &[0_u8; 64],
            repeat: 1,
        })
        .expect("Linux executes the owned map program")
        .return_value
}

fn bpf_descriptors() -> BTreeSet<PathBuf> {
    ::std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|entry| {
            let entry = entry.unwrap();
            let target = ::std::fs::read_link(entry.path()).ok()?;
            target
                .to_string_lossy()
                .contains("bpf")
                .then_some(entry.path())
        })
        .collect()
}

#[test]
fn kernel_linked_data_initialization_mutation_isolation_and_cleanup() {
    const CHILD: &str = "POLYTIME_LINUX_LINKED_DATA_CHILD";
    const NAME: &str =
        "kernel_linked_data_initialization_mutation_isolation_and_cleanup";
    if ::std::env::var_os(CHILD).is_none() {
        let output = Command::new("sudo")
            .args(["-n", "env"])
            .arg(format!("{CHILD}=1"))
            .arg(::std::env::current_exe().unwrap())
            .args([NAME, "--exact", "--nocapture"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stdout)
                .contains("1 passed; 0 failed")
        );
        return;
    }
    let before = bpf_descriptors();
    let artifact = image(DataProgram {
        initial: 42_u64.to_le_bytes().to_vec(),
        offset: 0,
        destination: Register::Argument,
        increment: true,
        load_byte: false,
    });
    let encoded = artifact.encode();
    let mut first = load(&Program::decode(&encoded).unwrap());
    let mut second = load(&artifact);
    drop(artifact);
    assert_eq!(bpf_descriptors().len(), before.len() + 4);
    assert_eq!(first.read_data().unwrap(), 42_u64.to_le_bytes());
    assert_eq!(run(&first), 43);
    // A refused test-run must leave the already loaded program and its data
    // usable, with no additional descriptor ownership.
    assert!(
        first
            .test_run(TestRun {
                input: &[],
                repeat: 1,
            })
            .is_err()
    );
    assert_eq!(first.read_data().unwrap(), 43_u64.to_le_bytes());
    assert_eq!(bpf_descriptors().len(), before.len() + 4);
    assert_eq!(run(&first), 44);
    assert_eq!(first.read_data().unwrap(), 44_u64.to_le_bytes());
    assert_eq!(
        first
            .test_run(TestRun {
                input: &[0_u8; 64],
                repeat: 7,
            })
            .unwrap()
            .return_value,
        51
    );
    assert_eq!(first.read_data().unwrap(), 51_u64.to_le_bytes());
    assert_eq!(second.read_data().unwrap(), 42_u64.to_le_bytes());
    first
        .update_data(DataUpdate {
            bytes: &100_u64.to_le_bytes(),
        })
        .unwrap();
    assert_eq!(run(&first), 101);
    assert_eq!(run(&second), 43);
    first.reset_data().unwrap();
    assert_eq!(run(&first), 43);
    for length in [0, 1, 7, 9, 16] {
        assert!(
            first
                .update_data(DataUpdate {
                    bytes: &vec![0; length]
                })
                .is_err()
        );
    }
    assert_eq!(first.read_data().unwrap(), 43_u64.to_le_bytes());
    drop(first);
    assert_eq!(bpf_descriptors().len(), before.len() + 2);
    second.reset_data().unwrap();
    assert_eq!(run(&second), 43);
    drop(second);
    assert_eq!(bpf_descriptors(), before);

    for destination in [
        Register::Return,
        Register::Argument,
        Register::Second,
        Register::Third,
        Register::Fourth,
        Register::Fifth,
        Register::SavedFirst,
        Register::SavedSecond,
        Register::SavedThird,
        Register::SavedFourth,
    ] {
        for offset in [0, 7, 8, 16, 32767, 32768, 65535, 65536, 65543] {
            let mut initial = vec![0; offset + 1];
            initial[offset] = 213;
            let artifact = image(DataProgram {
                initial,
                offset: offset as u32,
                destination,
                increment: false,
                load_byte: true,
            });
            let program = load(&Program::decode(&artifact.encode()).unwrap());
            assert_eq!(run(&program), 213);
        }
    }
    assert_eq!(bpf_descriptors(), before);

    // Two native sites name different bytes of the same allocation. A
    // full-width load/store must retain the upper bits and every other byte.
    for value in [
        0_u64,
        1,
        u32::MAX as u64,
        1_u64 << 32,
        1_u64 << 63,
        0xfedc_ba98_7654_3210,
        u64::MAX,
    ] {
        let mut initial = vec![0xa5; 41];
        initial[8..16].copy_from_slice(&value.to_le_bytes());
        let artifact = Program::linked(LinkedProgram {
            instructions: vec![
                Insn {
                    opcode: 0x18,
                    registers: Register::Argument as u8,
                    ..Insn::EMPTY
                },
                Insn::EMPTY,
                Insn {
                    opcode: 0x18,
                    registers: Register::Second as u8,
                    ..Insn::EMPTY
                },
                Insn::EMPTY,
                Insn {
                    opcode: 0x79,
                    registers: ((Register::Argument as u8) << 4)
                        | Register::Third as u8,
                    ..Insn::EMPTY
                },
                Insn {
                    opcode: 0x7b,
                    registers: ((Register::Third as u8) << 4)
                        | Register::Second as u8,
                    ..Insn::EMPTY
                },
                Insn {
                    opcode: 0xb7,
                    registers: Register::Return as u8,
                    immediate: 42,
                    ..Insn::EMPTY
                },
                Insn {
                    opcode: 0x95,
                    ..Insn::EMPTY
                },
            ],
            data: LinkedData {
                bytes: initial.clone(),
                relocations: vec![
                    MapValueRelocation {
                        instruction: 0,
                        data_offset: 8,
                    },
                    MapValueRelocation {
                        instruction: 2,
                        data_offset: 24,
                    },
                ],
            },
        })
        .unwrap();
        let encoded = artifact.encode();
        let mut program = load(&Program::decode(&encoded).unwrap());
        assert_eq!(bpf_descriptors().len(), before.len() + 2);
        assert_eq!(run(&program), 42);
        let mut expected = initial.clone();
        expected[24..32].copy_from_slice(&value.to_le_bytes());
        assert_eq!(program.read_data().unwrap(), expected);
        program.reset_data().unwrap();
        assert_eq!(program.read_data().unwrap(), initial);
        assert_eq!(artifact.encode(), encoded, "loading never binds the image");
    }
    assert_eq!(bpf_descriptors(), before);

    // A valid address at the final byte does not authorize a four-byte load.
    // The loader supplies provenance; Linux retains the access-width decision.
    let invalid = image(DataProgram {
        initial: vec![0; 8],
        offset: 7,
        destination: Register::Argument,
        increment: false,
        load_byte: false,
    });
    for _ in 0..64 {
        assert!(
            LinuxProgram::load(Load {
                program: &invalid,
                program_type: ProgramType::Xdp
            })
            .is_err()
        );
        assert_eq!(
            bpf_descriptors(),
            before,
            "a verifier refusal must close its temporary map"
        );
    }
    let raw = Program::from_instructions(vec![
        Insn {
            opcode: 0xb7,
            immediate: 42,
            ..Insn::EMPTY
        },
        Insn {
            opcode: 0x95,
            ..Insn::EMPTY
        },
    ])
    .unwrap();
    let mut raw = load(&raw);
    assert!(raw.read_data().is_err());
    assert!(raw.update_data(DataUpdate { bytes: &[] }).is_err());
    assert!(raw.reset_data().is_err());
    assert_eq!(run(&raw), 42);
    drop(raw);
    assert_eq!(bpf_descriptors(), before);

    // A socket filter uses the same owned data contract without an XDP link.
    // An allocation remains available even when no instruction references it.
    let socket_artifact = image(DataProgram {
        initial: 42_u64.to_le_bytes().to_vec(),
        offset: 0,
        destination: Register::Argument,
        increment: true,
        load_byte: false,
    });
    let mut program = LinuxProgram::load(Load {
        program: &socket_artifact,
        program_type: ProgramType::SocketFilter,
    })
    .expect("Linux verifies linked data in the socket-filter context");
    assert_eq!(run(&program), 43);
    program
        .update_data(DataUpdate {
            bytes: &100_u64.to_le_bytes(),
        })
        .unwrap();
    assert_eq!(run(&program), 101);
    program.reset_data().unwrap();
    assert_eq!(run(&program), 43);
    drop(program);
    assert_eq!(bpf_descriptors(), before);

    let unreferenced_artifact = Program::linked(LinkedProgram {
        instructions: vec![
            Insn {
                opcode: 0xb7,
                immediate: 42,
                ..Insn::EMPTY
            },
            Insn {
                opcode: 0x95,
                ..Insn::EMPTY
            },
        ],
        data: LinkedData {
            bytes: vec![0xa5; 17],
            relocations: vec![],
        },
    })
    .unwrap();
    let mut program =
        load(&Program::decode(&unreferenced_artifact.encode()).unwrap());
    assert_eq!(program.read_data().unwrap(), vec![0xa5; 17]);
    program
        .update_data(DataUpdate { bytes: &[0x5a; 17] })
        .unwrap();
    assert_eq!(run(&program), 42);
    assert_eq!(program.read_data().unwrap(), vec![0x5a; 17]);
    program.reset_data().unwrap();
    assert_eq!(program.read_data().unwrap(), vec![0xa5; 17]);
    drop(program);
    assert_eq!(bpf_descriptors(), before);
}
