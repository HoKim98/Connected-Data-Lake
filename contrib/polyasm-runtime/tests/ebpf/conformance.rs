//! Differential and authoritative conformance tests for the built-in machine.

extern crate std;

use alloc::{string::String, vec::Vec};
use std::collections::BTreeSet;
#[cfg(target_os = "linux")]
use std::process::Command;

#[cfg(target_os = "linux")]
use polyasm::{
    Function as BytecodeFunction, Instruction as BytecodeInstruction,
    Module as BytecodeModule, ValueType as BytecodeValueType,
};
#[cfg(target_os = "linux")]
use polyasm_compiler::{
    emit::EbpfProgramKind,
    graph::{
        BasicBlock, Function, Immediate, Instruction, Signature, Terminator,
        ValueType,
    },
};

use crate::{EbpfFixedMemoryExecutor, ErrorKind, GuestMemory, LinearMemory};
#[cfg(target_os = "linux")]
use crate::{HybridExecutor, UnsupportedHost, Value};

#[path = "corpus.rs"]
mod corpus;

#[path = "negative_corpus.rs"]
mod negative_corpus;

#[path = "negative_source.rs"]
mod negative_source;

const CORPUS: &str = corpus::CORPUS;
const CORPUS_SOURCE: &str = "https://github.com/Alan-Jowett/bpf_conformance/tree/5ec6ba9e02fcecb568e617855578710d1fedad87/tests";
const NEGATIVE_CORPUS: &str = negative_corpus::CORPUS;
const NEGATIVE_CORPUS_SOURCE: &str = "https://github.com/Alan-Jowett/bpf_conformance/tree/5ec6ba9e02fcecb568e617855578710d1fedad87/negative";

// These values pin the GitHub API commit/tree response observed on
// 2026-08-10. The API-manifest digests are SHA-256 over sorted
// `path|git-blob-id|size\n` records for every `.data` blob in the respective
// subtree. The normalized-manifest digests are SHA-256 over sorted embedded
// rows, including each upstream ID and every normalized content field.
const BPF_CONFORMANCE_COMMIT: &str = "5ec6ba9e02fcecb568e617855578710d1fedad87";
const BPF_CONFORMANCE_COMMIT_DATE: &str = "2026-08-10T18:56:18Z";
const BPF_CONFORMANCE_ROOT_TREE: &str =
    "c3f450737158df04273ad339d66ebadb3a6ae998";
const NEGATIVE_API_MANIFEST_SHA256: &str =
    "740e12a7de372f4e3e37538bded2569a10e55c188b332c947e51ebd0b8290c35";
const NEGATIVE_NORMALIZED_MANIFEST_SHA256: &str =
    "0a900c70cd88521547b6f505b19fb2c7bbcf522e304290ff5ca031e7137ffd81";
const NEGATIVE_TREE: &str = "d5b39122fe03e3d43326dc071e8e14b29d2507fc";
const POSITIVE_API_MANIFEST_SHA256: &str =
    "2e0f3a0163f59d1b3ea58b0446d5086ffaff8ce256da58a07f5606d184e364b5";
const POSITIVE_NORMALIZED_MANIFEST_SHA256: &str =
    "f90dba2597a3194a84e7f341931939133df996dd8bca84cc2c22e0271f3ee420";
const POSITIVE_TREE: &str = "b89766067f4726a519cb8b6c2d06821bff687adf";

const KERNEL_EMITTER_OPCODES: &[u8] = &[
    0x04, 0x05, 0x07, 0x0c, 0x0f, 0x14, 0x15, 0x16, 0x18, 0x1c, 0x1d, 0x1e,
    0x24, 0x25, 0x26, 0x2c, 0x2d, 0x2e, 0x34, 0x35, 0x36, 0x3d, 0x3e, 0x44,
    0x47, 0x4c, 0x4f, 0x54, 0x55, 0x56, 0x5c, 0x5d, 0x5e, 0x61, 0x63, 0x64,
    0x65, 0x66, 0x67, 0x69, 0x6b, 0x6c, 0x6d, 0x6e, 0x73, 0x74, 0x75, 0x76,
    0x77, 0x79, 0x7b, 0x7c, 0x7d, 0x7e, 0x84, 0x87, 0x94, 0x95, 0xa4, 0xa5,
    0xa6, 0xa7, 0xac, 0xad, 0xae, 0xb4, 0xb5, 0xb6, 0xb7, 0xbc, 0xbd, 0xbe,
    0xbf, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xcc, 0xcd, 0xce, 0xd5, 0xd6, 0xdd,
    0xde, 0xdb,
];
const KERNEL_EMITTER_ATOMICS: &[(u8, i32)] = &[
    (0xc3, 0x01),
    (0xc3, 0x41),
    (0xc3, 0x51),
    (0xc3, 0xa1),
    (0xc3, 0xe1),
    (0xc3, 0xf1),
    (0xdb, 0x01),
    (0xdb, 0x41),
    (0xdb, 0x51),
    (0xdb, 0xa1),
    (0xdb, 0xe1),
    (0xdb, 0xf1),
];

struct Case {
    code: Vec<u8>,
    expected: u64,
    id: String,
    memory: Vec<u8>,
}

#[test]
fn pinned_upstream_inventory_matches_every_embedded_row_offline() {
    let mut sha256_control = Sha256::new();
    sha256_control.update(b"abc");
    assert_eq!(
        hex_digest(sha256_control.finish()),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "the dependency-free manifest hasher failed its public test vector",
    );
    assert_sha1(BPF_CONFORMANCE_COMMIT);
    assert_eq!(BPF_CONFORMANCE_COMMIT_DATE, "2026-08-10T18:56:18Z");
    assert_sha1(BPF_CONFORMANCE_ROOT_TREE);
    assert_sha1(POSITIVE_TREE);
    assert_sha1(NEGATIVE_TREE);
    assert!(CORPUS_SOURCE.contains(BPF_CONFORMANCE_COMMIT));
    assert!(NEGATIVE_CORPUS_SOURCE.contains(BPF_CONFORMANCE_COMMIT));
    assert!(corpus::CORPUS.contains(BPF_CONFORMANCE_COMMIT));
    assert!(corpus::CORPUS.contains(POSITIVE_TREE));
    assert!(negative_corpus::CORPUS.contains(BPF_CONFORMANCE_COMMIT));
    assert!(negative_corpus::CORPUS.contains(NEGATIVE_TREE));
    assert!(negative_source::CORPUS.contains(BPF_CONFORMANCE_COMMIT));
    assert!(negative_source::CORPUS.contains(NEGATIVE_TREE));
    assert_sha256(POSITIVE_API_MANIFEST_SHA256);
    assert_sha256(NEGATIVE_API_MANIFEST_SHA256);

    let upstream_positive = upstream_manifest(corpus::UPSTREAM_MANIFEST);
    let upstream_negative =
        upstream_manifest(negative_corpus::UPSTREAM_MANIFEST);
    assert_eq!(upstream_positive.len(), 313);
    assert_eq!(upstream_negative.len(), 60);
    assert_eq!(
        normalized_manifest_sha256(&upstream_positive),
        POSITIVE_API_MANIFEST_SHA256,
        "the pinned upstream positive path/blob/size manifest drifted",
    );
    assert_eq!(
        normalized_manifest_sha256(&upstream_negative),
        NEGATIVE_API_MANIFEST_SHA256,
        "the pinned upstream negative path/blob/size manifest drifted",
    );

    let positive = manifest_rows(&[CORPUS]);
    let negative = manifest_rows(&[NEGATIVE_CORPUS, negative_source::CORPUS]);
    assert_eq!(positive.len(), 313, "{CORPUS_SOURCE}");
    assert_eq!(negative.len(), 60, "{NEGATIVE_CORPUS_SOURCE}");
    assert_eq!(
        manifest_ids(&positive, ""),
        manifest_ids(&upstream_positive, "tests/"),
        "the embedded positive IDs do not exactly cover the pinned tree",
    );
    assert_eq!(
        manifest_ids(&negative, ""),
        manifest_ids(&upstream_negative, "negative/"),
        "the embedded negative IDs do not exactly cover the pinned tree",
    );
    assert_eq!(
        normalized_manifest_sha256(&positive),
        POSITIVE_NORMALIZED_MANIFEST_SHA256,
        "the embedded positive ID/content manifest drifted from the pinned upstream import",
    );
    assert_eq!(
        normalized_manifest_sha256(&negative),
        NEGATIVE_NORMALIZED_MANIFEST_SHA256,
        "the embedded negative ID/content manifest drifted from the pinned upstream import",
    );
}

#[test]
fn authoritative_bpf_conformance_corpus_executes_all_cases() {
    let cases = cases();
    assert_eq!(cases.len(), 313, "unexpected corpus at {CORPUS_SOURCE}");
    assert_eq!(
        cases
            .iter()
            .map(|case| case.id.as_str())
            .collect::<BTreeSet<_>>()
            .len(),
        cases.len(),
        "the normalized corpus contains duplicate upstream IDs",
    );

    let mut executed = 0;
    for case in cases {
        let mut memory = LinearMemory::new(1).unwrap();
        memory.as_mut_slice()[..case.memory.len()]
            .copy_from_slice(&case.memory);
        let result = EbpfFixedMemoryExecutor.execute(
            &case.code,
            &mut memory,
            case.memory.len(),
        );
        let actual = result.unwrap_or_else(|error| {
            panic!("{} did not execute: {error}", case.id)
        });
        assert_eq!(actual, case.expected, "{}", case.id);
        assert!(
            memory.as_slice()[case.memory.len()..]
                .iter()
                .all(|byte| *byte == 0),
            "{} wrote outside its fixed input window",
            case.id,
        );
        executed += 1;
    }

    assert_eq!(executed, 313);
}

#[test]
fn authoritative_raw_negative_corpus_is_rejected_before_execution() {
    let cases = negative_cases();
    assert_eq!(
        cases.len(),
        45,
        "unexpected corpus at {NEGATIVE_CORPUS_SOURCE}"
    );
    assert_eq!(
        cases
            .iter()
            .map(|case| case.0.as_str())
            .collect::<BTreeSet<_>>()
            .len(),
        cases.len(),
        "the normalized negative corpus contains duplicate upstream IDs",
    );

    reject_raw_negative_cases(cases);
}

#[test]
fn authoritative_complete_negative_corpus_reproduces_all_failure_boundaries() {
    let raw = negative_cases();
    let source = negative_source::cases();
    assert_eq!(
        raw.len(),
        45,
        "unexpected raw corpus at {NEGATIVE_CORPUS_SOURCE}"
    );
    assert_eq!(
        source.len(),
        15,
        "unexpected source corpus at {NEGATIVE_CORPUS_SOURCE}"
    );
    assert_eq!(
        raw.len() + source.len(),
        60,
        "the embedded upstream negative corpus is incomplete",
    );
    let ids = raw
        .iter()
        .map(|case| case.0.as_str())
        .chain(source.iter().map(|case| case.id.as_str()))
        .collect::<BTreeSet<_>>();
    assert_eq!(
        ids.len(),
        60,
        "the complete negative corpus has duplicate IDs"
    );

    reject_raw_negative_cases(raw);
    for case in source {
        let assembled = negative_source::assemble(&case.assembly);
        match case.expected {
            negative_source::ExpectedOutcome::AssemblerReject(expected)
            | negative_source::ExpectedOutcome::DataReject(expected) => {
                assert_eq!(assembled, Err(expected), "{}", case.id);
            }
            negative_source::ExpectedOutcome::EmptyProgram => {
                let code = assembled.unwrap();
                assert!(
                    code.is_empty(),
                    "{} unexpectedly assembled code",
                    case.id
                );
                let mut memory = LinearMemory::new(1).unwrap();
                assert_eq!(
                    EbpfFixedMemoryExecutor
                        .execute(&code, &mut memory, 0)
                        .unwrap_err()
                        .kind(),
                    ErrorKind::UnsupportedInstruction,
                    "{}",
                    case.id,
                );
            }
            negative_source::ExpectedOutcome::VerifierReject(expected) => {
                assert_eq!(expected, "Invalid", "{}", case.id);
                let code = assembled.unwrap();
                let mut memory = LinearMemory::new(1).unwrap();
                let error = EbpfFixedMemoryExecutor
                    .execute(&code, &mut memory, 0)
                    .expect_err(&case.id);
                assert_eq!(
                    error.kind(),
                    ErrorKind::InvalidArgument,
                    "{}",
                    case.id
                );
                assert_eq!(
                    error.pc(),
                    0,
                    "{} reached a second instruction",
                    case.id
                );
            }
            negative_source::ExpectedOutcome::ResultMismatch(expected) => {
                let code = assembled.unwrap();
                let mut memory = LinearMemory::new(1).unwrap();
                memory.as_mut_slice()[..case.memory.len()]
                    .copy_from_slice(&case.memory);
                let actual = EbpfFixedMemoryExecutor
                    .execute(&code, &mut memory, case.memory.len())
                    .unwrap();
                assert_eq!(actual, 0x8877_6655_4433_2211, "{}", case.id);
                assert_ne!(
                    actual, expected,
                    "{} did not reproduce its mismatch",
                    case.id
                );
            }
        }
    }
}

fn reject_raw_negative_cases(cases: Vec<(String, Vec<u8>)>) {
    for (id, code) in cases {
        let mut memory = LinearMemory::new(1).unwrap();
        let error = EbpfFixedMemoryExecutor
            .execute(&code, &mut memory, 0)
            .expect_err(&id);
        assert_eq!(error.kind(), ErrorKind::UnsupportedInstruction, "{id}");
        assert_eq!(error.pc(), 0, "{id} reached execution");
    }
}

#[test]
fn malformed_raw_program_shapes_are_rejected() {
    let mut memory = LinearMemory::new(1).unwrap();
    for code in [&[][..], &[0x95][..], &[0_u8; 7][..], &[0_u8; 9][..]] {
        assert_eq!(
            EbpfFixedMemoryExecutor
                .execute(code, &mut memory, 0)
                .unwrap_err()
                .kind(),
            ErrorKind::UnsupportedInstruction,
        );
    }
}

#[test]
fn accepted_corpus_covers_every_kernel_emitter_encoding() {
    let mut atomics = BTreeSet::new();
    let mut opcodes = BTreeSet::new();
    for case in cases() {
        for instruction in case.code.as_chunks::<8>().0 {
            let code = instruction[0];
            opcodes.insert(code);
            if matches!(code, 0xc3 | 0xdb) {
                let immediate =
                    i32::from_le_bytes(instruction[4..8].try_into().unwrap());
                atomics.insert((code, immediate));
            }
        }
    }

    for opcode in KERNEL_EMITTER_OPCODES {
        assert!(
            opcodes.contains(opcode),
            "emitted opcode {opcode:#04x} lacks an accepted test at {CORPUS_SOURCE}",
        );
    }
    for atomic in KERNEL_EMITTER_ATOMICS {
        assert!(
            atomics.contains(atomic),
            "emitted atomic {atomic:?} lacks an accepted test at {CORPUS_SOURCE}",
        );
    }
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
#[test]
#[ignore = "requires passwordless sudo and a Linux kernel with BPF_PROG_LOAD"]
fn authoritative_kernel_verifier_rejects_every_representable_negative_case() {
    const TEST_NAME: &str = "ebpf::conformance::authoritative_kernel_verifier_rejects_every_representable_negative_case";
    if !run_as_root(TEST_NAME) {
        return;
    }

    let valid = bytes("b70000002a0000009500000000000000");
    kernel_load(&valid).unwrap_or_else(|log| {
        panic!("the Linux verifier rejected the control program: {log}")
    });

    let raw = negative_cases();
    assert_eq!(raw.len(), 45);
    for (id, code) in raw {
        assert!(
            kernel_load(&code).is_err(),
            "the Linux verifier accepted upstream negative case {id}",
        );
    }

    let mut represented = 45;
    for case in negative_source::cases() {
        match case.expected {
            negative_source::ExpectedOutcome::EmptyProgram => {
                let code = negative_source::assemble(&case.assembly).unwrap();
                assert!(
                    kernel_load(&code).is_err(),
                    "the Linux verifier accepted empty case {}",
                    case.id,
                );
                represented += 1;
            }
            negative_source::ExpectedOutcome::VerifierReject(expected) => {
                assert_eq!(expected, "Invalid", "{}", case.id);
                let code = negative_source::assemble(&case.assembly).unwrap();
                assert!(
                    kernel_load(&code).is_err(),
                    "the Linux verifier accepted {}",
                    case.id,
                );
                represented += 1;
            }
            negative_source::ExpectedOutcome::AssemblerReject(_)
            | negative_source::ExpectedOutcome::DataReject(_)
            | negative_source::ExpectedOutcome::ResultMismatch(_) => {}
        }
    }
    assert_eq!(represented, 48);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires passwordless sudo, bpftool, and a writable BPF filesystem"]
fn emitted_tier1_objects_pass_linux_verifier_and_jit_test_run() {
    const TEST_NAME: &str = "ebpf::conformance::emitted_tier1_objects_pass_linux_verifier_and_jit_test_run";
    if !run_as_root(TEST_NAME) {
        return;
    }

    let socket = returning_function(
        "kernel_socket_conformance",
        ValueType::U32,
        Immediate::U32(42),
    );
    let xdp = returning_function(
        "kernel_xdp_conformance",
        ValueType::U32,
        Immediate::U32(2),
    );
    let feature = command(&["bpftool", "feature", "probe", "kernel"]);
    assert!(feature.contains("JIT compiler is enabled"));
    assert!(feature.contains("CONFIG_BPF_JIT_ALWAYS_ON is set to y"));
    assert_eq!(
        super::kernel::execute(EbpfProgramKind::Ebpf, &socket, 0).unwrap(),
        42,
    );
    assert_eq!(
        super::kernel::execute(EbpfProgramKind::Xdp, &xdp, 0).unwrap(),
        2,
    );

    let mut module = BytecodeModule::new(1);
    module.push_function(BytecodeFunction::new(
        "kernel_hybrid_conformance",
        alloc::vec![],
        Some(BytecodeValueType::U32),
        alloc::vec![BytecodeValueType::U32],
        alloc::vec![
            BytecodeInstruction::constant(BytecodeValueType::U32, 0, 42),
            BytecodeInstruction::return_(BytecodeValueType::U32, 0),
        ],
    ));
    let mut executor = HybridExecutor::new_user_ebpf(
        &module,
        LinearMemory::new(1).unwrap(),
        UnsupportedHost,
    )
    .unwrap();
    assert_eq!(executor.invoke_entry(&[]), Ok(alloc::vec![Value::u32(42)]));
    assert_eq!(executor.last_stats().offloaded_regions, 1);
    assert_eq!(executor.last_stats().fallback_regions, 0);
    assert_eq!(executor.region_executor().cached_programs(), 0);
    assert_eq!(executor.region_executor().emission_count(), 0);
    assert_eq!(executor.region_executor().kernel_execution_count(), 1);
}

#[cfg(target_os = "linux")]
fn returning_function(name: &str, ty: ValueType, value: Immediate) -> Function {
    let mut function = Function::new(
        name,
        Signature {
            params: Vec::new(),
            returns: alloc::vec![ty],
        },
    );
    function.registers.push(ty);
    function.blocks.push(BasicBlock::new(
        alloc::vec![Instruction::Const { dst: 0, value },],
        Terminator::Return(alloc::vec![0]),
    ));
    function
}

#[cfg(target_os = "linux")]
fn command(args: &[&str]) -> String {
    let output = Command::new("sudo").arg("-n").args(args).output().unwrap();
    assert!(
        output.status.success(),
        "sudo {args:?}: {}",
        String::from_utf8_lossy(&output.stderr),
    );
    String::from_utf8(output.stdout).unwrap()
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
fn kernel_load(code: &[u8]) -> core::result::Result<(), String> {
    const BPF_PROG_LOAD: usize = 5;
    const BPF_PROG_TYPE_SOCKET_FILTER: u32 = 1;
    const ATTRIBUTE_BYTES: usize = 160;
    const LOG_BYTES: usize = 64 * 1024;

    let mut attribute = [0_u8; ATTRIBUTE_BYTES];
    let mut log = [0_u8; LOG_BYTES];
    write_u32(&mut attribute, 0, BPF_PROG_TYPE_SOCKET_FILTER);
    write_u32(&mut attribute, 4, (code.len() / 8) as u32);
    write_u64(&mut attribute, 8, code.as_ptr() as usize as u64);
    write_u64(&mut attribute, 16, c"GPL".as_ptr() as usize as u64);
    write_u32(&mut attribute, 24, 1);
    write_u32(&mut attribute, 28, LOG_BYTES as u32);
    write_u64(&mut attribute, 32, log.as_mut_ptr() as usize as u64);
    let descriptor = unsafe {
        linux_syscall(
            SYS_BPF,
            BPF_PROG_LOAD,
            attribute.as_ptr(),
            attribute.len(),
        )
    };
    if descriptor >= 0 {
        unsafe {
            linux_close(descriptor as i32);
        }
        Ok(())
    } else {
        let end = log.iter().position(|byte| *byte == 0).unwrap_or(log.len());
        Err(String::from_utf8_lossy(&log[..end]).into_owned())
    }
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
fn run_as_root(test_name: &str) -> bool {
    const CHILD: &str = "POLYASM_EBPF_NEGATIVE_KERNEL_CHILD";
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let executable = std::env::current_exe().unwrap();
    let output = Command::new("sudo")
        .args(["-n", "env"])
        .arg(std::format!("{CHILD}=1"))
        .arg(executable)
        .arg(test_name)
        .args(["--exact", "--ignored", "--nocapture"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "privileged kernel verifier child failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    false
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const SYS_BPF: isize = 321;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "aarch64", target_arch = "riscv64")
))]
const SYS_BPF: isize = 280;

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
unsafe extern "C" {
    fn close(descriptor: i32) -> i32;
    fn syscall(number: isize, ...) -> isize;
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
unsafe fn linux_close(descriptor: i32) {
    unsafe {
        close(descriptor);
    }
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
unsafe fn linux_syscall(
    number: isize,
    command: usize,
    attribute: *const u8,
    size: usize,
) -> isize {
    unsafe { syscall(number, command, attribute, size) }
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
fn write_u32(buffer: &mut [u8], offset: usize, value: u32) {
    buffer[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
fn write_u64(buffer: &mut [u8], offset: usize, value: u64) {
    buffer[offset..offset + 8].copy_from_slice(&value.to_ne_bytes());
}

fn cases() -> Vec<Case> {
    CORPUS
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let mut fields = line.split('|');
            let id = fields.next().unwrap().into();
            let expected = integer(fields.next().unwrap());
            let memory = bytes(fields.next().unwrap());
            let code = bytes(fields.next().unwrap());
            assert!(fields.next().is_none(), "invalid corpus row: {id}");
            Case {
                code,
                expected,
                id,
                memory,
            }
        })
        .collect()
}

fn negative_cases() -> Vec<(String, Vec<u8>)> {
    NEGATIVE_CORPUS
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let mut fields = line.split('|');
            let id = String::from(fields.next().unwrap());
            let code = bytes(fields.next().unwrap());
            assert!(
                fields.next().is_none(),
                "invalid negative corpus row: {id}"
            );
            (id, code)
        })
        .collect()
}

fn bytes(value: &str) -> Vec<u8> {
    assert!(value.len().is_multiple_of(2));
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let pair = core::str::from_utf8(pair).unwrap();
            u8::from_str_radix(pair, 16).unwrap()
        })
        .collect()
}

fn integer(value: &str) -> u64 {
    value
        .strip_prefix("0x")
        .map(|value| u64::from_str_radix(value, 16).unwrap())
        .unwrap_or_else(|| value.parse().unwrap())
}

fn assert_sha256(value: &str) {
    assert_eq!(value.len(), 64);
    assert!(
        value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')),
        "invalid lowercase SHA-256: {value}",
    );
}

fn assert_sha1(value: &str) {
    assert_eq!(value.len(), 40);
    assert!(
        value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')),
        "invalid lowercase SHA-1: {value}",
    );
}

fn manifest_rows<'a>(sources: &[&'a str]) -> Vec<&'a str> {
    let mut rows = sources
        .iter()
        .flat_map(|source| source.lines())
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect::<Vec<_>>();
    rows.sort_unstable();
    let mut ids = BTreeSet::new();
    for row in &rows {
        let (id, _) = row
            .split_once('|')
            .unwrap_or_else(|| panic!("invalid manifest row: {row}"));
        assert!(ids.insert(id), "duplicate upstream manifest ID: {id}");
    }
    rows
}

fn upstream_manifest(source: &str) -> Vec<&str> {
    let rows = manifest_rows(&[source]);
    for row in &rows {
        let mut fields = row.split('|');
        let path = fields.next().unwrap();
        let blob = fields.next().unwrap();
        let size = fields.next().unwrap();
        assert!(fields.next().is_none(), "invalid upstream manifest: {path}");
        assert!(path.ends_with(".data"));
        assert_eq!(blob.len(), 40, "{path}");
        assert!(blob.bytes().all(|byte| {
            byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')
        }));
        assert_ne!(size.parse::<u64>().unwrap(), 0, "{path}");
    }
    rows
}

fn manifest_ids<'a>(rows: &'a [&'a str], prefix: &str) -> BTreeSet<&'a str> {
    rows.iter()
        .map(|row| {
            row.split_once('|')
                .unwrap()
                .0
                .strip_prefix(prefix)
                .unwrap_or_else(|| panic!("manifest ID lacks {prefix}: {row}"))
        })
        .collect()
}

fn normalized_manifest_sha256(rows: &[&str]) -> String {
    let mut digest = Sha256::new();
    for row in rows {
        digest.update(row.as_bytes());
        digest.update(b"\n");
    }
    hex_digest(digest.finish())
}

fn hex_digest(digest: [u8; 32]) -> String {
    let mut output = String::with_capacity(64);
    for byte in digest {
        use core::fmt::Write as _;
        write!(output, "{byte:02x}").unwrap();
    }
    output
}

struct Sha256 {
    buffer: [u8; 64],
    buffered: usize,
    length: u64,
    state: [u32; 8],
}

impl Sha256 {
    const fn new() -> Self {
        Self {
            buffer: [0; 64],
            buffered: 0,
            length: 0,
            state: [
                0x6a09_e667,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
            ],
        }
    }

    fn finish(mut self) -> [u8; 32] {
        let bit_length = self.length.checked_mul(8).unwrap();
        self.buffer[self.buffered] = 0x80;
        self.buffered += 1;
        if self.buffered > 56 {
            self.buffer[self.buffered..].fill(0);
            self.compress();
            self.buffered = 0;
        }
        self.buffer[self.buffered..56].fill(0);
        self.buffer[56..].copy_from_slice(&bit_length.to_be_bytes());
        self.compress();
        let mut output = [0_u8; 32];
        for (bytes, word) in
            output.as_chunks_mut::<4>().0.iter_mut().zip(self.state)
        {
            *bytes = word.to_be_bytes();
        }
        output
    }

    fn update(&mut self, mut input: &[u8]) {
        self.length = self
            .length
            .checked_add(input.len() as u64)
            .expect("SHA-256 input length overflow");
        while !input.is_empty() {
            let copied = core::cmp::min(64 - self.buffered, input.len());
            self.buffer[self.buffered..self.buffered + copied]
                .copy_from_slice(&input[..copied]);
            self.buffered += copied;
            input = &input[copied..];
            if self.buffered == 64 {
                self.compress();
                self.buffered = 0;
            }
        }
    }

    fn compress(&mut self) {
        const K: [u32; 64] = [
            0x428a_2f98,
            0x7137_4491,
            0xb5c0_fbcf,
            0xe9b5_dba5,
            0x3956_c25b,
            0x59f1_11f1,
            0x923f_82a4,
            0xab1c_5ed5,
            0xd807_aa98,
            0x1283_5b01,
            0x2431_85be,
            0x550c_7dc3,
            0x72be_5d74,
            0x80de_b1fe,
            0x9bdc_06a7,
            0xc19b_f174,
            0xe49b_69c1,
            0xefbe_4786,
            0x0fc1_9dc6,
            0x240c_a1cc,
            0x2de9_2c6f,
            0x4a74_84aa,
            0x5cb0_a9dc,
            0x76f9_88da,
            0x983e_5152,
            0xa831_c66d,
            0xb003_27c8,
            0xbf59_7fc7,
            0xc6e0_0bf3,
            0xd5a7_9147,
            0x06ca_6351,
            0x1429_2967,
            0x27b7_0a85,
            0x2e1b_2138,
            0x4d2c_6dfc,
            0x5338_0d13,
            0x650a_7354,
            0x766a_0abb,
            0x81c2_c92e,
            0x9272_2c85,
            0xa2bf_e8a1,
            0xa81a_664b,
            0xc24b_8b70,
            0xc76c_51a3,
            0xd192_e819,
            0xd699_0624,
            0xf40e_3585,
            0x106a_a070,
            0x19a4_c116,
            0x1e37_6c08,
            0x2748_774c,
            0x34b0_bcb5,
            0x391c_0cb3,
            0x4ed8_aa4a,
            0x5b9c_ca4f,
            0x682e_6ff3,
            0x748f_82ee,
            0x78a5_636f,
            0x84c8_7814,
            0x8cc7_0208,
            0x90be_fffa,
            0xa450_6ceb,
            0xbef9_a3f7,
            0xc671_78f2,
        ];

        let mut words = [0_u32; 64];
        for (word, bytes) in
            words[..16].iter_mut().zip(self.buffer.as_chunks::<4>().0)
        {
            *word = u32::from_be_bytes(*bytes);
        }
        for index in 16..64 {
            let s0 = words[index - 15].rotate_right(7)
                ^ words[index - 15].rotate_right(18)
                ^ (words[index - 15] >> 3);
            let s1 = words[index - 2].rotate_right(17)
                ^ words[index - 2].rotate_right(19)
                ^ (words[index - 2] >> 10);
            words[index] = words[index - 16]
                .wrapping_add(s0)
                .wrapping_add(words[index - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] =
            self.state;
        for index in 0..64 {
            let sigma1 =
                e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choice = (e & f) ^ (!e & g);
            let first = h
                .wrapping_add(sigma1)
                .wrapping_add(choice)
                .wrapping_add(K[index])
                .wrapping_add(words[index]);
            let sigma0 =
                a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let second = sigma0.wrapping_add(majority);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(first);
            d = c;
            c = b;
            b = a;
            a = first.wrapping_add(second);
        }
        for (state, value) in
            self.state.iter_mut().zip([a, b, c, d, e, f, g, h])
        {
            *state = state.wrapping_add(value);
        }
    }
}
