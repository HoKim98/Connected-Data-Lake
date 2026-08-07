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

use crate::{EbpfFixedMemoryExecutor, GuestMemory, LinearMemory};
#[cfg(target_os = "linux")]
use crate::{HybridExecutor, UnsupportedHost, Value};

#[path = "fixtures/ebpf_conformance_data.rs"]
mod fixture;

const CORPUS: &str = fixture::CORPUS;
const CORPUS_COMMIT: &str = "43348644c4b4701f976da1d1dcee53176d61b7b3";
const CORPUS_SOURCE: &str = "https://github.com/Alan-Jowett/bpf_conformance/tree/43348644c4b4701f976da1d1dcee53176d61b7b3/tests";
const CORPUS_MANIFEST_SHA256: &str =
    "07e231898a89d140f7d899cbd0a6ad4a943246da4991509ad44b9b3e3fba1f68";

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
fn authoritative_bpf_conformance_corpus_executes_all_cases() {
    let cases = cases();
    assert_eq!(cases.len(), 313, "unexpected corpus at {CORPUS_SOURCE}");
    assert!(CORPUS.contains(CORPUS_COMMIT));
    assert_eq!(fixture::MANIFEST_SHA256, CORPUS_MANIFEST_SHA256);
    assert!(CORPUS.contains(CORPUS_MANIFEST_SHA256));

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

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires passwordless sudo, bpftool, and a writable BPF filesystem"]
fn emitted_tier1_objects_pass_linux_verifier_and_jit_test_run() {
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
