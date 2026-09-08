//! Every executable root fixture in the uBPF project's vendored official suite.
//!
//! The assembly is read by the conformance fixture shared with the kernel
//! machine's test. Here those words are adopted exactly as outside eBPF,
//! given the fixture's memory at address zero and run to their stated `r0`.
//! The three helpers used by upstream are supplied through the explicit eBPF
//! helper namespace, never through PolyASM's closed syscall table.

use ::std::{collections::BTreeSet, string::String, vec::Vec};

use ::polytime_machine_ebpf::{
    Insn,
    consts::{ALU64, JMP, JMP32, OP_EXIT, OP_JA, OP_MOV},
};
use ::polytime_machine_ubpf::{
    Environment, HelperCalling, Result, UbpfMachine, UbpfMachineOptions,
};

#[path = "../../polytime-machine-ebpf/tests/support/ubpf.rs"]
mod fixture;

const REGISTERS: usize = 10;
const STEPS: usize = 1 << 10;
const DEPTH: usize = 8;
const LINEAR: usize = 1 << 16;
const CONTEXT: usize = 1;
const ANSWER: usize = 0;
const CASES: usize = 48;
const EXECUTABLE: usize = 41;
const NEGATIVE_CASES: usize = 45;
const NEGATIVE_SOURCE_CASES: usize = 15;

fn answer(case: &fixture::Case) -> u64 {
    let mut linear = vec![0_u8; LINEAR];
    linear
        .get_mut(..case.memory.len())
        .unwrap_or_else(|| {
            panic!("{} is given more memory than the machine holds", case.id)
        })
        .copy_from_slice(&case.memory);

    let mut machine = Box::new(UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
        &mut linear,
        UbpfMachineOptions::default(),
    ));
    machine.serve_helpers(upstream_helper);
    machine.adopt(0, &case.words).unwrap_or_else(|error| {
        panic!("{} cannot be adopted: {error}", case.id)
    });
    if case.unload {
        machine.forget();
        machine.adopt(0, &case.words).unwrap_or_else(|error| {
            panic!("{} cannot be reloaded: {error}", case.id)
        });
    }
    machine.registers()[CONTEXT] = 0;
    machine.enter(0).unwrap_or_else(|error| {
        panic!("{} stopped before it answered: {error}", case.id)
    });
    machine.registers()[ANSWER]
}

fn upstream_helper(calling: HelperCalling<'_>) -> Result<u64> {
    match calling.ordinal {
        0 => Ok(calling.arguments[1..=4]
            .iter()
            .fold(calling.arguments[0] & 0xff, |held, byte| {
                (held << u8::BITS) | (byte & 0xff)
            })),
        1 => {
            let first = usize::try_from(calling.arguments[0])
                .expect("the official memfrob address fits this host");
            let length = usize::try_from(calling.arguments[1])
                .expect("the official memfrob length fits this host");
            let last = first
                .checked_add(length)
                .expect("the official memfrob range does not wrap");
            let memory = calling
                .memory
                .get_mut(first..last)
                .expect("the official memfrob range lies in guest memory");
            for byte in memory {
                *byte ^= 0x2a;
            }
            Ok(calling.arguments[0])
        }
        4 => Ok(u64::from_ne_bytes(
            i64::from(compare(
                calling.memory,
                calling.arguments[0],
                calling.arguments[1],
            ))
            .to_ne_bytes(),
        )),
        5 => Ok(calling.arguments[0]),
        ordinal => panic!("the official suite called unknown helper {ordinal}"),
    }
}

fn any_helper(_calling: HelperCalling<'_>) -> Result<u64> {
    Ok(0)
}

fn compare(memory: &[u8], left: u64, right: u64) -> i32 {
    let mut left = usize::try_from(left)
        .expect("the official string address fits this host");
    let mut right = usize::try_from(right)
        .expect("the official string address fits this host");
    loop {
        let lhs = *memory.get(left).expect(
            "the official left string is terminated inside guest memory",
        );
        let rhs = *memory.get(right).expect(
            "the official right string is terminated inside guest memory",
        );
        if lhs != rhs || lhs == 0 {
            return i32::from(lhs) - i32::from(rhs);
        }
        left += 1;
        right += 1;
    }
}

#[test]
fn every_official_executable_answers_what_upstream_requires() {
    let cases = fixture::cases();
    assert_eq!(cases.len(), CASES, "the official uBPF suite changed size");
    let executable: Vec<(&str, u64, u64)> = cases
        .iter()
        .filter_map(|case| {
            case.expected
                .map(|expected| (case.id.as_str(), answer(case), expected))
        })
        .collect();
    assert_eq!(
        executable.len(),
        EXECUTABLE,
        "the official executable uBPF suite changed size",
    );
    let differing: Vec<(&str, u64, u64)> = executable
        .into_iter()
        .filter(|(_, held, expected)| held != expected)
        .collect();
    assert!(
        differing.is_empty(),
        "uBPF answers differ, held as (fixture, answered, expected): {differing:?}",
    );
}

#[test]
fn every_official_executable_has_one_identity() {
    let cases = fixture::cases();
    let named: Vec<&str> = cases
        .iter()
        .filter(|case| case.expected.is_some())
        .map(|case| case.id.as_str())
        .collect();
    assert_eq!(
        named.iter().copied().collect::<BTreeSet<_>>().len(),
        named.len(),
        "two executable fixtures carry the same identity",
    );
    assert!(
        named.iter().all(|id| !id.trim().is_empty()),
        "an executable fixture carries no identity",
    );
}

#[test]
fn every_official_executable_says_what_it_expects() {
    let cases = fixture::cases();
    let absent: Vec<String> = cases
        .iter()
        .filter(|case| {
            case.raw.is_none() && case.expected.is_none() && !case.reload
        })
        .map(|case| case.id.clone())
        .collect();
    assert!(
        absent.is_empty(),
        "fixtures with neither raw words nor an answer escaped both judges: {absent:?}",
    );
}

#[test]
fn every_official_reload_without_unload_is_refused() {
    let cases = fixture::cases();
    let reloads: Vec<&fixture::Case> =
        cases.iter().filter(|case| case.reload).collect();
    assert_eq!(
        reloads.len(),
        1,
        "the official refused-reload suite changed size",
    );
    for case in reloads {
        let mut linear = vec![0_u8; LINEAR];
        let mut machine =
            Box::new(UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
                &mut linear,
                UbpfMachineOptions::default(),
            ));
        machine.adopt(0, &case.words).unwrap_or_else(|error| {
            panic!("{} cannot be adopted once: {error}", case.id)
        });
        assert!(
            machine.adopt(0, &case.words).is_err(),
            "{} loaded twice without an intervening unload",
            case.id,
        );
    }
}

#[test]
fn every_authoritative_raw_negative_is_refused_before_execution() {
    let cases = fixture::negative_cases();
    assert_eq!(
        cases.len(),
        NEGATIVE_CASES,
        "the authoritative raw negative corpus changed size",
    );
    assert_eq!(
        cases
            .iter()
            .map(|case| case.id.as_str())
            .collect::<BTreeSet<_>>()
            .len(),
        cases.len(),
        "the authoritative raw negative corpus names one case twice",
    );

    let mut accepted = Vec::new();
    for case in cases {
        let mut linear = vec![0_u8; LINEAR];
        let mut machine =
            Box::new(UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
                &mut linear,
                UbpfMachineOptions::default(),
            ));
        machine.serve_helpers(any_helper);
        if machine.adopt(0, &case.words).is_ok() {
            accepted.push(case.id);
        }
        assert_eq!(machine.retired(), 0);
    }
    assert!(
        accepted.is_empty(),
        "authoritative negative programs this runtime accepted: {accepted:?}",
    );
}

#[test]
fn every_authoritative_source_negative_reaches_its_stated_boundary() {
    let cases = fixture::negative_source_cases();
    assert_eq!(
        cases.len(),
        NEGATIVE_SOURCE_CASES,
        "the authoritative source-only negative corpus changed size",
    );
    let mut memory_bearing = 0_usize;
    for case in cases {
        memory_bearing += usize::from(!case.memory.is_empty());
        let assembled = fixture::assemble_text(&case.assembly);
        match case.outcome {
            fixture::SourceOutcome::Reject => assert!(
                assembled.is_err(),
                "{} is an authoritative reader rejection this assembler accepted",
                case.id,
            ),
            fixture::SourceOutcome::Empty => {
                let words = assembled.expect("the empty program assembles");
                assert!(words.is_empty(), "{} is no longer empty", case.id);
                let mut linear = vec![0_u8; LINEAR];
                let mut machine =
                    Box::new(UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
                        &mut linear,
                        UbpfMachineOptions::default(),
                    ));
                assert!(machine.adopt(0, &words).is_err());
            }
            fixture::SourceOutcome::VerifierReject => assert!(
                assembled.is_ok_and(|words| !words.is_empty()),
                "{} is valid source which no longer assembles",
                case.id,
            ),
            fixture::SourceOutcome::ResultMismatch(expected) => {
                assert_eq!(
                    expected, 0x8977_6655_4433_2211,
                    "{} changed",
                    case.id
                );
                let executable = fixture::Case {
                    id: case.id,
                    words: assembled.expect("the mismatch program assembles"),
                    raw: None,
                    memory: case.memory,
                    expected: Some(expected),
                    reload: false,
                    unload: false,
                };
                assert_ne!(answer(&executable), expected);
            }
        }
    }
    assert_eq!(
        memory_bearing, 1,
        "the source-only corpus changed its memory-bearing inventory",
    );
}

#[test]
fn the_v4_long_jump_reads_its_immediate_displacement() {
    let words = [
        Insn {
            opcode: ALU64 | OP_MOV,
            registers: 0,
            offset: 0,
            immediate: 1,
        },
        Insn {
            opcode: JMP32 | OP_JA,
            registers: 0,
            offset: 0,
            immediate: 1,
        },
        Insn {
            opcode: ALU64 | OP_MOV,
            registers: 0,
            offset: 0,
            immediate: 2,
        },
        Insn {
            opcode: JMP | OP_EXIT,
            registers: 0,
            offset: 0,
            immediate: 0,
        },
    ];
    let mut linear = vec![0_u8; LINEAR];
    let mut machine = Box::new(UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
        &mut linear,
        UbpfMachineOptions::default(),
    ));
    machine
        .adopt(0, &words)
        .expect("the long-jump program is adopted");
    machine.enter(0).expect("the long-jump program answers");
    assert_eq!(machine.registers()[ANSWER], 1);
    assert_eq!(machine.retired(), 3);
}
