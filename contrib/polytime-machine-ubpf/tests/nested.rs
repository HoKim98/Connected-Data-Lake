//! The upstream uBPF fixtures in helpers, extensions, errors and packet tests.
//!
//! Their words were assembled by upstream's Python assembler, independently
//! of Polytime. ELF loader and C API tests are outside this bytecode corpus.

use ::std::{collections::BTreeSet, string::String, vec::Vec};

use ::polyasm_format::register::Register;
use ::polytime_machine_ebpf::Insn;
use ::polytime_machine_ubpf::{
    Environment, HelperCalling, Result, UbpfMachine, UbpfMachineOptions,
};

struct Case {
    id: String,
    reject: bool,
    expected: Option<u64>,
    memory: Vec<u8>,
    words: Vec<Insn>,
}

fn bytes(source: &str) -> Vec<u8> {
    assert!(source.len().is_multiple_of(2));
    source
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            u8::from_str_radix(str::from_utf8(pair).unwrap(), 16).unwrap()
        })
        .collect()
}

fn cases() -> Vec<Case> {
    include_str!("fixtures/ubpf-nested.data")
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let columns: Vec<_> = line.split('|').collect();
            let [id, boundary, expected, memory, encoded] = columns.as_slice()
            else {
                panic!("an upstream row has the wrong number of columns")
            };
            let reject = match *boundary {
                "reject" => true,
                "answer" => false,
                _ => panic!("{id} has an unknown boundary"),
            };
            let mut words = Vec::new();
            for encoded in encoded.split(',') {
                let (word, count) = encoded
                    .split_once('*')
                    .map_or((encoded, 1), |(word, count)| {
                        (word, count.parse::<usize>().unwrap())
                    });
                assert!(count > 0);
                let word = Insn::from_bytes(bytes(word).try_into().unwrap());
                words.extend(::std::iter::repeat_n(word, count));
            }
            Case {
                id: (*id).into(),
                reject,
                expected: (!expected.is_empty()).then(|| {
                    u64::from_str_radix(expected.trim_start_matches("0x"), 16)
                        .unwrap()
                }),
                memory: bytes(memory),
                words,
            }
        })
        .collect()
}

fn helper(calling: HelperCalling<'_>) -> Result<u64> {
    match calling.ordinal {
        0 => Ok(calling
            .arguments
            .iter()
            .fold(0, |held, byte| (held << u8::BITS) | (byte & 0xff))),
        1 => {
            let first = usize::try_from(calling.arguments[0]).unwrap();
            let length = usize::try_from(calling.arguments[1]).unwrap();
            for byte in calling
                .memory
                .get_mut(first..first.checked_add(length).unwrap())
                .unwrap()
            {
                *byte ^= 42;
            }
            Ok(0)
        }
        2 => Ok(0),
        3 => Ok(calling.arguments[0].isqrt()),
        5 => Ok(calling.arguments[0]),
        _ => Err(::wasm_direct_core::error::ErrorKind::Unsupported.into()),
    }
}

#[test]
fn every_nested_bytecode_fixture_is_accounted_for() {
    let cases = cases();
    assert_eq!(cases.len(), 37);
    assert_eq!(cases.iter().filter(|case| case.reject).count(), 26);
    assert_eq!(cases.iter().filter(|case| !case.reject).count(), 11);
    assert_eq!(
        cases
            .iter()
            .map(|case| &case.id)
            .collect::<BTreeSet<_>>()
            .len(),
        cases.len(),
    );
}

#[test]
fn every_nested_executable_answers_upstream() {
    let mut differing = Vec::new();
    for case in cases().into_iter().filter(|case| !case.reject) {
        let mut memory = vec![0; 1 << 16];
        memory[..case.memory.len()].copy_from_slice(&case.memory);
        let mut machine = Box::new(UbpfMachine::<10, 1024, 8>::new(
            &mut memory,
            UbpfMachineOptions::default(),
        ));
        machine.serve_helpers(helper);
        machine.unwind_on_zero(5).unwrap();
        machine.adopt(0, &case.words).unwrap_or_else(|error| {
            panic!("{} could not load: {error}", case.id)
        });
        machine.registers()[usize::from(Register::R1.number())] = 0;
        machine.registers()[usize::from(Register::R2.number())] =
            u64::try_from(case.memory.len()).unwrap();
        machine
            .enter(0)
            .unwrap_or_else(|error| panic!("{} stopped: {error}", case.id));
        let answer = machine.registers()[usize::from(Register::R0.number())];
        if Some(answer) != case.expected {
            differing.push((case.id, answer, case.expected));
        }
    }
    assert!(
        differing.is_empty(),
        "upstream answers differ: {differing:?}"
    );
}

#[test]
fn every_nested_negative_matches_the_declared_isa_revision() {
    let mut accepted = Vec::new();
    for case in cases().into_iter().filter(|case| case.reject) {
        let mut memory = vec![0; 1 << 16];
        let mut machine = Box::new(UbpfMachine::<10, 1024, 8>::new(
            &mut memory,
            UbpfMachineOptions::default(),
        ));
        machine.serve_helpers(helper);
        if machine.adopt(0, &case.words).is_ok() && machine.enter(0).is_ok() {
            accepted.push(case.id);
        }
    }
    // Upstream still labels opcode 0x06 unknown. Linux ISA v4 defines that
    // byte as JA32, which this runtime explicitly supports and execution.rs
    // checks with a nonzero displacement. Preserve and expose the disagreement.
    assert_eq!(accepted, ["errors/err-unknown-opcode.data"]);
}

#[test]
fn unwind_is_explicit_and_exits_every_local_frame() {
    let case = cases()
        .into_iter()
        .find(|case| case.id == "extensions/call_unwind.data")
        .unwrap();
    let mut words = vec![
        Insn::from_bytes([0x85, 0x10, 0, 0, 1, 0, 0, 0]),
        Insn::from_bytes([0x95, 0, 0, 0, 0, 0, 0, 0]),
    ];
    words.extend(case.words);
    for enabled in [false, true] {
        let mut memory = vec![0; 1 << 16];
        let mut machine = Box::new(UbpfMachine::<10, 1024, 8>::new(
            &mut memory,
            UbpfMachineOptions::default(),
        ));
        machine.serve_helpers(helper);
        if enabled {
            machine.unwind_on_zero(5).unwrap();
            assert!(machine.unwind_on_zero(6).is_err());
        }
        machine.adopt(0, &words).unwrap();
        machine.enter(0).unwrap();
        assert_eq!(
            machine.registers()[usize::from(Register::R0.number())],
            if enabled { 0 } else { 2 },
        );
        assert_eq!(machine.retired(), if enabled { 3 } else { 6 });
    }
}

#[test]
fn rejected_adoption_leaves_the_instruction_arena_untouched() {
    let invalid = cases()
        .into_iter()
        .find(|case| case.id == "errors/err-jmp-lddw.data")
        .unwrap();
    let mut memory = vec![0; 1 << 16];
    let mut machine = Box::new(UbpfMachine::<10, 1024, 8>::new(
        &mut memory,
        UbpfMachineOptions::default(),
    ));
    assert!(machine.adopt(0, &invalid.words).is_err());
    assert!(machine.instructions().is_empty());
    assert!(machine.opened().is_empty());
    let valid = [
        Insn::from_bytes([0xb7, 0, 0, 0, 42, 0, 0, 0]),
        Insn::from_bytes([0x95, 0, 0, 0, 0, 0, 0, 0]),
    ];
    machine.adopt(0, &valid).unwrap();
    assert_eq!(machine.enter(0).unwrap(), 42);
}
