//! What the validator is told about the module it is judging.
//!
//! # A judge on its own defaults judges some other module
//!
//! `wasm-validate` carries a set of proposals, and the set it carries when it
//! is told nothing is not the set any module here claims. It is wrong in both
//! directions and both are quiet.
//!
//! The vector proposal is **on** by default. This machine spells a module for
//! an engine without it by declaring no vector file at all, and a validator
//! told nothing is perfectly happy to see a `v128` in one. A vector global or
//! a vector instruction leaking into such a module is the exact fault
//! `WasmMachineOptions::simd` exists to prevent, and a judge told nothing is
//! blind to it: the module validates, and the engine that lacks the proposal
//! refuses it whole at load time, far from any fixture.
//!
//! Sixty-four-bit memory is **off** by default. So a wide module reaches such
//! a validator not at all, and a fixture writing one is left asserting that
//! more than sixteen bytes come out. That is not a judgement; it is a length.
//!
//! # What these fixtures claim
//!
//! That the flags follow the options, in both directions, and that each
//! direction is load-bearing. A validator carrying the vector proposal cannot
//! fail the first fixture below however the module is written, and a
//! validator without sixty-four-bit memory fails the second however correct
//! the module is. Neither is a statement about this machine unless the judge
//! is told what the module claims to be.

use std::{io::Write, process::Command};

use ::polyasm_format::{
    bank::IntegerFile,
    operands::carried,
    register::{Banked, Register},
};
use ::polytime_core::{
    capability::Instructions, environment::Environment, machine::Emitter,
};
use ::polytime_machine_wasm::{WasmMachine, WasmMachineOptions};

/// How wide a register file these fixtures direct.
const REGISTERS: usize = 8;

/// How many instruction bytes one fixture may write.
const CODE: usize = 4096;

/// How many records one fixture may open.
const RECORDS: usize = 8;

/// How many landings and transfers one record may carry.
const STEPS: usize = 64;

/// How many bytes one fixture's module may take.
const MODULE: usize = 8192;

/// The machine every fixture directs.
type Fixture = WasmMachine<REGISTERS, CODE, RECORDS, STEPS>;

/// The validator these modules are judged by.
const VALIDATOR: &str = "wasm-validate";

/// The flag that takes the vector proposal away from the validator.
///
/// Spelled as a removal and not an addition because the validator carries the
/// proposal by default, so this is the only direction it offers. Naming a
/// flag it has not got makes it refuse the command line rather than the
/// module, and every fixture then fails for a reason that has nothing to do
/// with the bytes.
const WITHOUT_VECTORS: &str = "--disable-simd";

/// The flag that gives the validator sixty-four-bit memory.
const WITH_WIDE_MEMORY: &str = "--enable-memory64";

/// What the validator says about a wide memory nothing told it about.
const REFUSED_WIDE: &str = "memory64 not allowed";

/// How many modules this process has handed the validator.
///
/// `name` keeps two assertions of one run out of each other's file and
/// nothing more. Two runs of this binary at once name the same file for the
/// same assertion, and one validator reads the module the other wrote. The
/// process identifier and this counter together give every write its own
/// name.
static ASKED: ::std::sync::atomic::AtomicU64 =
    ::std::sync::atomic::AtomicU64::new(0);

/// Answers what the validator said about one module under one set of flags.
fn asked(module: &[u8], flags: &[&str], name: &str) -> std::process::Output {
    let mut path = std::env::temp_dir();
    path.push(format!(
        "polytime-machine-wasm-proposals-{name}-{}-{}.wasm",
        std::process::id(),
        ASKED.fetch_add(1, ::std::sync::atomic::Ordering::Relaxed),
    ));
    let mut file = std::fs::File::create(&path).expect("a module is opened");
    file.write_all(module).expect("a module is saved");
    drop(file);
    Command::new(VALIDATOR)
        .args(flags)
        .arg(&path)
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "this assertion needs {VALIDATOR} and it is not on this \
                 machine ({error}); the claim that the judge is told what \
                 {name} says about itself cannot be checked without it"
            )
        })
}

/// Answers the bytes of a small record written under one policy.
fn written(options: WasmMachineOptions) -> Vec<u8> {
    let mut machine = Fixture::new(options);
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Xconst64(carried::Xconst64 {
            into: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            immediate: 7,
        }),
    )
    .expect("a constant");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Xadd64(carried::Xadd64 {
            into: Banked {
                register: Register::R0,
                file: IntegerFile,
            },
            lhs: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            rhs: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
        }),
    )
    .expect("a sum");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("a return");
    Emitter::close(&mut machine).expect("a record closed");
    let mut bytes = [0_u8; MODULE];
    let length = machine.module(&mut bytes).expect("a module is written");
    bytes[..length].to_vec()
}

/// A module written for an engine without the vector proposal holds nothing
/// the proposal owns, and a validator without it says so.
///
/// The whole of `WasmMachineOptions::simd` being off is a claim about the
/// module, not about any one step: an engine lacking the proposal refuses a
/// module carrying a `v128` global whole, before a single instruction runs.
/// So the claim can only be judged by a validator that also lacks it, which
/// is what this fixture asks for and what no fixture asked for before.
#[test]
fn a_module_claiming_no_vector_file_is_judged_by_a_validator_that_has_none() {
    let plain = written(WasmMachineOptions {
        simd: false,
        ..WasmMachineOptions::wasm32()
    });
    let answer = asked(&plain, &[WITHOUT_VECTORS], "plain");
    assert!(
        answer.status.success(),
        "a validator without the vector proposal refused a module that \
         claims not to use it: {}",
        String::from_utf8_lossy(&answer.stderr),
    );
}

/// The vector proposal being taken away is what makes the fixture above a
/// judgement.
///
/// A module that *does* declare the vector file is refused by the same
/// validator under the same flag. Without this, the fixture above would pass
/// against a machine that wrote a `v128` global into every module it made,
/// because a validator that carries the proposal accepts both.
#[test]
fn taking_the_vector_proposal_away_is_what_the_fixture_above_measures() {
    let vectored = written(WasmMachineOptions::wasm32());
    let refused = asked(&vectored, &[WITHOUT_VECTORS], "vectored-without");
    assert!(
        !refused.status.success(),
        "a validator without the vector proposal accepted a module that \
         declares a vector file, so the flag is doing nothing and the \
         fixture beside this one is measuring nothing",
    );
    let taken = asked(&vectored, &[], "vectored-with");
    assert!(
        taken.status.success(),
        "the same module is refused with the proposal and without it, so \
         the refusal above is not about the proposal: {}",
        String::from_utf8_lossy(&taken.stderr),
    );
}

/// A wide module reaches the validator.
///
/// Sixty-four-bit memory is off by default, so a validator told nothing sees
/// no wide module this crate writes. The flag that carries one to it is the
/// one derived from the module's own policy.
#[test]
fn a_wide_module_is_judged_rather_than_measured_by_its_length() {
    let wide = written(WasmMachineOptions::wasm64());
    let answer = asked(&wide, &[WITH_WIDE_MEMORY], "wide");
    assert!(
        answer.status.success(),
        "a validator told about sixty-four-bit memory refused a wide \
         module: {}",
        String::from_utf8_lossy(&answer.stderr),
    );

    let untold = asked(&wide, &[], "wide-untold");
    assert!(
        !untold.status.success(),
        "a validator not told about sixty-four-bit memory accepted a wide \
         module, so the flag is doing nothing",
    );
    assert!(
        String::from_utf8_lossy(&untold.stderr).contains(REFUSED_WIDE),
        "the validator refused the wide module for some reason other than \
         the memory nothing told it about: {}",
        String::from_utf8_lossy(&untold.stderr),
    );
}

/// A narrow module is accepted by a validator that has never heard of a wide
/// memory, so the flag above is not quietly loosening every other fixture.
///
/// An `--enable` handed to every module regardless would make the wide
/// fixture pass and would also stop the narrow ones from ever noticing a
/// memory declared the wrong width. The flag follows the policy, so this
/// says the policy is what it follows.
#[test]
fn a_narrow_module_needs_none_of_the_flags_a_wide_one_does() {
    let narrow = written(WasmMachineOptions::wasm32());
    let answer = asked(&narrow, &[], "narrow");
    assert!(
        answer.status.success(),
        "a plain validator refused a plain module: {}",
        String::from_utf8_lossy(&answer.stderr),
    );
}

/// What the machine says about itself and what the judge is told agree.
///
/// The flags are derived from the options, and the capabilities are derived
/// from the options, and this is the fixture that says the two derivations
/// have not drifted: a machine that answers `VECTOR128` is one whose modules
/// need a validator carrying the proposal, and a machine that does not is one
/// whose modules pass without it.
#[test]
fn the_flags_the_judge_is_given_agree_with_what_the_machine_answers() {
    for (options, vectors) in [
        (WasmMachineOptions::wasm32(), true),
        (
            WasmMachineOptions {
                simd: false,
                ..WasmMachineOptions::wasm32()
            },
            false,
        ),
    ] {
        let machine = Fixture::new(options);
        assert_eq!(
            machine
                .capabilities()
                .instructions
                .contains(Instructions::VECTOR128),
            vectors,
            "the machine answered the wrong thing about its own vector file",
        );
        let module = written(options);
        let answer = asked(&module, &[WITHOUT_VECTORS], "agreement");
        assert_eq!(
            answer.status.success(),
            !vectors,
            "a machine answering {vectors} about its vector file wrote a \
             module a validator without the proposal answered differently \
             about",
        );
    }
}
