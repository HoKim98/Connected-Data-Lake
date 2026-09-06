//! What the authoritative eBPF conformance corpus says a program answers,
//! held against what this runtime answers when it runs upstream's own words.
//!
//! # Why this is a third question, and the only one with nothing of ours on
//! either side
//!
//! Two judges already stand beside this one. `polytime-machine-ebpf`'s
//! conformance fixture holds the bytes this tree writes against the bytes
//! upstream's assembler writes, which judges a spelling. `execution.rs` beside
//! this file runs the words *this tree wrote* and holds `r0` against the
//! number upstream's fixture carries, which judges an answer — but the words
//! it runs are still ours, chosen by our own mapping from PolyASM rows to
//! eBPF lines.
//!
//! Both leave the same hole. Our emitter and our runtime were written from
//! one reading of the instruction set, and a reading that is wrong in the
//! same way twice is a reading both halves agree with. Every fixture passes,
//! and nothing in the tree can tell.
//!
//! This judge closes it. The programs are upstream's instruction words, byte
//! for byte, assembled by a project that is not this one. The expected
//! answers are the kernel's, which upstream names as the authoritative
//! implementation for this corpus. Nothing of ours stands on either side of
//! the comparison: this runtime decodes words it did not write and answers a
//! number it cannot have chosen.
//!
//! # Where the corpus is, and why it is not copied
//!
//! It is vendored in this tree already, under
//! `contrib/legacy/polytime-runtime-old/src/ebpf/conformance/corpus.rs`,
//! carrying its licence, its upstream commit and the normalisation that
//! produced it. This judge reads it there rather than taking a copy: a second
//! copy of an authoritative corpus is a copy that can drift from the one
//! holding the provenance, and then two files disagree about what upstream
//! says with nothing to decide between them.
//!
//! Reading a `.rs` file as data is what that costs. The corpus is a table of
//! pipe-separated columns inside a raw string, so the parse is the same parse
//! a `.data` file would get: blank lines and `#` comments are skipped and
//! everything else is four columns.
//!
//! # The three answers a case can get
//!
//! A case **agrees** when the run completes and `r0` holds upstream's number.
//!
//! A case **differs** when the run completes and `r0` holds another number.
//! That is the finding this file exists for, and there is no tolerance for it:
//! a differing case is this runtime doing different arithmetic from the
//! kernel on a program neither of them argues about.
//!
//! A case **fails** when the run itself stops, which is this runtime saying it
//! met a word it does not execute. Upstream's corpus reaches parts of the
//! instruction set this runtime does not carry — a helper call, a call
//! through a register — and a stop there is an honest answer and not a wrong
//! one. Every failure is named, and
//! [`the_cases_this_runtime_stops_on_are_upstreams_account_of_what_it_lacks`]
//! holds the whole set to those names, so the third answer is a list and
//! never a silence.
//!
//! What a failure cannot carry is the runtime's sentence. The runtime says
//! one at every refusal and the error value keeps only its kind, so a stop is
//! held to a name and a kind here and nothing is claimed about words this
//! judge cannot read.
//!
//! The three are disjoint and [`the_three_answers_account_for_every_case`]
//! asserts they sum to the corpus, so no case can vanish between them.
//!
//! # What this does not judge
//!
//! Upstream's corpus says nothing about what a program leaves in memory, so
//! neither does this. It says what `r0` holds and that is the whole claim.

use ::std::{collections::BTreeSet, fs, string::String, vec::Vec};

use ::polytime_machine_ebpf::{INSTRUCTION_BYTES, Insn};
use ::polytime_machine_ubpf::{Environment, UbpfMachine, UbpfMachineOptions};

/// How wide a guest register file the machine under test carries.
///
/// Ten, which is `r0` through `r9`, the same file `execution.rs` asks for and
/// the widest a directive may name.
const REGISTERS: usize = 10;

/// How many instruction slots the arena holds.
const STEPS: usize = 1 << 10;

/// How deep the return stack is.
const DEPTH: usize = 8;

/// How many bytes of memory a run is lent.
const LINEAR: usize = 1 << 16;

/// Which register the corpus hands a program its memory in.
///
/// The first argument register, and the memory sits at the bottom of the
/// window, so the register holds zero. The frame grows down from the top and
/// cannot reach it.
const CONTEXT: usize = 1;

/// Which register the corpus hands a program the size of that memory in.
///
/// The second argument register. Upstream's runner enters a program with the
/// pointer and the length, in that order, and this file entered it with the
/// pointer alone: `mem-len.data` is one move of that register into the answer
/// and it answered nothing, which is this judge's own failure and not the
/// runtime's.
const LENGTH: usize = 2;

/// Which register a program's answer is read out of.
const ANSWER: usize = 0;

/// One upstream case: its identity, its program, the memory it is given and
/// the number the kernel leaves behind.
struct Case {
    id: String,
    words: Vec<Insn>,
    memory: Vec<u8>,
    expected: u64,
}

/// What this runtime answered for one upstream case.
enum Answer {
    /// The run completed and this is what `r0` held.
    Ran(u64),
    /// The run stopped, and this is what the runtime said.
    Failed(String),
}

/// Reads one number, however many digits it carries.
///
/// The corpus writes an expected answer as `0x` and its digits, and a
/// sixty-four-bit number with its top bit set is written out in full, so this
/// parses into `u64` and never into anything signed.
///
/// Eight of upstream's cases carry a bare `0` with no prefix — the eight
/// atomic rows that answer nothing into `r0` — and this judge read none of
/// them until it was first run, because a reader that only knew the prefix
/// answered absent and the whole corpus went unread. A bare run of digits is
/// read as decimal *and* as hexadecimal and answers only where the two agree,
/// which is what makes those eight readable without this file choosing a base
/// upstream did not state: zero is zero under either, and a bare number the
/// two readings disagree about is refused rather than guessed.
fn number(text: &str) -> Option<u64> {
    let trimmed = text.trim();
    if let Some(digits) = trimmed.strip_prefix("0x") {
        return u64::from_str_radix(digits, 16).ok();
    }
    let decimal = trimmed.parse::<u64>().ok()?;
    let hexadecimal = u64::from_str_radix(trimmed, 16).ok()?;
    (decimal == hexadecimal).then_some(decimal)
}

/// Reads a run of hexadecimal digit pairs as bytes.
///
/// Answers nothing for an odd number of digits, because a half byte is not a
/// byte and a corpus that carried one is a corpus this judge must not read
/// past.
fn bytes(text: &str) -> Option<Vec<u8>> {
    let digits: Vec<char> = text.trim().chars().collect();
    let mut held = Vec::with_capacity(digits.len() / 2);
    for pair in digits.chunks(2) {
        let (Some(high), Some(low)) = (pair.first(), pair.get(1)) else {
            return None;
        };
        let byte = u8::from_str_radix(&format!("{high}{low}"), 16).ok()?;
        held.push(byte);
    }
    Some(held)
}

/// Reads the instruction words one case's program is.
///
/// The eight bytes of a word reach [`Insn::from_bytes`], which is the same
/// door the emitting machine's own bytes are read back through. Nothing here
/// interprets a field: a word this runtime cannot execute is refused when the
/// run reaches it, and refusing here instead would be this judge deciding
/// what the corpus is allowed to contain.
fn program(text: &str) -> Option<Vec<Insn>> {
    let held = bytes(text)?;
    let mut words = Vec::with_capacity(held.len() / INSTRUCTION_BYTES);
    for slot in held.chunks(INSTRUCTION_BYTES) {
        let word: [u8; INSTRUCTION_BYTES] = slot.try_into().ok()?;
        words.push(Insn::from_bytes(word));
    }
    Some(words)
}

/// Reads the whole corpus, in the order upstream lists it.
///
/// A line that is blank, or a comment, or that does not carry four columns is
/// not a case. Every other line is, and a line that carries four columns this
/// cannot read is a panic rather than a skip: a case dropped quietly is a
/// denominator this judge did not earn.
fn corpus() -> Vec<Case> {
    let path = format!(
        "{}/../legacy/polytime-runtime-old/src/ebpf/conformance/corpus.rs",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{path} is unreadable: {error}"));

    let mut cases = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let columns: Vec<&str> = trimmed.split('|').collect();
        let [id, expected, memory, code] = columns.as_slice() else {
            continue;
        };
        let (Some(expected), Some(memory), Some(words)) =
            (number(expected), bytes(memory), program(code))
        else {
            panic!("{path} holds a case this judge cannot read: {trimmed}")
        };
        cases.push(Case {
            id: String::from(*id),
            words,
            memory,
            expected,
        });
    }
    cases
}

/// Runs one case's words on this runtime and answers what it left in `r0`.
fn answer(case: &Case) -> Answer {
    let mut linear = vec![0_u8; LINEAR];
    let Some(window) = linear.get_mut(..case.memory.len()) else {
        return Answer::Failed(String::from(
            "the case is given more memory than the window holds",
        ));
    };
    window.copy_from_slice(&case.memory);

    let mut machine = Box::new(UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
        &mut linear,
        UbpfMachineOptions::default(),
    ));
    if let Err(error) = machine.adopt(0, &case.words) {
        return Answer::Failed(format!("{error}"));
    }
    if let Some(slot) = machine.registers().get_mut(CONTEXT) {
        *slot = 0;
    }
    let Ok(held) = u64::try_from(case.memory.len()) else {
        return Answer::Failed(String::from(
            "the case is given more memory than a register counts",
        ));
    };
    if let Some(slot) = machine.registers().get_mut(LENGTH) {
        *slot = held;
    }
    if let Err(error) = machine.enter(0) {
        return Answer::Failed(format!("{error}"));
    }
    match machine.registers().get(ANSWER) {
        Some(held) => Answer::Ran(*held),
        None => Answer::Failed(String::from("this file holds no answer")),
    }
}

/// How many cases the normalised corpus carries.
///
/// Written here so that a corpus which silently emptied answers no
/// differences for the wrong reason: every count below is a share of this
/// one, and a corpus reduced to nothing would otherwise pass every claim in
/// this file.
const CASES: usize = 313;

#[test]
fn the_corpus_is_the_size_upstream_normalised_to() {
    let cases = corpus();

    assert_eq!(
        cases.len(),
        CASES,
        "the vendored corpus is not the size the file that carries its \
         provenance was normalised to",
    );
    assert_eq!(
        cases
            .iter()
            .map(|case| case.id.as_str())
            .collect::<BTreeSet<_>>()
            .len(),
        cases.len(),
        "the corpus names one upstream case twice, so a case is judged \
         under another's identity",
    );
    for case in &cases {
        assert!(
            !case.words.is_empty(),
            "{} carries no instruction at all",
            case.id
        );
    }
}

#[test]
fn the_three_answers_account_for_every_case() {
    let cases = corpus();
    let mut agreed = 0_usize;
    let mut differed = Vec::new();
    let mut failed = Vec::new();
    for case in &cases {
        match answer(case) {
            Answer::Ran(held) if held == case.expected => agreed += 1,
            Answer::Ran(held) => differed.push((case.id.clone(), held)),
            Answer::Failed(said) => failed.push((case.id.clone(), said)),
        }
    }

    assert_eq!(
        agreed + differed.len() + failed.len(),
        CASES,
        "a case fell between the three answers this judge can give",
    );
    assert!(
        agreed > 0,
        "no case of the authoritative corpus ran at all, so this judge is \
         asserting nothing: {failed:?}",
    );
    assert_eq!(
        (agreed, differed.len(), failed.len()),
        (311, 0, 2),
        "the three answers are not the shares they were, held as (agreed, \
         differed, stopped); differed is nought and stays nought, and the \
         two that stop are named in \
         the_cases_this_runtime_stops_on_are_upstreams_account_of_what_it_lacks",
    );
}

#[test]
fn every_case_that_runs_answers_what_the_kernel_answers() {
    let cases = corpus();
    let differing: Vec<(String, u64, u64)> = cases
        .iter()
        .filter_map(|case| match answer(case) {
            Answer::Ran(held) if held == case.expected => None,
            Answer::Ran(held) => Some((case.id.clone(), held, case.expected)),
            Answer::Failed(_) => None,
        })
        .collect();

    assert!(
        differing.is_empty(),
        "this runtime answers a different number from the kernel for a \
         program neither of them argues about, held as (case, answered, \
         upstream): {differing:?}",
    );
}

/// The cases this runtime stops on, by name, and the kind each stop carried.
///
/// A count would say what share of upstream this runtime runs. The names say
/// *which instruction* it does not, which is the only form of that answer a
/// reader can act on, and upstream is what says it: every name here is a word
/// the corpus carries and this runtime refused.
///
/// Two, and they are one fact and not two: both call helper five.
///
/// Helper five is a function of upstream's own test harness and of no host
/// this machine serves. Upstream's conformance plugin registers its helpers
/// by number and then names five to `ubpf_set_unwind_function_index`, so
/// five is the harness's `unwind`: it answers its first argument, and the
/// run ends there when that answer is nought. `call_unwind_fail` is the case
/// where it is not — `r1` holds minus one, the unwind does not take, the run
/// falls through to `mov r0, 2` and upstream's expected answer is that two.
/// [`Environment::call`]'s table is the syscall table of this tree, whose
/// numbers run nought to three and then sixteen, so five names no host call
/// here and the run stops before the helper's own convention is reached.
///
/// `callx` is the same program with the number moved into a register.
/// Upstream spells it `call %r2` and spells the case above `call 5`; both
/// set `r1` to minus one, call helper five, write two into `r0` and exit,
/// and both expect two. This file once said the second was a call to an
/// address a register holds and that the arena has no address to make of a
/// guest register. That was a sentence about the wrong instruction: the
/// source bit of a call says where its helper number is read from, the way
/// it says where an arithmetic step's second operand is read from, and
/// [`::polytime_machine_ubpf::run::shape`] now reads it. What stops this
/// case is the number five, exactly as above, and no longer the word that
/// carries it.
///
/// # Why the kind and not the sentence
///
/// The runtime writes a sentence at every refusal and the error value carries
/// none of it: an [`Error`] is its kind, and the words go to `tracing`. So
/// what a stopped case can be held to is its name and the kind, and this
/// file's claim is written to that and not past it. The kind is still a
/// claim — a refusal that changes from `unsupported` to `invalid data` is a
/// runtime that has changed its mind about whether the word exists.
///
/// A case leaving this list is a word the runtime learned, and it turns this
/// file red; a case joining it is a word the runtime stopped running, and it
/// turns this file red the other way. Two left it on the first run this judge
/// ever had: `call_local` and `rfc9669_call_local` were refused because this
/// machine read a local call's target out of its own emitter's relocation
/// table, so it ran the calls it wrote and no others.
///
/// [`Environment::call`]: ::polytime_machine_ubpf::Environment
/// [`Error`]: ::polytime_core::Result
#[test]
fn the_cases_this_runtime_stops_on_are_upstreams_account_of_what_it_lacks() {
    let cases = corpus();
    let stopped: Vec<(String, String)> = cases
        .iter()
        .filter_map(|case| match answer(case) {
            Answer::Failed(said) => Some((case.id.clone(), said)),
            Answer::Ran(_) => None,
        })
        .collect();
    let named: Vec<(&str, &str)> = stopped
        .iter()
        .map(|(id, said)| (id.as_str(), said.as_str()))
        .collect();

    assert_eq!(
        named,
        [
            ("call_unwind_fail.data", "unsupported"),
            ("callx.data", "unsupported"),
        ],
        "the words upstream carries and this runtime stops on are not the \
         two it says it stops on",
    );
}

#[test]
fn every_case_this_runtime_cannot_run_says_why() {
    let cases = corpus();
    let silent: Vec<String> = cases
        .iter()
        .filter_map(|case| match answer(case) {
            Answer::Failed(said) if said.trim().is_empty() => {
                Some(case.id.clone())
            }
            Answer::Failed(_) | Answer::Ran(_) => None,
        })
        .collect();

    assert!(
        silent.is_empty(),
        "a case stopped without the runtime saying what it met: {silent:?}",
    );
    let harnessed: Vec<String> = cases
        .iter()
        .filter_map(|case| match answer(case) {
            Answer::Failed(said) if said.contains("window") => {
                Some(case.id.clone())
            }
            Answer::Failed(_) | Answer::Ran(_) => None,
        })
        .collect();

    assert!(
        harnessed.is_empty(),
        "a case stopped because this judge lent it too little memory, which \
         is this file's failure and not the runtime's: {harnessed:?}",
    );
}
