//! Where a direct call goes, and what happens when nothing knows.
//!
//! # A displacement nobody filled in is a call to the next instruction
//!
//! eBPF spells a call into another body of the same program as
//! `BPF_PSEUDO_CALL`: the source nibble says the immediate is a *relative
//! instruction displacement* rather than a kernel helper number. Which
//! displacement is not knowable while one record is being written, so the
//! directive road writes the word with a zero and records a
//! [`::polytime_machine_ebpf::Relocation`] naming the record; the link step
//! fills it in once every record's first slot is known.
//!
//! The selection road recorded nothing. [`Selected`] carries no record
//! ordinal and no relocation channel, so `finish` wrote the pseudo-call with
//! its immediate still zero and nothing ever patched it. A pseudo-call whose
//! displacement is zero is a call to the instruction immediately after it.
//!
//! Nothing could see it. The word is a valid `BPF_PSEUDO_CALL`, `llvm-mc`
//! names it, and the kernel verifier admits it, because calling the next
//! instruction is a perfectly good program. It is simply not the program the
//! guest asked for: every direct call in a selection entered the wrong body,
//! and the one it entered was whichever body happened to follow.
//!
//! # The record is on the step and was not being carried
//!
//! `Step::callee` exists for exactly this. Its own documentation records that
//! four machines refused every direct call because a step did not carry where
//! it went, and the field was added so they would not have to. This machine
//! does not read it, and neither does its `Selected`.
//!
//! Carrying it is not enough on its own, because a displacement to another
//! record cannot be computed from one record's selection: the callee's first
//! slot is a fact about the whole program and `finish` is handed one record.
//! So the honest answer on this road is a refusal that names the record, and
//! that is what these fixtures hold it to. A refusal a caller can read is a
//! different thing from a word that quietly goes somewhere else.
//!
//! # What a refusal in this tree can and cannot say
//!
//! It cannot say it in its own text. `::wasm_direct_core::error::Error` holds
//! an [`ErrorKind`] and nothing else: `Display` answers the kind's own
//! sentence, the words a `bail!` was written with go to the log, and every
//! `Unsupported` therefore reads exactly `"unsupported"`. That crate is read
//! only here, so a refusal carrying an ordinal in its text is not a thing
//! this machine can be made to produce, and a fixture asserting on the text
//! would be asserting on the kind table.
//!
//! So the ordinal is read as a value, from
//! [`::polytime_machine_ebpf::select::unresolved`], which walks the same
//! selection `finish` walks and answers the record the direct call in it
//! enters. That is a stricter judge than the text ever was: a substring holds
//! for any refusal whose sentence happens to contain the digit, and this is
//! the ordinal itself, so a machine answering the record before or after, or
//! the zero an unfilled field holds, is caught. The kind is read too, because
//! the two ways a direct call fails here (one that names a record and one
//! that names none) are different refusals and a caller acts differently on
//! them.

use ::polyasm_format::{executable::Opcode, ir::Step, register::named};
use ::polytime_machine_ebpf::{
    BpfMachine, BpfMachineOptions, Emitter, INSTRUCTION_BYTES, Selected,
    select::unresolved,
};
use ::wasm_direct_core::error::ErrorKind;

/// A machine whose guest file leaves eBPF a register to stage in.
type Narrow = BpfMachine<8, 256>;

/// The record every fixture's call enters.
///
/// Two, and not one: a machine that answered the record before it or the
/// record after it would be caught, and a machine that answered zero would
/// look like the unfilled displacement this file is about.
const CALLEE: u32 = 2;

/// A second record, so the ordinal answered is read off the step and not off
/// this file.
///
/// Nine and not three: it is neither side of [`CALLEE`], so a machine that
/// answered a fixed number, or one that answered the record plus or minus
/// one, gives a different answer for the two fixtures.
const OTHER_CALLEE: u32 = 9;

/// Answers one step naming a direct call into `record`.
fn calling(record: Option<u32>) -> Step {
    Step {
        opcode: Opcode::Call,
        registers: named([0, 0, 0, 0, 0, 0]),
        immediate: 0,
        auxiliary: 0,
        target: None,
        callee: record,
        pc: 0,
    }
}

/// Answers the selection one step becomes, which is one instruction here.
fn selecting(machine: &Narrow, step: Step) -> [Selected; 1] {
    let mut emits = [Selected::default(); 1];
    let count =
        Emitter::select(machine, step, &mut emits).expect("a call is selected");
    assert_eq!(count, 1, "a call selected as {count} instructions");
    emits
}

/// A direct call is refused on the road that cannot resolve it, and the
/// refusal names the record.
///
/// The claim. What this road wrote before was a word, and the word was a call
/// to whatever followed it. A refusal is worse for a caller that wanted the
/// call and better for every caller that would otherwise have shipped one,
/// which is all of them, because nothing downstream was going to notice.
#[test]
fn a_direct_call_is_refused_on_the_road_that_cannot_resolve_its_record() {
    let machine = Narrow::new(BpfMachineOptions::default());
    let emits = selecting(&machine, calling(Some(CALLEE)));
    let mut bytes = [0_u8; 8 * INSTRUCTION_BYTES];
    let refusal = Emitter::finish(&machine, &emits, &mut bytes)
        .expect_err("a direct call is refused here");
    assert_eq!(
        refusal.kind(),
        &ErrorKind::Unsupported,
        "a direct call was written on a road that cannot know where the \
         record it enters begins, so its displacement is whatever the word \
         was left holding",
    );
}

/// The refusal says which record, so a caller can act on it.
///
/// A refusal that named nothing would send a caller back to the step it
/// already had. This reads the ordinal `Step::callee` answered off the same
/// selection the refusal was raised on, which is what the selection road was
/// throwing away, and it is read as the number rather than as text because a
/// refusal in this tree is a category and carries no text to read.
#[test]
fn the_refusal_carries_the_record_the_step_named() {
    let machine = Narrow::new(BpfMachineOptions::default());
    let emits = selecting(&machine, calling(Some(CALLEE)));
    let mut bytes = [0_u8; 8 * INSTRUCTION_BYTES];
    Emitter::finish(&machine, &emits, &mut bytes)
        .expect_err("a direct call is refused here");
    assert_eq!(
        unresolved(&emits).expect("the selection names a record"),
        Some(CALLEE),
        "the refusal was raised on a selection that cannot say which record \
         went unwritten, so a caller reading it learns nothing it did not \
         already have",
    );
}

/// The ordinal answered is the step's and not this file's.
///
/// The control on the fixture above. A machine that answered a constant, or
/// the record before or after the one named, passes it and fails here.
#[test]
fn a_second_record_is_answered_as_itself_and_not_as_the_first() {
    let machine = Narrow::new(BpfMachineOptions::default());
    let emits = selecting(&machine, calling(Some(OTHER_CALLEE)));
    let mut bytes = [0_u8; 8 * INSTRUCTION_BYTES];
    Emitter::finish(&machine, &emits, &mut bytes)
        .expect_err("a direct call is refused here");
    assert_eq!(
        unresolved(&emits).expect("the selection names a record"),
        Some(OTHER_CALLEE),
        "the record read off a selection does not follow the step that made \
         it",
    );
}

/// A direct call naming no record is a different refusal.
///
/// An absent `Step::callee` is not record zero. A machine that read the
/// absence as a number would answer a call into whichever body was placed
/// first and would be refusing for the reason above, so the two are held
/// apart by the one thing a refusal here does carry: its kind.
#[test]
fn a_direct_call_naming_no_record_is_refused_as_invalid_and_not_unsupported() {
    let machine = Narrow::new(BpfMachineOptions::default());
    let emits = selecting(&machine, calling(None));
    let mut bytes = [0_u8; 8 * INSTRUCTION_BYTES];
    let refusal = Emitter::finish(&machine, &emits, &mut bytes)
        .expect_err("a call entering nothing is refused");
    assert_eq!(
        refusal.kind(),
        &ErrorKind::InvalidData,
        "a direct call carrying no record was refused as though it named \
         one, so an absence is being read as an ordinal somewhere",
    );
    assert!(
        unresolved(&emits).is_err(),
        "a selection whose call names no record answered one anyway",
    );
}

/// A selection holding no direct call has no record to answer.
///
/// Without this the reader above could be a function that answers a record
/// whatever it is handed, and every fixture in this file would still pass.
#[test]
fn a_selection_with_no_direct_call_answers_no_record() {
    let machine = Narrow::new(BpfMachineOptions::default());
    let step = Step {
        opcode: Opcode::CallIndirectHost,
        registers: named([1, 0, 0, 0, 0, 0]),
        immediate: 0,
        auxiliary: 7,
        target: None,
        callee: None,
        pc: 0,
    };
    let emits = selecting(&machine, step);
    assert_eq!(
        unresolved(&emits).expect(
            "a host call names no record and refuses \
                                   nothing"
        ),
        None,
        "a host call was read as a record this road could not enter",
    );
}

/// The road that *can* resolve the record still does.
///
/// The refusal above is about one road and not about the machine. A directive
/// stream names the record as it goes and this machine records a relocation
/// for it, which is how the displacement is filled in later. Without this
/// fixture the one above would pass against a machine that had simply stopped
/// spelling direct calls.
#[test]
fn the_directive_road_still_spells_a_direct_call_and_records_where_it_goes() {
    let mut machine = Box::new(Narrow::new(BpfMachineOptions::default()));
    Emitter::open(&mut machine, 0).expect("a record opens");
    Emitter::emit_call(&mut machine, CALLEE, &[]).expect("a call is written");
    Emitter::emit_return(&mut machine).expect("a return");
    Emitter::close(&mut machine).expect("a record closes");

    assert_eq!(
        machine.relocations().len(),
        1,
        "a direct call was written and nothing recorded where it goes",
    );
    assert_eq!(
        machine.relocations()[0].record,
        CALLEE,
        "the relocation names the wrong record",
    );
}

/// A host call is not a direct call and is still spelled on both roads.
///
/// The one call whose destination *is* on the step: a helper number is an
/// operand, so nothing has to be resolved later and neither road has anything
/// to refuse. Naming it here keeps the refusal above narrow, so a machine
/// that started refusing every call would be caught.
#[test]
fn a_host_call_names_its_helper_on_the_step_and_is_written_on_both_roads() {
    let machine = Narrow::new(BpfMachineOptions::default());
    let mut emits = [Selected::default(); 1];
    let step = Step {
        opcode: Opcode::CallIndirectHost,
        registers: named([1, 0, 0, 0, 0, 0]),
        immediate: 0,
        auxiliary: 7,
        target: None,
        callee: None,
        pc: 0,
    };
    let count = Emitter::select(&machine, step, &mut emits)
        .expect("a host call is selected");
    let mut bytes = [0_u8; 8 * INSTRUCTION_BYTES];
    let written = Emitter::finish(&machine, &emits[..count], &mut bytes)
        .expect("a host call is written");
    assert_eq!(
        written, INSTRUCTION_BYTES,
        "a host call is one word and this became {written} bytes",
    );
    let [_, _, _, _, first, second, third, fourth, ..] = bytes;
    assert_eq!(
        i32::from_le_bytes([first, second, third, fourth]),
        7,
        "a host call carries the helper number the step named",
    );
}
