//! What the passes may and may not do to an entry.
//!
//! PolyASM spells the move of a caller's registers into the argument bank
//! *inside* the entry itself: `Call1` through `Call4` carry one register each
//! in their operand schema, and the argument bank is where the caller reads
//! its answer back from. So an entry into a body that is nothing but `Ret` is
//! not an entry that costs a call and a return for nothing. It is how the
//! format spells "put these registers where an answer is read from", and
//! dropping it drops the move with it.
//!
//! `thread_jumps` dropped one. A `&str` came back as the two stack slots its
//! pair had been built in, the length among them was above `isize::MAX`, and
//! the guest ended itself in `capacity_overflow` before the regular
//! expression it was building had a first byte.
//!
//! Nothing here writes a guest body down. A list of hand-written bodies is a
//! second statement of a program, and two statements of one thing drift; the
//! one that is easier to change is the one that stops being true. What is
//! asserted here is asserted twice over, from two directions that need no
//! such list: once against the operand schema the format publishes, which is
//! where the count comes from, and once against a real compiled guest, which
//! is where the shape comes from.

use ::polyasm_format::executable::{Opcode, OperandLayout};
use ::polytime_backend_jit::analysis::{
    Metrics, ShapeOptions, shape,
    steps::{Bodies, Step},
};

mod common;

/// The compiler-proof artifact carrying the exact entry regression shape.
const ENTRY_GUEST: &str = "POLYTIME_ENTRY_GUEST_POLY";

/// What builds the dedicated entry subject when it is absent.
const ENTRY_HOW: &str = "run `hack/polytime/validate-targets.sh`, which builds the \
     compiler-proof guest and sets POLYTIME_ENTRY_GUEST_POLY to it";

/// One step carrying nothing but the opcode a predicate is asked about.
///
/// Every other field is what an opened program would have written and none of
/// them is read by what is asserted here. It is one instruction and not a
/// body: nothing about a program is stated by it.
fn stepped(opcode: Opcode) -> Step {
    Step {
        opcode,
        regs: [None; 6],
        immediate: 0,
        aux: 0,
        target_index: 0,
        target_offset: 0,
        step: 0,
        target: None,
        address: 0,
        address_resolved: false,
        table: 0,
        table_len: 0,
        mask: 0,
        live: true,
        landed: false,
        pc: 0,
    }
}

/// Answers every live entry of one shaped program, by the counter the guest's
/// own image gave it.
///
/// The counter and not the index, because the two shapes being compared drop
/// different steps and an index means something different in each. A counter
/// is the guest's own name for the instruction and survives every pass.
fn entries(bodies: &Bodies) -> Vec<(u32, Opcode)> {
    bodies
        .steps()
        .iter()
        .filter(|step| step.live && step.call_arguments() != 0)
        .map(|step| (step.pc, step.opcode))
        .collect()
}

/// The count an entry carries is the one the format's schema publishes.
///
/// Read off the registry for every opcode there is rather than checked
/// against a list of the four that carry one, so a fifth spelling is covered
/// the day it is added and an opcode that stops carrying registers cannot
/// keep answering that it does.
///
/// The count is spelled here out of the **schema's own name** and is read in
/// the crate out of the **bank column**, which is what makes this a check and
/// not a restatement. The schemas carried their arity as a `u8` payload and
/// now carry it in four names, so a row whose name says three and whose banks
/// name two parts the two readings here.
#[test]
fn an_entry_answers_the_argument_count_its_schema_publishes() {
    let mut carried = 0;
    for tag in 0..=u16::MAX {
        let Some(opcode) = Opcode::from_tag(tag) else {
            continue;
        };
        let wanted = match opcode.operand_layout() {
            OperandLayout::OneRegisterRecord => 1,
            OperandLayout::TwoRegistersRecord => 2,
            OperandLayout::ThreeRegistersRecord => 3,
            OperandLayout::FourRegistersRecord => 4,
            _ => 0,
        };
        assert_eq!(
            stepped(opcode).call_arguments(),
            wanted,
            "{opcode:?} answers an argument count its operand schema does \
             not publish, so a pass reaching past it loses a move the format \
             put inside the entry",
        );
        carried += usize::from(wanted != 0);
    }
    assert!(
        carried >= 4,
        "the registry publishes {carried} entries that name registers, and \
         the format spells at least four, so this ran against a registry \
         that cannot answer what it is being asked",
    );
}

/// `Call` names no register and the numbered spellings each name their own.
///
/// The one case the pass turns on, stated by name. The schema assertion above
/// would still hold if every entry answered zero, and a pass that dropped
/// every entry would still be wrong.
#[test]
fn the_numbered_entries_name_registers_and_the_bare_one_does_not() {
    assert_eq!(stepped(Opcode::Call).call_arguments(), 0);
    assert_eq!(stepped(Opcode::Call1).call_arguments(), 1);
    assert_eq!(stepped(Opcode::Call2).call_arguments(), 2);
    assert_eq!(stepped(Opcode::Call3).call_arguments(), 3);
    assert_eq!(stepped(Opcode::Call4).call_arguments(), 4);
}

/// No pass drops an entry that names registers, over a real compiled guest.
///
/// The same program is shaped twice, once by the policy that removes only
/// steps no path can reach and once by the one a compilation runs, and the
/// entries that name registers are compared by counter. Anything the semantic
/// passes dropped shows up as a counter the second shape does not carry.
/// Unreachable entries are absent from both sides because removing one cannot
/// lose a move any execution observes.
///
/// This is the assertion that was lost with the hand-written bodies and it is
/// stronger here than it was there: it holds over every entry of a whole
/// guest rather than over one written to have the shape in question, so a
/// pass that learns to drop a different entry is caught by the same words.
#[test]
fn no_pass_drops_an_entry_that_names_registers() {
    let bytes = common::guest();
    let mut reachable_options = ShapeOptions::inert();
    reachable_options.drop_unreachable = true;
    let mut inert = Metrics::default();
    let reachable = match shape(&bytes, &reachable_options, &mut inert) {
        Ok(bodies) => bodies,
        Err(error) => panic!("the guest will not open: {error}"),
    };
    let mut ran = Metrics::default();
    let shaped = match shape(&bytes, &ShapeOptions::default(), &mut ran) {
        Ok(bodies) => bodies,
        Err(error) => panic!("the passes refused the guest: {error}"),
    };

    let before = entries(&reachable);
    let after = entries(&shaped);
    let calls = reachable
        .steps()
        .iter()
        .filter(|step| {
            step.live && ::polyasm_format::transfer::calls(step.opcode)
        })
        .count();
    assert!(
        !before.is_empty(),
        "the guest carries {} live entries and none of them names a \
         register, so this asserts nothing about the pass it is here to \
         hold",
        calls,
    );
    let lost: Vec<(u32, Opcode)> = before
        .iter()
        .filter(|entry| !after.contains(entry))
        .copied()
        .collect();
    assert_eq!(
        lost,
        [],
        "the passes dropped {} entries that carry a register move the \
         caller reads its answer back from",
        lost.len(),
    );
}

/// A guest that carries the shape the pass gets wrong, so the guard is not
/// vacuous.
///
/// The shape is an entry naming registers into a body whose only live step is
/// a return. That is what `thread_jumps` read as costing nothing, and a guest
/// with none of them would let the assertion above pass while the pass was
/// broken. Rust writes them wherever a call forwards its arguments to
/// something that answers what it was given.
#[test]
fn the_guest_carries_an_entry_naming_registers_into_a_body_that_returns() {
    let bytes = common::guest_named(ENTRY_GUEST, ENTRY_HOW);
    let mut metrics = Metrics::default();
    let bodies = match shape(&bytes, &ShapeOptions::inert(), &mut metrics) {
        Ok(bodies) => bodies,
        Err(error) => panic!("the guest will not open: {error}"),
    };

    let returning: Vec<u32> = bodies
        .bodies()
        .iter()
        .filter(|body| {
            bodies
                .window(body)
                .iter()
                .filter(|step| step.live)
                .map(|step| step.opcode)
                .eq([Opcode::Ret])
        })
        .map(|body| body.first)
        .collect();
    let reaching = bodies.steps().iter().filter(|step| {
        step.live
            && step.call_arguments() != 0
            && step.target.is_some_and(|at| returning.contains(&at))
    });
    assert!(
        reaching.count() != 0,
        "no entry of this guest names registers and reaches a body that only \
         returns, so the assertion beside this one holds over a guest that \
         never had the shape the pass gets wrong",
    );
}
