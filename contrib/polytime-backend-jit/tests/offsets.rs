//! What an access carries, and what the walk throws away before it carries it.
//!
//! An access row names an address as a base register and a displacement, and
//! the displacement is a field of the instruction. A guest that puts a
//! constant offset in a register and addresses through it spends an
//! instruction seating the constant, an instruction widening it, and an
//! instruction addressing through it, where the displacement field alone
//! would have spent none.
//!
//! Which of those the walk can close is a question about what
//! [`::polytime_backend_jit::rows::Issue`] carries. `Issue` carries the
//! displacement the row itself spells and nothing about what the base
//! register holds, so a base the walk has already proved constant reaches a
//! machine as a register and the displacement field goes out zero. The walk
//! proves it: it runs a fixed point over a three-valued lattice and answers,
//! at every point of every path, whether each register holds a number, a
//! frame offset, or nothing nameable. Only the frame offset is read again,
//! and only to decide which accesses name one cell; the number is computed
//! and dropped.
//!
//! So this counts the size of that drop against a real compiled guest, and it
//! counts it off the registry rather than off a list of spellings: a row that
//! seats a constant is a row whose schema names one register and carries an
//! immediate, and a row that accesses memory is a row the registry declares an
//! access for. Nothing here writes a guest body down.
//!
//! It asserts the shape rather than the sizes. A count is what this guest
//! happens to be and will move the day a pass changes; what must not change
//! without somebody saying so is that the guest addresses through registers
//! at all, which is the claim the repair is aimed at.

use ::polyasm_format::{
    access::{self, AddressFamily},
    bank,
    executable::{Opcode, OperandLayout},
    immediate,
    register::Register,
};
use ::polytime_backend_jit::analysis::{
    Metrics, ShapeOptions, shape,
    steps::{Bodies, Step},
};

mod common;

/// Opens the guest into the form the walk reads.
fn opened() -> Bodies {
    let bytes = common::guest();
    let mut metrics = Metrics::default();
    match shape(&bytes, &ShapeOptions::default(), &mut metrics) {
        Ok(bodies) => bodies,
        Err(error) => panic!("the guest will not open: {error}"),
    }
}

/// Answers whether one row seats a constant in a register and reads none.
///
/// Off the registry twice over and off no list: the row's bank list names
/// exactly one register, and the row carries an immediate. A row that read a
/// second register would be computing rather than seating, and a row with no
/// immediate has no constant to seat.
fn seats_a_constant(opcode: Opcode) -> bool {
    bank::banks(opcode).named() == 1
        && immediate::immediate(opcode).is_some()
        && access::access(opcode).is_none()
}

/// Answers the displacement one access row spells, in the field its family
/// puts it in.
///
/// A guarded access carries its displacement in the unsigned word and the
/// other three families in the signed immediate, which is the registry's own
/// answer and is asked here rather than remembered.
fn displacement(step: &Step) -> i64 {
    match access::access(step.opcode).map(|shape| shape.family) {
        Some(AddressFamily::Guarded) => i64::from(step.aux),
        Some(
            AddressFamily::Offset
            | AddressFamily::Zero
            | AddressFamily::Indexed,
        )
        | None => step.immediate,
    }
}

/// Answers whether one row widens a register into itself.
///
/// Two register slots and the same register in both, which is the shape a
/// zero extension takes when a frontend seats a thirty-two-bit constant and
/// needs it whole before it can address through it.
fn widens_into_itself(step: &Step) -> bool {
    matches!(step.opcode.operand_layout(), OperandLayout::TwoRegisters)
        && step.regs.first() == step.regs.get(1)
}

/// What one sweep over the guest counted.
#[derive(Default)]
struct Counted {
    accesses: usize,
    at_zero_displacement: usize,
    through_a_seated_constant: usize,
    self_widening_moves: usize,
    base_written_by_the_step_before: usize,
}

/// Counts, over every body, what the accesses address through.
///
/// A base is called seated where the most recent live step of the body that
/// wrote that register seated a constant into it and nothing wrote it since.
/// That is narrower than the lattice the walk runs — it follows no branch and
/// crosses no join — so every count here is a floor on what the walk already
/// knows and drops.
///
/// The bitmap is one bit per register the specification names, which is
/// [`Register::WIDTH`]. It was `usize::BITS`, which is a property of this
/// host's pointer and not of the guest's register file: on a thirty-two-bit
/// host that array is exactly the file's width by coincidence, and the
/// coincidence is the whole of what kept the indexing in range.
fn counted(bodies: &Bodies) -> Counted {
    let mut answer = Counted::default();
    for body in bodies.bodies() {
        let mut seated = [false; Register::WIDTH];
        let mut before: Option<&Step> = None;
        for step in bodies.window(body) {
            if !step.live {
                continue;
            }
            if widens_into_itself(step) {
                answer.self_widening_moves += 1;
            }
            if access::access(step.opcode).is_some() {
                answer.accesses += 1;
                if displacement(step) == 0 {
                    answer.at_zero_displacement += 1;
                }
                let base = step.regs.get(1).copied().flatten();
                if base
                    .map(|base| usize::from(base.number()))
                    .and_then(|base| seated.get(base))
                    .copied()
                    .unwrap_or(false)
                {
                    answer.through_a_seated_constant += 1;
                }
                if before.is_some_and(|previous| {
                    bank::banks(previous.opcode).named() > 1
                        && access::access(previous.opcode).is_none()
                        && previous.regs.first().copied().flatten() == base
                }) {
                    answer.base_written_by_the_step_before += 1;
                }
                before = Some(step);
                continue;
            }
            if let Some(written) = step
                .regs
                .first()
                .copied()
                .flatten()
                .map(|first| usize::from(first.number()))
                && bank::banks(step.opcode).named() != 0
                && let Some(slot) = seated.get_mut(written)
            {
                *slot = seats_a_constant(step.opcode)
                    || (widens_into_itself(step) && *slot);
            }
            before = Some(step);
        }
    }
    answer
}

/// The guest addresses memory through registers, and the displacement field
/// it could have spelled goes out empty.
///
/// The claim the repair is aimed at, stated as the two facts that make it a
/// repair rather than a preference: accesses exist, and the field that would
/// have carried their offset is not carrying it. If either stops holding, the
/// repair is finished or was never needed, and either way somebody should
/// read this line before the next one is written.
#[test]
fn the_guest_addresses_through_registers_rather_than_displacements() {
    let bodies = opened();
    let counted = self::counted(&bodies);

    assert!(
        counted.accesses > 0,
        "the guest reaches memory nowhere, so nothing here is measuring the \
         thing it was written to measure: guest_accesses {}, \
         accesses_at_zero_displacement {}, \
         accesses_through_a_seated_constant {}, self_widening_moves {}, \
         accesses_whose_base_the_step_before_wrote {}",
        counted.accesses,
        counted.at_zero_displacement,
        counted.through_a_seated_constant,
        counted.self_widening_moves,
        counted.base_written_by_the_step_before
    );
    assert!(
        counted.at_zero_displacement > 0,
        "every access already spells a displacement, so the field this was \
         written about is carrying its offsets and the repair is done: \
         guest_accesses {}, accesses_at_zero_displacement {}, \
         accesses_through_a_seated_constant {}, self_widening_moves {}, \
         accesses_whose_base_the_step_before_wrote {}",
        counted.accesses,
        counted.at_zero_displacement,
        counted.through_a_seated_constant,
        counted.self_widening_moves,
        counted.base_written_by_the_step_before
    );
}

/// An issue carries the row's own displacement and nothing about its base.
///
/// The structural half of the claim above, asserted where a change would have
/// to pass: an [`::polytime_backend_jit::rows::Issue`] has one signed
/// immediate and one unsigned word, and both are what the row spelled. There
/// is no field a folded offset could arrive in, so the walk cannot hand one
/// down however much it knows, and the day one is added this is the test that
/// stops naming a thing that is no longer true.
#[test]
fn an_issue_carries_no_folded_offset() {
    let issue = ::polytime_backend_jit::rows::Issue {
        opcode: Opcode::Nop,
        registers: [None; 6],
        immediate: 0,
        aux: 0,
        target_index: 0,
        target_offset: 0,
        step: 0,
        wide: None,
        site: 0,
        target: None,
        record: None,
        address: 0,
    };

    assert_eq!(
        issue.immediate, 0,
        "the signed immediate is the row's own and carries no base"
    );
    assert_eq!(
        issue.aux, 0,
        "the unsigned word is the row's own and carries no base"
    );
}
