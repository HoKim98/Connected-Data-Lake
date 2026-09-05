//! What a turn stops paying when its value stops travelling through two
//! registers.
//!
//! The register file this backend compiles against is memory. A turn that
//! computes its next value into one register and copies it into another at
//! the bottom therefore writes that value twice and reads it twice, and the
//! read at the top of the next turn cannot begin until the write at the
//! bottom of this one has been forwarded to it. Two such waits stand in
//! series where one would do, and on a turn whose body is otherwise a single
//! addition the waits are the whole of the turn's length.
//!
//! So the two passes here are not instruction counting. `coalesce_carried_
//! copies` takes one wait out of the series and `fold_branch_over_jump` takes
//! the second transfer out of what is left, and both are asserted against a
//! real compiled guest rather than against a body written to have the shape.
//!
//! **Both canaries are run.** A counter that is positive under the default
//! policy says the pass fired; the same counter under
//! [`ShapeOptions::inert`] says whether it fired because the policy asked it
//! to or because something else in the pipeline happens to move it. A pass
//! whose count does not separate those two policies has been shown nothing.

use ::polytime_backend_jit::analysis::{Metrics, ShapeOptions, shape};

mod common;

/// Shapes the guest under one policy and answers what the passes counted.
fn counted(options: &ShapeOptions) -> Metrics {
    let bytes = common::guest();
    let mut metrics = Metrics::default();
    match shape(&bytes, options, &mut metrics) {
        Ok(_) => metrics,
        Err(error) => panic!("the guest will not open: {error}"),
    }
}

/// The guest carries turns that hand their value to a second register.
///
/// This is the shape the whole pass exists for, and it is asserted against
/// the guest rather than assumed: a count of zero here would mean the pass
/// runs over every body of a real program and rewrites none of them, which is
/// a pass that costs a walk and buys nothing.
#[test]
fn the_guest_carries_turns_that_pay_for_a_second_register() {
    let ran = counted(&ShapeOptions::default());

    assert!(
        ran.carried_copies_coalesced > 0,
        "no turn of this guest carries its value through a second register, \
         so the pass walks every body and rewrites none: \
         carried_copies_coalesced {}, records {}, steps_in {}",
        ran.carried_copies_coalesced,
        ran.records,
        ran.steps_in,
    );
}

/// The guest carries branches that leap over the jump behind them.
#[test]
fn the_guest_carries_branches_standing_in_front_of_a_jump() {
    let ran = counted(&ShapeOptions::default());

    assert!(
        ran.branches_folded > 0,
        "no branch of this guest leaps over the jump behind it, so the fold \
         walks every step and rewrites none: branches_folded {}, records {}, \
         steps_in {}",
        ran.branches_folded,
        ran.records,
        ran.steps_in,
    );
}

/// The guest computes values into a register only to copy them straight out.
///
/// The shape `coalesce_defined_copies` exists for, asserted against the guest
/// and not against a body written to have it. It is a different claim from
/// the turn above: this one needs no back edge and reaches the bodies that
/// call, which is where an allocating scenario spends its time and where
/// `coalesce_carried_copies` refuses to look at all.
#[test]
fn the_guest_computes_into_a_register_it_copies_straight_out_of() {
    let ran = counted(&ShapeOptions::default());

    assert!(
        ran.defined_copies_coalesced > 0,
        "no step of this guest is followed by a copy of what it wrote, so \
         the pass walks every body and rewrites none: \
         defined_copies_coalesced {}, records {}, steps_in {}",
        ran.defined_copies_coalesced,
        ran.records,
        ran.steps_in,
    );
}

/// The straight copies are not the turns, and neither count is the other.
///
/// Two counts that moved together would say nothing about which pass reached
/// a body. `coalesce_carried_copies` refuses every body holding a step whose
/// write it cannot name, which is every body that calls; this holds the two
/// apart by value rather than by the claim that they differ.
#[test]
fn the_straight_copies_outnumber_the_turns() {
    let ran = counted(&ShapeOptions::default());

    assert!(
        ran.defined_copies_coalesced > ran.carried_copies_coalesced,
        "the pass that reaches the bodies that call rewrote no more than the \
         pass that refuses them: defined_copies_coalesced {}, \
         carried_copies_coalesced {}",
        ran.defined_copies_coalesced,
        ran.carried_copies_coalesced,
    );
}

/// The guest writes registers that nothing afterwards reads.
///
/// The shape `drop_dead_definitions` exists for. A count of zero here does
/// not mean a real program has no dead definition — it means the walk refused
/// to be asked about the registers a real program puts them in. A frontend
/// hands out the low registers as working storage, and those are the same
/// registers a call carries arguments in, so a walk that refuses an argument
/// register everywhere it stands answers zero over a guest whose bodies are
/// full of the shape.
#[test]
fn the_guest_writes_registers_nothing_reads() {
    let ran = counted(&ShapeOptions::default());

    assert!(
        ran.dead_definitions_removed > 0,
        "no step of this guest writes a register nothing reads, so the pass \
         walks every body and drops none: dead_definitions_removed {}, \
         records {}, steps_in {}",
        ran.dead_definitions_removed,
        ran.records,
        ran.steps_in,
    );
}

/// The dead definitions this guest carries are not the guest's own copies.
///
/// What holds the two passes apart. It is a claim about *which* steps each
/// one takes and not about how many: an ordering between the counts held
/// only while one body of one guest carried a run of a quarter-million
/// identical copies, and a canary resting on that says the arena changed the
/// day the body is lowered differently. So what is asserted is that both
/// passes decide something on the same guest and that neither count is the
/// other, which is true of every guest that has both shapes in it.
#[test]
fn the_dead_definitions_are_not_the_straight_copies() {
    let ran = counted(&ShapeOptions::default());

    assert!(
        ran.dead_definitions_removed > 0
            && ran.defined_copies_coalesced > 0
            && ran.dead_definitions_removed != ran.defined_copies_coalesced,
        "the two passes did not both decide something this guest can tell \
         apart: dead_definitions_removed {}, defined_copies_coalesced {}",
        ran.dead_definitions_removed,
        ran.defined_copies_coalesced,
    );
}

/// The policy that decides nothing drops no definition.
///
/// The negative canary for the pass above, kept apart from the three-flag one
/// so a change to either reads as a change to one pass and not to a tuple.
#[test]
fn the_policy_that_decides_nothing_drops_no_definition() {
    let inert = counted(&ShapeOptions::inert());

    assert_eq!(
        inert.dead_definitions_removed, 0,
        "the policy that decides nothing still dropped definitions, so the \
         flag is not what decides whether the drop happens",
    );
}

/// Neither count moves under the policy that decides nothing.
///
/// The negative canary. Without it the two assertions above hold of a
/// pipeline that would coalesce and fold whatever the caller asked for, and
/// the flags would be decorations on a decision taken elsewhere.
#[test]
fn the_policy_that_decides_nothing_coalesces_and_folds_nothing() {
    let inert = counted(&ShapeOptions::inert());

    assert_eq!(
        (
            inert.carried_copies_coalesced,
            inert.defined_copies_coalesced,
            inert.branches_folded,
        ),
        (0, 0, 0),
        "the policy that decides nothing still rewrote turns, so none of the \
         three flags is what decides whether the rewrite happens",
    );
}

/// Every step the two passes drop is one the image is not written with.
///
/// The counters are counts of rewrites and not of savings. A rewrite that
/// left the step standing would count all the same, so what is held against
/// them here is the arena: the copies that were coalesced and the jumps that
/// were folded are steps, and a program shaped by the default policy carries
/// at least that many fewer of them than one shaped by no policy at all.
#[test]
fn what_the_two_passes_count_is_gone_from_the_image() {
    let inert = counted(&ShapeOptions::inert());
    let ran = counted(&ShapeOptions::default());
    let claimed = ran
        .carried_copies_coalesced
        .saturating_add(ran.defined_copies_coalesced)
        .saturating_add(ran.branches_folded);

    assert!(
        inert.steps_out.saturating_sub(ran.steps_out) >= claimed,
        "the two passes claim {claimed} steps and the image is only {} \
         shorter, so a step counted as dropped is still written: \
         inert steps_out {}, shaped steps_out {}",
        inert.steps_out.saturating_sub(ran.steps_out),
        inert.steps_out,
        ran.steps_out,
    );
}

/// The guest computes comparisons that only the branch behind them reads.
///
/// The shape `fuse_branched_comparisons` exists for, asserted against the
/// guest rather than assumed. A count of zero would mean a real program hands
/// every comparison to something other than the branch it stands in front of,
/// which would make the pass a walk that buys nothing.
#[test]
fn the_guest_computes_comparisons_only_a_branch_reads() {
    let ran = counted(&ShapeOptions::default());

    assert!(
        ran.comparisons_branched > 0,
        "no comparison of this guest is read only by the branch behind it, \
         so the pass walks every body and fuses none: comparisons_branched \
         {}, records {}, steps_in {}",
        ran.comparisons_branched,
        ran.records,
        ran.steps_in,
    );
}

/// The fused comparisons are steps the image is not written with.
///
/// The counter is a count of rewrites, and a rewrite that left both rows
/// standing would count all the same. What holds it to the arena is the
/// image: every fusion takes one step out of it, so a program shaped by the
/// default policy is shorter by at least what this pass and the two
/// coalescing passes and the fold together claim.
#[test]
fn what_the_fused_comparisons_claim_is_gone_from_the_image() {
    let inert = counted(&ShapeOptions::inert());
    let ran = counted(&ShapeOptions::default());
    let claimed = ran
        .carried_copies_coalesced
        .saturating_add(ran.defined_copies_coalesced)
        .saturating_add(ran.branches_folded)
        .saturating_add(ran.comparisons_branched);

    assert!(
        inert.steps_out.saturating_sub(ran.steps_out) >= claimed,
        "the passes claim {claimed} steps and the image is only {} shorter, \
         so a step counted as fused is still written: inert steps_out {}, \
         shaped steps_out {}",
        inert.steps_out.saturating_sub(ran.steps_out),
        inert.steps_out,
        ran.steps_out,
    );
}

/// The policy that decides nothing fuses no comparison.
///
/// The negative canary for the pass above, kept apart from the others so a
/// change to either reads as a change to one pass and not to a tuple.
#[test]
fn the_policy_that_decides_nothing_fuses_no_comparison() {
    let inert = counted(&ShapeOptions::inert());

    assert_eq!(
        inert.comparisons_branched, 0,
        "the policy that decides nothing still fused comparisons, so the \
         flag is not what decides whether the fusion happens",
    );
}
