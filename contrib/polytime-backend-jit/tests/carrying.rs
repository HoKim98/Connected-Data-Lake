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

/// Neither count moves under the policy that decides nothing.
///
/// The negative canary. Without it the two assertions above hold of a
/// pipeline that would coalesce and fold whatever the caller asked for, and
/// the flags would be decorations on a decision taken elsewhere.
#[test]
fn the_policy_that_decides_nothing_coalesces_and_folds_nothing() {
    let inert = counted(&ShapeOptions::inert());

    assert_eq!(
        (inert.carried_copies_coalesced, inert.branches_folded),
        (0, 0),
        "the policy that decides nothing still rewrote turns, so neither \
         flag is what decides whether the rewrite happens",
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
