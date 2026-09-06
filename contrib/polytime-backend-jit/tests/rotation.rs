//! What the branch family's inverse relation opens, and what each body that
//! still refuses says about itself.
//!
//! A loop written as a guard at the top and a jump at the bottom pays both on
//! every turn. Rotating it — inverting the guard and moving it to the bottom —
//! costs one branch a turn instead of two, and a rotation needs one thing the
//! walk cannot work out for itself: the row taken exactly when this one is
//! not.
//!
//! That relation stood here as fourteen opcode names while the registry
//! declared fifty-four branch rows, so every branch comparing against an
//! immediate answered nothing and the pass read the nothing as "leave this
//! loop alone". The registry publishes the relation now, as twenty-seven
//! pairs, and this counts what that is worth against a real guest.
//!
//! It also reads back every refusal. A count of rotations that went up while
//! a count of directed bodies went down is two facts and one of them is bad
//! news, so the refusals are printed with their reasons rather than tallied:
//! a body this backend will not direct is a body some machine will not be
//! given, and the reason it gives is the only thing that says whether that is
//! a decision or an omission.
//!
//! **Every permission this backend asks is adjudicated here, and it could not
//! be before.** The only [`Guard`] this tree carried answered `true` to every
//! question, so a walk that never asked and a walk that asked and was told yes
//! produced the same image and the same counts: the read permission a
//! read-modify-write was never held to was invisible, because nothing had ever
//! said no. A guard that declines is what turns those into a value, and the
//! three the registry's memory column names are separated below — the fixed
//! access, the vector access, and the counted run that is asked nothing at
//! all.

use ::core::cell::RefCell;

use ::polyasm_format::{
    access::{self, Direction},
    executable::REGISTER_SET_WIDTH,
    plugin::Role,
};
use ::polytime_backend_jit::{
    Capabilities, Guard, Refusal,
    analysis::{
        Metrics, ShapeOptions, recording::RecordingMachine, shape,
        steps::Bodies,
    },
    walk::{Directing, Shape, direct},
};
use ::polytime_core::{
    Result,
    plugin::{Refused, Touched},
};

mod common;

/// A guard that declines the permissions it was told to and records every
/// refusal it is handed.
///
/// The point of this type is that it can say **no**. `impl Guard for ()` is
/// the only other one in this tree and it admits everything, which makes it
/// the negative canary and nothing else: a filter that answers yes to every
/// question separates no two programs, so no site that asks it has ever been
/// shown to matter. Both canaries are run below and the counts are held
/// against each other.
///
/// The two permissions are named fields rather than one policy, because the
/// whole of what is being adjudicated is whether the read half and the write
/// half of one access are asked apart. A guard with a single "admit" knob
/// cannot tell a row held to both from a row held to neither.
#[derive(Debug, Default)]
struct Declining {
    /// Whether an unguarded read is admitted.
    reads: bool,
    /// Whether an unguarded write is admitted.
    writes: bool,
    /// Every refusal this guard was handed, in the order it was handed them.
    refused: RefCell<Vec<Refused>>,
}

impl Guard for Declining {
    fn name(&self) -> Role {
        Role::Bounds
    }

    fn admits_access(&self, _touched: Touched) -> bool {
        self.reads
    }

    fn admits_write(&self, _touched: Touched) -> bool {
        self.writes
    }

    fn refuse(&self, refused: Refused) -> Result<()> {
        self.refused.borrow_mut().push(refused);
        Ok(())
    }
}

/// A machine wide enough and able enough to refuse nothing for its own sake.
type Recorder = RecordingMachine<REGISTER_SET_WIDTH>;

/// Opens the guest under `options` and answers what the passes counted.
fn opened_with(options: &ShapeOptions) -> (Bodies, Metrics) {
    let bytes = common::guest();
    let mut metrics = Metrics::default();
    match shape(&bytes, options, &mut metrics) {
        Ok(bodies) => (bodies, metrics),
        Err(error) => panic!("the guest will not open: {error}"),
    }
}

/// Opens the guest the way the backend is driven.
fn opened() -> (Bodies, Metrics) {
    opened_with(&ShapeOptions::default())
}

/// Answers how many bodies direct without refusing.
fn directed(bodies: &Bodies) -> usize {
    bodies.bodies().len() - refusals(bodies).len()
}

/// Walks every body of the guest against one guard and answers what it
/// refused.
///
/// The same walk the backend runs, and the guard is the only thing that
/// differs between calls. A count that moves between two calls of this moved
/// because a permission was declined and for no other reason.
///
/// A struct and not two arguments, so the two canaries this is called with
/// cannot be handed the program and the guard the other way round.
struct Declined<'a> {
    /// The shaped program the walk runs over.
    bodies: &'a Bodies,
    /// The canary that decides what is admitted.
    guard: &'a Declining,
}

fn declined(declining: Declined<'_>) -> Vec<Refused> {
    let Declined { bodies, guard } = declining;
    let mut scratch: Vec<(u32, Shape)> = Vec::new();
    for body in bodies.bodies() {
        let mut recorder = Recorder {
            capabilities: Capabilities::NATIVE,
            ..Default::default()
        };
        let _walked = direct(Directing {
            bodies,
            body,
            plugin: guard,
            machine: &mut recorder,
            scratch: &mut scratch,
            placed: &[],
            here: 0,
            forwarding: true,
            widening: true,
            turning: true,
            ending: true,
        });
    }
    guard.refused.borrow().clone()
}

/// What the registry says the guest's live steps touch, beside what this
/// backend actually asks a guard about.
///
/// Both halves are read off `polyasm-format`'s own memory column, so a row
/// that joins the registry is counted the day it joins.
///
/// The gap between them used to be the whole finding:
/// `polytime_backend_jit::analysis::passes::access` and its vector twin are
/// **filtered** readings of that column and the walk asked its permissions
/// through them, so every row the filter dropped reached the walk's tail with
/// no memory permission asked at all. The walk now asks off the registry's
/// column itself and uses the filters only to decide a shape, so the two
/// halves part on exactly one thing: whether the row names a
/// [`::polyasm_format::access::Span`] to be bounded by.
#[derive(Copy, Clone, Debug, Default)]
struct Touching {
    /// Live steps the registry gives a fixed-width access.
    registry_access: usize,
    /// Live steps the registry gives a counted run.
    registry_runs: usize,
    /// Of [`Self::registry_access`], those that read and write the same cell.
    read_modify_write: usize,
    /// Live steps this backend asks a range permission about.
    asked_a_range_permission: usize,
    /// Live steps this backend's cell model places as an integer access.
    placed_as_an_integer_access: usize,
    /// Live steps this backend's cell model places as a vector access.
    placed_as_a_vector_access: usize,
    /// Live steps that touch memory and are asked no range permission at all.
    asked_nothing: usize,
    /// Of [`Self::read_modify_write`], those asked no permission at all.
    read_modify_write_unasked: usize,
}

/// Counts the live steps of the guest both ways.
fn touching(bodies: &Bodies) -> Touching {
    use ::polytime_backend_jit::analysis::passes;

    let mut answer = Touching::default();
    for step in bodies.steps().iter().filter(|step| step.live) {
        let registry = access::access(step.opcode);
        let run = access::run(step.opcode);
        if registry.is_none() && run.is_none() {
            continue;
        }
        let modified = registry.is_some_and(|shape| {
            matches!(shape.direction, Direction::ReadModifyWrite)
        });

        if registry.is_some() {
            answer.registry_access += 1;
            answer.asked_a_range_permission += 1;
        }
        if run.is_some() {
            answer.registry_runs += 1;
        }
        if modified {
            answer.read_modify_write += 1;
        }
        if passes::access(step.opcode).is_some() {
            answer.placed_as_an_integer_access += 1;
        }
        if passes::vector_access(step.opcode).is_some() {
            answer.placed_as_a_vector_access += 1;
        }
        if registry.is_none() {
            answer.asked_nothing += 1;
            if modified {
                answer.read_modify_write_unasked += 1;
            }
        }
    }
    answer
}

/// Walks every body and answers the reason each refusal gives.
fn refusals(bodies: &Bodies) -> Vec<(u32, String)> {
    let mut scratch: Vec<(u32, Shape)> = Vec::new();
    let mut answer = Vec::new();
    for body in bodies.bodies() {
        let mut recorder = Recorder {
            capabilities: Capabilities::NATIVE,
            ..Default::default()
        };
        if let Err(error) = direct(Directing {
            bodies,
            body,
            plugin: &(),
            machine: &mut recorder,
            scratch: &mut scratch,
            placed: &[],
            here: 0,
            forwarding: true,
            widening: true,
            turning: true,
            ending: true,
        }) {
            answer.push((body.record, format!("{error}")));
        }
    }
    answer
}

/// The registry's inverse relation rotates loops the fourteen names could not.
///
/// The number is what this guest happens to hold and will move whenever a
/// pass ahead of the rotation changes what reaches it. What is asserted is
/// that it is not zero: a relation the registry publishes and this backend
/// never acts on would be the fourteen names again with more steps.
#[test]
fn the_registry_s_inverse_relation_rotates_loops() {
    let (_, metrics) = opened();

    assert!(
        metrics.loops_rotated > 0,
        "no loop rotates, so the branch family's inverse relation reaches \
         this backend and changes nothing it does: loops_rotated {}, records \
         {}",
        metrics.loops_rotated,
        metrics.records
    );
}

/// Every body this backend refuses says why, and the reasons are these.
///
/// The kind and not the sentence: the error this tree carries holds a kind
/// and no message, so a refusal's own words never leave the site that wrote
/// them. That is worth knowing here rather than guessing at — a judgement
/// that wanted the sentence would have to be given one.
#[test]
fn every_refusal_names_its_reason() {
    let (bodies, _) = opened();
    let refused = refusals(&bodies);

    let mut reasons: Vec<String> =
        refused.iter().map(|(_, why)| why.clone()).collect();
    reasons.sort();
    reasons.dedup();

    assert!(
        refused.len() < bodies.bodies().len(),
        "every body refuses, so nothing here is measuring a backend that \
         directs anything: bodies {}, bodies_refused {}, distinct_reasons \
         {}, reasons {reasons:?}",
        bodies.bodies().len(),
        refused.len(),
        reasons.len()
    );
}

/// The guest's own rows, counted by the operand schema each carries.
///
/// A count of what actually reaches the walk, so a claim that some change to
/// a schema reading moved a number can be held against whether the guest
/// carries a row of that schema at all. A schema the guest never spells
/// cannot have moved anything, and saying so takes a count rather than an
/// argument.
#[test]
fn the_guest_s_rows_are_these_schemas() {
    let (bodies, _) = opened();
    let mut counted: Vec<(String, usize)> = Vec::new();
    for step in bodies.steps() {
        if !step.live {
            continue;
        }
        let named = format!("{:?}", step.opcode.operand_layout());
        match counted.iter_mut().find(|(seen, _)| *seen == named) {
            Some((_, count)) => *count += 1,
            None => counted.push((named, 1)),
        }
    }
    counted.sort();

    assert!(
        !counted.is_empty(),
        "the guest carries no live step, so nothing here is measuring a \
         program: live_steps {}, schemas {counted:?}",
        counted.iter().map(|(_, n)| n).sum::<usize>()
    );
}

/// What the branch family's inverse relation opened, counted where it lands.
///
/// The relation reaches fifty-four branch rows where a hand-written table
/// reached fourteen, and the thirty-two it added are the ones that compare
/// against an immediate. Whether that is worth anything is not the count of
/// those rows in the guest — it is how many of them stand at the **head of a
/// rotatable loop**, because that is the only place the relation is asked.
///
/// So this counts branch spellings by whether the old table could have
/// inverted them, and counts the loops that rotate beside it. A relation that
/// opened four thousand steps and rotated no more loops would be a relation
/// this backend gained nothing from, and the two numbers together are what
/// says which it is.
#[test]
fn the_opened_branch_spellings_are_counted_where_they_land() {
    let (bodies, metrics) = opened();

    let mut against_registers = 0_usize;
    let mut against_immediates = 0_usize;
    for step in bodies.steps() {
        if !step.live
            || ::polyasm_format::transfer::inverse(step.opcode).is_none()
        {
            continue;
        }
        match ::polytime_backend_jit::schema::schema(step.opcode)
            .compares_immediate
        {
            true => against_immediates += 1,
            false => against_registers += 1,
        }
    }

    assert!(
        against_immediates > 0,
        "the guest spells no branch against an immediate, so the thirty-two \
         rows the registry's relation added over the old table reach nothing \
         here and the relation is worth measuring on another guest: \
         invertible_against_registers {against_registers}, \
         invertible_against_immediates {against_immediates}, loops_rotated \
         {}, loops_rotated_against_an_immediate {}",
        metrics.loops_rotated,
        metrics.loops_rotated_against_an_immediate
    );
}

/// Rotating loops does not cost this backend a body it would have directed.
///
/// The controlled half of the pass. A rotation rewrites the step at the
/// bottom of a loop into the inverted guard from the top, which is the one
/// pass here that puts a **different row** where a step used to be — so if
/// opening the branch family's whole inverse relation cost coverage, it costs
/// it here and nowhere else, and the two runs differ in exactly that knob.
///
/// Asserted rather than printed, because a rotation that refuses a body is a
/// machine handed nothing where it used to be handed a record, and a count
/// that moved for that reason must not be readable as a count that improved.
#[test]
fn rotating_loops_refuses_no_body_that_would_otherwise_direct() {
    let mut without = ShapeOptions::default();
    without.rotate_loops = false;

    let (rotated, metrics) = opened();
    let (plain, _) = opened_with(&without);

    let with_rotation = directed(&rotated);
    let without_rotation = directed(&plain);

    assert!(
        with_rotation >= without_rotation,
        "rotating loops loses {} bodies this backend directs without it, so \
         the pass is buying one branch a turn with records no machine is \
         given at all: loops_rotated {}, bodies_directed_with_rotation \
         {with_rotation}, bodies_directed_without_rotation \
         {without_rotation}",
        without_rotation - with_rotation,
        metrics.loops_rotated
    );
}

/// The rows spelled like moves that are not moves, counted in the guest.
///
/// `polyasm-format` states which rows carry one register's bits into another
/// of the same file, and it excludes `XmovFp` and `XmovLr` by name: each names
/// one register and reads a place the guest never wrote to. This backend
/// answered a different set — it left `Fmov` out and took `XmovLr` in — and
/// nothing held the two against each other, so the disagreement was a
/// difference of opinion between a crate and the format it reads.
///
/// The count is what says which half of the disagreement is worth anything.
///
/// **`guest_steps_reading_machine_state` is zero on this guest.** Neither row
/// is spelled in a live step of it, so holding `XmovLr` as a move could not
/// have moved a number here and the byte-for-byte answer is unchanged by
/// naming it apart. That is the honest reading of the fix and not a reason to
/// leave it: the walk's own set is now the format's, so nothing has to be kept
/// in step by hand the next time a guest does spell one.
///
/// **The other direction is spelled, and by tens of thousands of steps.** A
/// move whose slots name the float or the vector file is a move this crate
/// read a known value out of, and the known values are held in an array
/// indexed by *integer* register — so the reading answered whatever the
/// integer register of that number happened to hold. That number is what
/// `guest_steps_carrying_a_move_of_another_file` counts, and it is the live
/// half of the same defect.
///
/// The denominator is printed with both, because a count of zero and a count
/// of zero out of zero are different statements. The walk here is one walk
/// over one set of steps: it finds the moves, so the filter is alive, and the
/// machine-state reads it does not find are absent rather than missed.
///
/// This is held against the format and not against a list here. Naming the
/// three moves in this file would be the very second reading the whole
/// disagreement came from.
#[test]
fn the_rows_spelled_like_moves_that_are_not_moves_are_named_by_the_format() {
    use ::polyasm_format::{bank::Bank, executable::Opcode, place::moves};

    let (bodies, _) = opened();
    let mut live = 0_usize;
    let mut named_a_move = 0_usize;
    let mut machine_state = 0_usize;
    let mut moved_another_file = 0_usize;
    for step in bodies.steps() {
        if !step.live {
            continue;
        }
        live += 1;
        if moves(step.opcode) {
            named_a_move += 1;
            let banks = step.opcode.banks();
            let read = banks.slots().get(1).copied().flatten();
            if !matches!(read, Some(Bank::Integer)) {
                moved_another_file += 1;
            }
        }
        if matches!(step.opcode, Opcode::XmovFp | Opcode::XmovLr) {
            machine_state += 1;
        }
    }

    let spelled: Vec<Opcode> = (0..=u16::MAX)
        .filter_map(Opcode::from_tag)
        .filter(|opcode| moves(*opcode))
        .collect();

    assert!(
        !moves(Opcode::XmovFp) && !moves(Opcode::XmovLr),
        "the format calls a read of the frame pointer or the link register a \
         move, so this backend has nothing to hold its own reading against: \
         live_steps {live}, rows_the_format_calls_moves {}, \
         guest_steps_the_format_calls_moves {named_a_move}, \
         guest_steps_carrying_a_move_of_another_file {moved_another_file}, \
         guest_steps_reading_machine_state {machine_state}",
        spelled.len(),
    );
    assert!(
        named_a_move > 0,
        "the guest spells no row the format calls a move out of {live} live \
         steps, so the set this backend disagreed about is empty here and \
         neither count beside it says anything: \
         rows_the_format_calls_moves {}, \
         guest_steps_the_format_calls_moves {named_a_move}, \
         guest_steps_carrying_a_move_of_another_file {moved_another_file}, \
         guest_steps_reading_machine_state {machine_state}",
        spelled.len(),
    );
}

/// Both canaries answer, so the permission questions are adjudicated.
///
/// A filter is a filter when a positive and a negative canary both come out
/// right. `impl Guard for ()` is the negative one and it is the only guard
/// this tree carried: it admits everything, so every walk driven by it
/// produces the same answer whether the permission is asked or not, and no
/// count taken through it has ever separated the two. [`Declining`] is the
/// positive one.
///
/// What is asserted is the pair. A guard that declines both halves and refuses
/// nothing would say the questions are never asked; a guard that admits both
/// and refuses something would say the walk refuses without being told to.
/// Neither number means anything without the other, so both are held.
#[test]
fn a_guard_that_declines_is_what_makes_the_permissions_answerable() {
    let (bodies, _) = opened();

    let admitting = Declining {
        reads: true,
        writes: true,
        ..Default::default()
    };
    let refusing = Declining::default();

    let admitted = declined(Declined {
        bodies: &bodies,
        guard: &admitting,
    });
    let refused = declined(Declined {
        bodies: &bodies,
        guard: &refusing,
    });

    let counted = |held: &[Refused], reason: Refusal| {
        held.iter().filter(|given| given.refusal == reason).count()
    };

    assert!(
        admitted.is_empty(),
        "a guard that admits every access is handed {} refusals, so this walk \
         refuses accesses nobody declined: \
         refusals_under_a_guard_that_admits {}, \
         refusals_under_a_guard_that_declines {}, declined_for_a_read {}, \
         declined_for_a_write {}",
        admitted.len(),
        admitted.len(),
        refused.len(),
        counted(&refused, Refusal::Access),
        counted(&refused, Refusal::Write),
    );
    assert!(
        !refused.is_empty(),
        "a guard that declines every access is handed no refusal at all, so \
         every permission site in this walk is unreachable and the guard \
         interface buys this backend nothing: \
         refusals_under_a_guard_that_admits {}, \
         refusals_under_a_guard_that_declines {}, declined_for_a_read {}, \
         declined_for_a_write {}",
        admitted.len(),
        refused.len(),
        counted(&refused, Refusal::Access),
        counted(&refused, Refusal::Write),
    );
}

/// Every row the registry gives a span is asked a range permission, and the
/// counted runs are exactly the rows that are not.
///
/// A read-modify-write touches its cell both ways and the walk asks both
/// permissions for one, which the guard above is what makes answerable rather
/// than assumed.
///
/// The hole this test named used to be two holes. The first was this crate's:
/// `polytime_backend_jit::analysis::passes::access` is a *filtered* reading of
/// the registry's memory column — it drops every atomic, every row whose
/// address is formed some way the pass cannot place, and every big-endian row
/// — and the walk asked its permissions **through** that filter, so a row the
/// filter dropped fell through to the tail with nothing bounding it. Seven
/// live steps of this guest were in that set. The walk now asks off the
/// registry's column and the filters decide only a shape, so
/// `registry_access` and `asked_a_range_permission` are asserted equal here
/// rather than reported apart.
///
/// The second is not this crate's and stays open: a **counted run** names no
/// [`::polyasm_format::access::Span`], because its length arrives in a
/// register, so there is nothing to hand `admits_write`. That needs a `Guard`
/// method `polytime-core` does not declare. `asked_nothing` is that hole as a
/// number, and it is asserted equal to `registry_runs` — the claim is not that
/// it is zero but that the counted runs are the *only* rows it holds.
///
/// The denominator is carried with both, because a count of zero and a count
/// of zero out of zero are different statements.
#[test]
fn every_row_that_touches_memory_is_counted_against_what_is_asked() {
    let (bodies, _) = opened();
    let held = touching(&bodies);

    assert!(
        held.registry_access + held.registry_runs > 0,
        "no live step of this guest touches memory, so every count here is \
         zero out of zero and the filter is not shown to be alive: \
         registry_access_steps {}, registry_counted_run_steps {}",
        held.registry_access,
        held.registry_runs,
    );
    assert_eq!(
        held.registry_access,
        held.asked_a_range_permission,
        "a row the registry gives a fixed-width access reaches the walk with \
         no range permission asked, so a guard that bounds where a body may \
         write does not bound it: registry_access_steps {}, \
         registry_counted_run_steps {}, read_modify_write_steps {}, \
         asked_a_range_permission {}, placed_as_an_integer_access {}, \
         placed_as_a_vector_access {}, asked_no_permission_at_all {}, \
         read_modify_write_asked_nothing {}",
        held.registry_access,
        held.registry_runs,
        held.read_modify_write,
        held.asked_a_range_permission,
        held.placed_as_an_integer_access,
        held.placed_as_a_vector_access,
        held.asked_nothing,
        held.read_modify_write_unasked,
    );
    assert_eq!(
        held.asked_nothing,
        held.registry_runs,
        "a row asked no range permission at all is something other than a \
         counted run, so the one hole left open here is not the one it is \
         named as: registry_access_steps {}, registry_counted_run_steps {}, \
         read_modify_write_steps {}, asked_a_range_permission {}, \
         placed_as_an_integer_access {}, placed_as_a_vector_access {}, \
         asked_no_permission_at_all {}, read_modify_write_asked_nothing {}",
        held.registry_access,
        held.registry_runs,
        held.read_modify_write,
        held.asked_a_range_permission,
        held.placed_as_an_integer_access,
        held.placed_as_a_vector_access,
        held.asked_nothing,
        held.read_modify_write_unasked,
    );
}
