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

use ::polyasm_format::executable::REGISTER_SET_WIDTH;
use ::polytime_backend_jit::{
    Capabilities,
    analysis::{
        Metrics, ShapeOptions, recording::RecordingMachine, shape,
        steps::Bodies,
    },
    walk::{Shape, direct},
};

mod common;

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

/// Walks every body and answers the reason each refusal gives.
fn refusals(bodies: &Bodies) -> Vec<(u32, String)> {
    let mut scratch: Vec<(u32, Shape)> = Vec::new();
    let mut answer = Vec::new();
    for body in bodies.bodies() {
        let mut recorder = Recorder {
            capabilities: Capabilities::NATIVE,
            ..Default::default()
        };
        if let Err(error) =
            direct(bodies, body, &(), &mut recorder, &mut scratch, &[], 0)
        {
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

    println!("loops_rotated\t{}", metrics.loops_rotated);
    println!("records\t{}", metrics.records);

    assert!(
        metrics.loops_rotated > 0,
        "no loop rotates, so the branch family's inverse relation reaches \
         this backend and changes nothing it does"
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

    println!("bodies\t{}", bodies.bodies().len());
    println!("bodies_refused\t{}", refused.len());
    println!("distinct_reasons\t{}", reasons.len());
    for reason in &reasons {
        println!("reason\t{reason}");
    }

    assert!(
        refused.len() < bodies.bodies().len(),
        "every body refuses, so nothing here is measuring a backend that \
         directs anything"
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

    println!(
        "live_steps\t{}",
        counted.iter().map(|(_, n)| n).sum::<usize>()
    );
    for (schema, count) in &counted {
        println!("schema\t{schema}\t{count}");
    }

    assert!(
        !counted.is_empty(),
        "the guest carries no live step, so nothing here is measuring a \
         program"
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

    println!("invertible_against_registers\t{against_registers}");
    println!("invertible_against_immediates\t{against_immediates}");
    println!("loops_rotated\t{}", metrics.loops_rotated);
    println!(
        "loops_rotated_against_an_immediate\t{}",
        metrics.loops_rotated_against_an_immediate
    );

    assert!(
        against_immediates > 0,
        "the guest spells no branch against an immediate, so the thirty-two \
         rows the registry's relation added over the old table reach nothing \
         here and the relation is worth measuring on another guest"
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

    println!("loops_rotated\t{}", metrics.loops_rotated);
    println!("bodies_directed_with_rotation\t{with_rotation}");
    println!("bodies_directed_without_rotation\t{without_rotation}");

    assert!(
        with_rotation >= without_rotation,
        "rotating loops loses {} bodies this backend directs without it, so \
         the pass is buying one branch a turn with records no machine is \
         given at all",
        without_rotation - with_rotation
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

    println!("live_steps\t{live}");
    println!("rows_the_format_calls_moves\t{}", spelled.len());
    println!("guest_steps_the_format_calls_moves\t{named_a_move}");
    println!("guest_steps_carrying_a_move_of_another_file\t{moved_another_file}");
    println!("guest_steps_reading_machine_state\t{machine_state}");

    assert!(
        !moves(Opcode::XmovFp) && !moves(Opcode::XmovLr),
        "the format calls a read of the frame pointer or the link register a \
         move, so this backend has nothing to hold its own reading against",
    );
    assert!(
        named_a_move > 0,
        "the guest spells no row the format calls a move out of {live} live \
         steps, so the set this backend disagreed about is empty here and \
         neither count below says anything",
    );
}
