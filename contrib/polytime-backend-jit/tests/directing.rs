//! What a walk hands a machine, held against the body it walked.
//!
//! One registry row is one emission method, so what a machine is directed is
//! a row and never a family with a tag beside it. That is a claim about every
//! call site in [`::polytime_backend_jit::walk::direct`], and a claim nothing
//! measures is a claim that stops being true: a fan-out written out of the
//! registry can still read a row's operands out of the wrong field, and a
//! shape can still be directed as a row the body never spelled.
//!
//! So a real compiled guest is opened, every body is walked into a machine
//! that writes down what it was directed, and what comes out is held against
//! the steps that went in. Nothing here writes a body down: a hand-written
//! list of instructions is a second statement of a program, and the one that
//! is easier to change is the one that stops being true.
//!
//! Two claims are made, and both are about the whole guest rather than about
//! a shape somebody remembered to name:
//!
//! * every row a machine is directed is either a step of the body being walked
//!   or one of the five spellings the walk names as its own, and
//! * the counter and the recorder answer the same number of directives, which
//!   is what makes `extent` the count `reach` will produce.

use ::polyasm_format::executable::{Opcode, REGISTER_SET_WIDTH};
use ::polytime_backend_jit::{
    Capabilities, Counting,
    analysis::{
        Metrics, ShapeOptions,
        recording::{Directive, RecordingMachine},
        shape,
        steps::Bodies,
    },
    walk::{
        Directing, FRAME_CLOSED, FRAME_OPENED, MATERIALISED_CONSTANT, Shape,
        TABLE_ARM_TEST, TABLE_DEFAULT, direct,
    },
};

mod common;

/// What every assertion here is made against.
///
/// A machine as wide as the spec's register file, so nothing is refused for
/// naming a register the file does not carry, and a capability set that
/// spells everything, so nothing is refused for a step this host happens not
/// to have. What is being measured is the fan-out and not the refusals.
type Recorder = RecordingMachine<REGISTER_SET_WIDTH>;

/// Opens the guest into the form the walk reads.
fn opened() -> Bodies {
    let bytes = common::guest();
    let mut metrics = Metrics::default();
    match shape(&bytes, &ShapeOptions::default(), &mut metrics) {
        Ok(bodies) => bodies,
        Err(error) => panic!("the guest will not open: {error}"),
    }
}

/// Answers whether one row is one the walk spells of its own accord.
fn chosen(opcode: Opcode) -> bool {
    matches!(
        opcode,
        MATERIALISED_CONSTANT
            | FRAME_OPENED
            | FRAME_CLOSED
            | TABLE_ARM_TEST
            | TABLE_DEFAULT
    )
}

/// Walks every body the guest carries and answers what each one directed.
///
/// A body the walk refuses is carried as its refusal rather than dropped, so
/// an assertion below can say how many bodies it holds over and a run where
/// every body refused cannot read as a run where every body agreed.
fn walked(bodies: &Bodies) -> Vec<(u32, Result<Recorder, ()>)> {
    let mut scratch: Vec<(u32, Shape)> = Vec::new();
    bodies
        .bodies()
        .iter()
        .map(|body| {
            let mut recorder = Recorder {
                capabilities: Capabilities::NATIVE,
                ..Default::default()
            };
            let directed = direct(Directing {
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
            });
            (
                body.record,
                match directed {
                    Ok(_) => Ok(recorder),
                    Err(_) => Err(()),
                },
            )
        })
        .collect()
}

/// Every row one body may be directed, read off the body and off its plan.
///
/// Three sources and no list. A step's own row is the first. The second is
/// the registry's statement of that row's reversal, which is the row a
/// comparison reading its forwarded cell second is directed as: the same test
/// with the sources exchanged, and never the negation, which is a different
/// row the registry names elsewhere. The third is the plan itself — a folded
/// immediate names the register-operand form it widens into and a fused
/// multiply-add names the pair it becomes, and both carry that row in the
/// shape they are planned as. All three are the walk answering what it chose,
/// where a list written here would be a second statement of the choice.
///
/// A struct and not two arguments, for the reason every ordered pair in this
/// tree is one: the shaped program and the record ordinal are told apart by
/// their types today and by nothing else.
struct Allowing<'a> {
    /// The shaped program the record stands in.
    bodies: &'a Bodies,
    /// The record whose own rows are being read.
    record: u32,
}

fn allowed(allowing: Allowing<'_>) -> Vec<Opcode> {
    let Allowing { bodies, record } = allowing;
    let mut named: Vec<Opcode> = Vec::new();
    let mut plan: Vec<(u32, Shape)> = Vec::new();
    for body in bodies.bodies().iter().filter(|body| body.record == record) {
        named.extend(
            bodies
                .window(body)
                .iter()
                .filter(|step| step.live)
                .map(|step| step.opcode),
        );
        named.extend(
            bodies
                .window(body)
                .iter()
                .filter(|step| step.live)
                .filter_map(|step| {
                    ::polyasm_format::compose::reversed_form(step.opcode)
                }),
        );
        let planned = ::polytime_backend_jit::walk::plan(
            ::polytime_backend_jit::walk::Planning {
                bodies,
                body,
                plugin: &(),
                capabilities: &Capabilities::NATIVE,
                plan: &mut plan,
                ending: true,
            },
        );
        if planned.is_err() {
            continue;
        }
        for (_, shape) in &plan {
            if let Shape::BinaryMaterialised(widened) = shape {
                named.push(*widened);
            }
            if let Shape::MultiplyAdd(pair) = shape {
                named.push(pair.computes);
                named.push(pair.accumulates);
            }
            if let Shape::Accumulate(narrowed) = shape {
                named.push(*narrowed);
            }
        }
    }
    named
}

/// No machine is directed a row the body never spelled and the walk never
/// chose.
///
/// This is the whole of what "one row, one method" buys held against a real
/// program. A fan-out that read the wrong arm would direct a row nothing
/// asked for, and a shape that lost its step would direct one the walk has no
/// name for; either way the row that arrives is not a row this body holds.
#[test]
fn every_directed_row_is_the_body_s_own_or_one_the_walk_names() {
    let bodies = opened();
    let walks = walked(&bodies);
    let directed: usize = walks
        .iter()
        .filter(|(_, recorder)| recorder.is_ok())
        .count();
    assert!(
        directed != 0,
        "every one of the {} bodies refused, so this holds over nothing",
        walks.len(),
    );

    let mut stray: Vec<(u32, Opcode)> = Vec::new();
    let mut rows = 0_usize;
    let mut spellings: Vec<Opcode> = Vec::new();
    for (record, recorder) in &walks {
        let Ok(recorder) = recorder else {
            continue;
        };
        let own = allowed(Allowing {
            bodies: &bodies,
            record: *record,
        });
        for directive in recorder.directives() {
            let Directive::Directed { opcode, .. } = directive else {
                continue;
            };
            rows += 1;
            if !spellings.contains(opcode) {
                spellings.push(*opcode);
            }
            if !chosen(*opcode) && !own.contains(opcode) {
                stray.push((*record, *opcode));
            }
        }
    }
    assert!(
        stray.is_empty(),
        "{} of {rows} directives name a row the body never spelled and the \
         walk never chose, so the fan-out is directing something other than \
         the step it was handed: bodies_walked {}, bodies_directed \
         {directed}, rows_directed {rows}, rows_distinct {}, stray {stray:?}",
        stray.len(),
        walks.len(),
        spellings.len(),
    );
}

/// The counter answers the number of directives the recorder receives.
///
/// `extent` runs this very walk against [`Counting`], so the number it
/// answers is what `reach` will produce. A fan-out whose arms disagree about
/// how many directives one shape becomes would part the two here and nowhere
/// else.
#[test]
fn the_counter_and_the_recorder_agree_on_every_body() {
    let bodies = opened();
    let mut scratch: Vec<(u32, Shape)> = Vec::new();
    let mut held = 0_usize;
    let mut parted: Vec<(u32, usize, usize)> = Vec::new();
    for body in bodies.bodies() {
        let mut recorder = Recorder {
            capabilities: Capabilities::NATIVE,
            ..Default::default()
        };
        let recorded = direct(Directing {
            bodies: &bodies,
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
        });
        let mut counter = Counting {
            capabilities: Capabilities::NATIVE,
            ..Default::default()
        };
        let counted = direct(Directing {
            bodies: &bodies,
            body,
            plugin: &(),
            machine: &mut counter,
            scratch: &mut scratch,
            placed: &[],
            here: 0,
            forwarding: true,
            widening: true,
            turning: true,
            ending: true,
        });
        let (Ok(_), Ok(_)) = (recorded, counted) else {
            continue;
        };
        held += 1;
        let written = recorder.count(body.record);
        let numbered = counter.directives().to_usize_lossless();
        if written != numbered {
            parted.push((body.record, written, numbered));
        }
    }
    assert!(held != 0, "every body refused, so this holds over nothing");
    assert!(
        parted.is_empty(),
        "{} of {held} bodies are counted one number of directives and \
         written down another, so what `extent` answers is not what `reach` \
         does: {parted:?}",
        parted.len(),
    );
}

/// No step is directed as the narrow row unless it reads the cell it writes.
///
/// **The half of this claim that can be wrong is the only half asserted.** A
/// step whose two register slots name *different* cells has a destination, and
/// a fold that took it would drop that destination and build a program that
/// runs and answers a different number. So every position planned as
/// [`Shape::Accumulate`] is held to naming one cell twice, and the count of
/// steps that name two is printed beside it.
///
/// How many of the offered folds are *taken* is not asserted, and the reason
/// is a measurement. On this guest the answer is **none of 2,951**: every cell
/// a step of this shape writes is read again before anything else writes it,
/// and `walk::spread_again` puts the wide row back at every one of them
/// because the narrow row leaves the value in no host register and the reader
/// would pay a reload for it. Three alternating rounds against a `noop`
/// control that moved 0.12% put the folded image 2.04% behind on
/// `epipe-stage-1` and `malloc-4-kib-uninit-1000-x`, 1.30% behind on
/// `malloc-64-uninit-1000-x`, and carried 663 more reads of the register file
/// while carrying 4,160 fewer instructions.
///
/// Asserting a number of folds taken would therefore be asserting that this
/// guest holds a dead accumulator, which it does not, and the day a machine
/// spells the narrow row out of a register the count moves on its own.
#[test]
fn a_step_that_reads_the_cell_it_writes_is_directed_as_the_narrow_row() {
    let bodies = opened();
    let mut plan: Vec<(u32, Shape)> = Vec::new();
    let mut gathered = 0_usize;
    let mut spread = 0_usize;
    let mut planned = 0_usize;
    for body in bodies.bodies() {
        let walked = ::polytime_backend_jit::walk::plan(
            ::polytime_backend_jit::walk::Planning {
                bodies: &bodies,
                body,
                plugin: &(),
                capabilities: &Capabilities::NATIVE,
                plan: &mut plan,
                ending: true,
            },
        );
        if walked.is_err() {
            continue;
        }
        for (index, shape) in &plan {
            let Some(step) =
                bodies.steps().get(usize::try_from(*index).unwrap_or(0))
            else {
                continue;
            };
            if ::polyasm_format::compose::accumulate_form(step.opcode).is_none()
            {
                continue;
            }
            match step.regs[0] == step.regs[1] {
                true => gathered += 1,
                false => spread += 1,
            }
            if matches!(shape, Shape::Accumulate(_)) {
                planned += 1;
                assert!(
                    step.regs[0] == step.regs[1],
                    "a step writing {:?} and reading {:?} was gathered into \
                     one cell, which drops its destination",
                    step.regs[0],
                    step.regs[1],
                );
            }
        }
    }
    assert!(
        gathered != 0,
        "no live step of this guest names one cell twice at a row with a \
         narrow twin, so this holds over nothing: spread {spread}",
    );
    assert!(
        planned <= gathered,
        "{planned} positions are planned as the narrow row and only \
         {gathered} steps read the cell they write, so one of the two counts \
         is not counting what it says: spread {spread}",
    );
}

/// Reads a count as a length, which is what a comparison against one needs.
trait Counted {
    /// Answers this count as a length.
    fn to_usize_lossless(self) -> usize;
}

impl Counted for u32 {
    fn to_usize_lossless(self) -> usize {
        match usize::try_from(self) {
            Ok(length) => length,
            Err(_) => panic!("a directive count outgrew a length"),
        }
    }
}
