//! What the walk says about a value that never had to leave a host register.
//!
//! The guest register file this backend compiles against is memory. A step
//! computes its answer into a host register and stores it into the file, and
//! the step after it loads the same address straight back. The value never
//! left the machine, and the load is a wait on the store in front of it for
//! no reason but that the two rows were directed separately.
//!
//! `Machine::forwarded` is what closes that. It names the cell the step
//! directed last wrote and the step directed next reads, and a machine
//! holding the host register it chose for that write reads the register
//! instead of the address. The permission is the walk's to give because none
//! of what it rests on — which step came before, whether a second edge
//! arrives, whether a landing stands between — is visible from inside a
//! single `emit_*`.
//!
//! **Both canaries are run.** A count of named cells that is positive under
//! the default policy says the walk answers something; the same count with
//! `Directing::forwarding` off says whether it answered because the walk
//! decided to or because a recorder counts something else. A directive whose
//! count does not separate those two has been shown nothing.
//!
//! The third canary is the one the receiving machine's soundness rests on:
//! the directive is said at **every** step and not only where a cell
//! forwards. A machine may therefore keep one field and read it back with no
//! clearing of its own, and this holds the walk to it by counting the
//! directives against the steps.

use ::polyasm_format::{
    bank::Bank,
    compose::reversed_form,
    executable::{Opcode, REGISTER_SET_WIDTH},
};
use ::polytime_backend_jit::{
    Capabilities,
    analysis::{
        Metrics, ShapeOptions, passes,
        recording::{Directive, RecordingMachine},
        shape,
        steps::Bodies,
    },
    walk::{Directing, Shape, direct},
};
use ::wasm_direct_core::primitive::ShortPrimitive;

mod common;

/// A machine wide enough and able enough to refuse nothing for its own sake.
type Recorder = RecordingMachine<REGISTER_SET_WIDTH>;

/// What one walk of the whole guest answered.
///
/// Named fields and not a tuple of counts. Three of these are `usize` and
/// stood beside one another, and the whole of what the canaries compare is
/// cells against directives against steps: a pair built the other way round
/// reads as a walk that named more cells than it directed anything at all.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct Walked {
    /// How many `forwarded` directives were issued, absences included.
    directives: usize,
    /// How many of them named a cell.
    cells: usize,
    /// How many of the named cells belong to the integer file.
    integer: usize,
    /// How many of the named cells belong to the floating file.
    float: usize,
    /// How many of the named cells belong to the vector file, which is none.
    vector: usize,
    /// How many of the named cells stand at a landing.
    ///
    /// A landing is a position some transfer of the body arrives at, so a
    /// cell named there is a claim about every edge into it and not only
    /// about the step spelled before it. The walk refused all of these once,
    /// and the loop the measured guest spends 42.9% of one case in is one of
    /// them, so this count separates the walk that asks the edges from the
    /// walk that gave up at the first landing it met.
    landed: usize,
    /// How many landings a cell *could* have been named at.
    ///
    /// The denominator for [`Walked::landed`], and it is counted here rather
    /// than read off the walk because the walk is what is being measured. A
    /// landing is a candidate when the position spelled before it writes a
    /// cell this one reads — the two conditions that make forwarding mean
    /// anything at all. Everything the walk asks beyond those narrows this
    /// set, so this is an upper bound and never an equal count, and the share
    /// it puts [`Walked::landed`] at is what says whether widening the walk
    /// is worth anything or whether the machine's one accumulator is the wall.
    candidates: usize,
    /// How many of those candidates carry the cell round themselves.
    ///
    /// The second denominator, and it separates the two things that could be
    /// refusing the rest. A landing whose own step writes the very cell it
    /// reads is the shape the whole extension is about: the last writer on
    /// every way round is the landing itself, which is what lets the value be
    /// claimed for the register. A candidate that is not one of these can
    /// never be named however wide the walk is made, so the distance between
    /// this and [`Walked::landed`] is what a wider walk could reach and the
    /// distance between this and [`Walked::candidates`] is what it could not.
    carrying: usize,
    /// How many of the named cells carry a permission that outlives one step.
    ///
    /// The narrow permission reaches the step directed next and ends there.
    /// A guest whose written cell is read two or three steps along pays the
    /// reload under that arm, and what ends the window is the machine writing
    /// over the register it carried the value in — a write the machine sees
    /// and the walk cannot name. This counts the runs the walk claims across
    /// rather than the pairs it has always claimed.
    wide: usize,
    /// How many directed steps the whole walk issued.
    steps: usize,
    /// How many bodies were walked.
    bodies: usize,
}

/// One walk of the whole guest, and what each of its three flags was set to.
///
/// Three `bool`s in a positional list is three ways to hand the walk the
/// wrong answer and no way for anything to say so. Named, an arm that means
/// to move one of them cannot move another by standing it in the wrong place.
struct Running<'a> {
    /// The guest every body of which is walked.
    bodies: &'a Bodies,
    /// Whether the walk names the cell each step may read out of a register.
    forwarding: bool,
    /// Whether a named cell's permission may span more than one pair.
    widening: bool,
    /// Whether a comparison whose forwarded cell is its second source is
    /// directed as the row that reads that source first.
    turning: bool,
}

/// Opens the guest under the default policy.
fn opened() -> Bodies {
    let bytes = common::guest();
    let mut metrics = Metrics::default();
    match shape(&bytes, &ShapeOptions::default(), &mut metrics) {
        Ok(bodies) => bodies,
        Err(error) => panic!("the guest will not open: {error}"),
    }
}

/// Walks every body of the guest with each of the three directives on or off.
///
/// The same walk the backend runs. A count that moves between two calls of
/// this moved because one of the three flags moved and for no other reason.
fn walked(named: &Running<'_>) -> Walked {
    let &Running {
        bodies,
        forwarding,
        widening,
        turning,
    } = named;
    let mut scratch: Vec<(u32, Shape)> = Vec::new();
    let mut answer = Walked::default();
    for body in bodies.bodies() {
        let mut recorder = Recorder {
            capabilities: Capabilities::NATIVE,
            ..Default::default()
        };
        if direct(Directing {
            bodies,
            body,
            plugin: &(),
            machine: &mut recorder,
            scratch: &mut scratch,
            placed: &[],
            here: 0,
            forwarding,
            widening,
            turning,
            ending: true,
        })
        .is_err()
        {
            continue;
        }
        answer.bodies += 1;
        answer.directives += recorder.forwarded().len();
        answer.cells += recorder.cells();
        answer.steps += recorder.steps.to_usize();
        for forwarding in recorder.forwarded().iter().flatten() {
            if forwarding.outlives_one_step() {
                answer.wide += 1;
            }
            match forwarding.cell.bank {
                Bank::Integer => answer.integer += 1,
                Bank::Float => answer.float += 1,
                // A vector value is wider than a host register, so no
                // cell of that file is ever named and this arm counting one
                // is the assertion below failing.
                Bank::Vector => answer.vector += 1,
            }
        }
        // One directive is issued per planned position and in the plan's own
        // order, so the recorder's answers and the plan stand index against
        // index. A zip is what says so: a plan and a recording of different
        // lengths would otherwise let this count a landing against the cell
        // of the step beside it.
        for ((index, _), cell) in
            scratch.iter().zip(recorder.forwarded().iter())
        {
            let Some(step) = bodies.steps().get(index.to_usize()) else {
                panic!("a planned step names nothing in the arena");
            };
            if step.landed && cell.is_some() {
                answer.landed += 1;
            }
        }
        for position in 1..scratch.len() {
            let Some((index, _)) = scratch.get(position) else {
                panic!("a planned position holds no step");
            };
            let Some((before, _)) = scratch.get(position - 1) else {
                panic!("a planned position holds no step");
            };
            let Some(step) = bodies.steps().get(index.to_usize()) else {
                panic!("a planned step names nothing in the arena");
            };
            let Some(written) = bodies.steps().get(before.to_usize()) else {
                panic!("a planned step names nothing in the arena");
            };
            let Some(cell) = passes::writes_cell(written) else {
                continue;
            };
            if step.landed && passes::reads_cell(step, cell) {
                answer.candidates += 1;
                if passes::writes_cell(step) == Some(cell) {
                    answer.carrying += 1;
                }
            }
        }
    }
    answer
}

/// The walk names cells of a real guest.
///
/// A count of zero here is the whole pass being nothing: a directive issued
/// at every step of every body that never once says a value is already in a
/// register, which costs the machine a field and buys it no load.
#[test]
fn the_guest_carries_values_the_step_behind_them_just_wrote() {
    let bodies = opened();
    let ran = walked(&Running {
        bodies: &bodies,
        forwarding: true,
        widening: true,
        turning: true,
    });

    assert!(
        ran.cells > 0,
        "the walk directs every step of this guest and names no cell, so \
         every operand is loaded back out of the file it was just stored to: \
         cells {}, directives {}, steps {}, bodies {}",
        ran.cells,
        ran.directives,
        ran.steps,
        ran.bodies,
    );
}

/// The named cells carry the file they belong to.
///
/// A guest whose named cells were all one bank would leave the whole reason
/// the directive carries a [`Bank`] untested: the overlap it exists to close
/// is an integer cell and a floating cell answering *equal* on the number,
/// and a walk that only ever names one file could carry a bare register and
/// nobody would see the difference. This holds the guest to naming both.
#[test]
fn the_named_cells_name_the_file_they_belong_to() {
    let bodies = opened();
    let ran = walked(&Running {
        bodies: &bodies,
        forwarding: true,
        widening: true,
        turning: true,
    });

    assert_eq!(
        ran.vector, 0,
        "the walk named {} cells of the vector file, and a vector value is \
         wider than the one host register this permission says holds it",
        ran.vector,
    );
    assert_eq!(
        ran.integer + ran.float,
        ran.cells,
        "a named cell belongs to a file this canary does not count: integer \
         {}, float {}, vector {}, cells {}",
        ran.integer,
        ran.float,
        ran.vector,
        ran.cells,
    );
    assert!(
        ran.integer > 0 && ran.float > 0,
        "every cell this guest forwards belongs to one file, so the bank the \
         directive carries separates nothing here: integer {}, float {}",
        ran.integer,
        ran.float,
    );
}

/// The walk names cells at landings, and names none when it is told nothing.
///
/// The loop this whole extension exists for is five instructions whose first
/// is the landing: a counter loaded out of its cell, added to, stored back,
/// compared against its bound out of the same cell, and branched on. The
/// value is in the same host register on both edges into that load, and a
/// walk that refused every landing left the reload standing in the body the
/// measured guest spends 42.9% of `malloc-0-uninit-1000-x` inside.
///
/// The silent arm is the negative control, and it is the whole reason this
/// counts landings separately: a positive count under the default policy
/// alone would say a recorder counted something, not that the walk decided
/// anything.
#[test]
fn the_walk_names_cells_where_more_than_one_edge_arrives() {
    let bodies = opened();
    let named = walked(&Running {
        bodies: &bodies,
        forwarding: true,
        widening: true,
        turning: true,
    });
    let silent = walked(&Running {
        bodies: &bodies,
        forwarding: false,
        widening: false,
        turning: false,
    });

    assert!(
        named.landed > 0,
        "the walk named {} cells of this guest and not one of them stands at \
         a landing, so every loop header still reloads the cell its own back \
         edge left in a register: cells {}, integer {}, steps {}",
        named.landed,
        named.cells,
        named.integer,
        named.steps,
    );
    assert!(
        named.cells > named.landed,
        "every named cell of this guest stands at a landing, so the straight \
         runs this pass started as name nothing: landed {}, cells {}",
        named.landed,
        named.cells,
    );
    assert_eq!(
        silent.landed, 0,
        "the walk was told to name no cell and named {} at landings",
        silent.landed,
    );
    assert_eq!(
        silent.candidates, named.candidates,
        "the two arms hold a different number of landings a cell could be \
         named at, so the denominator moved with the flag and is not a fact \
         about the guest: silent {}, named {}",
        silent.candidates, named.candidates,
    );
    assert!(
        named.candidates >= named.landed,
        "the walk named cells at more landings than there are landings whose \
         step before writes what they read, so one of the two counts is not \
         counting what it says: landed {}, candidates {}",
        named.landed,
        named.candidates,
    );
}

/// The landing arm names every landing that could ever be named.
///
/// **This is what says the arm is finished and not what says it is timid.**
/// The guest holds 2,877 landings whose step before writes a cell they read.
/// Two of those write that same cell themselves, and the walk names both.
///
/// The other 2,875 are out of reach of any widening of this walk, and the
/// reason is the claim itself rather than any caution in how it is checked. A
/// cell named at a landing is a claim that the value sits in a host register
/// on **every** edge in. On the back edge, the last thing to have written
/// that cell is whatever the loop last ran; where that is not the landing's
/// own step, the register holds an answer some other row formed, and no
/// reading of the plan makes it hold the cell.
///
/// So the counts are held here as a bound and not as a share to improve. A
/// later reading of them that finds `carrying` above `landed` is this walk
/// having grown timid; one that finds `carrying` risen is the guest having
/// changed shape. Neither is a reason to widen what is asked of an edge.
#[test]
fn the_landing_arm_names_every_landing_that_carries_its_own_cell() {
    let bodies = opened();
    let named = walked(&Running {
        bodies: &bodies,
        forwarding: true,
        widening: true,
        turning: true,
    });

    assert!(
        named.candidates > 0,
        "no position of this guest is a landing whose step before writes what \
         it reads, so there was never anything for the landing arm to name",
    );
    assert!(
        named.carrying > 0,
        "no landing of this guest writes the cell it reads, so the shape the \
         landing arm exists for is not in this guest at all: candidates {}",
        named.candidates,
    );
    assert_eq!(
        named.landed, named.carrying,
        "the landing arm refused a landing that carries its own cell round, \
         so something it asks of an edge is narrower than the claim needs: \
         landed {}, carrying {}, candidates {}",
        named.landed, named.carrying, named.candidates,
    );
    assert!(
        named.carrying < named.candidates,
        "every landing of this guest that reads what the step before wrote \
         also writes that cell itself, so the two counts separate nothing and \
         the bound this holds is not a bound: carrying {}, candidates {}",
        named.carrying,
        named.candidates,
    );
}

/// The directive is said at every step, and not only where a cell forwards.
///
/// This is what makes the permission safe for a machine to hold in a field.
/// A walk that spoke only where something forwards would leave the last cell
/// standing over every step after it, and the machine would answer a load out
/// of a host register three steps of arithmetic had since overwritten. The
/// count of directives against the count of directed steps is the only thing
/// that says the walk clears the field as often as it sets it.
#[test]
fn the_walk_says_nothing_as_often_as_it_says_a_cell() {
    let bodies = opened();
    let ran = walked(&Running {
        bodies: &bodies,
        forwarding: true,
        widening: true,
        turning: true,
    });

    assert!(
        ran.directives >= ran.steps,
        "the walk directed {} steps and issued {} forwarding directives, so \
         some step was directed with whatever the step before it left in the \
         machine's field",
        ran.steps,
        ran.directives,
    );
    assert!(
        ran.directives > ran.cells,
        "every forwarding directive of this guest named a cell, so nothing \
         here shows the walk ever clears the field: directives {}, cells {}",
        ran.directives,
        ran.cells,
    );
}

/// The walk that is told to name nothing names nothing.
///
/// The negative canary. Without it, a positive count above says only that a
/// recorder counted something, and the thing being measured is the walk's
/// decision rather than the recorder's arithmetic. The directives are still
/// issued — the same number of them — and every one of them says nothing.
#[test]
fn the_walk_that_names_no_cell_still_speaks_at_every_step() {
    let bodies = opened();
    let named = walked(&Running {
        bodies: &bodies,
        forwarding: true,
        widening: true,
        turning: true,
    });
    let silent = walked(&Running {
        bodies: &bodies,
        forwarding: false,
        widening: false,
        turning: false,
    });

    assert_eq!(
        silent.cells, 0,
        "the walk was told to name no cell and named {}",
        silent.cells,
    );
    assert_eq!(
        silent.directives, named.directives,
        "the two arms issue a different number of forwarding directives, so \
         they differ in more than what the directive says: silent {}, named \
         {}",
        silent.directives, named.directives,
    );
    assert_eq!(
        silent.steps, named.steps,
        "the two arms direct a different number of steps, so naming a cell \
         changed what the walk directs and not only what it says about it: \
         silent {}, named {}",
        silent.steps, named.steps,
    );
}

/// The walk claims runs a cell is carried across, and none when told not to.
///
/// The narrow permission reaches the step directed next and ends there,
/// whatever that step does. A guest whose written cell is read two or three
/// steps along pays the reload under that arm, and the value never left the
/// host register: what ends the window is the machine writing over the
/// register it carried the value in, which is a write the machine emits and
/// the walk cannot name. So the lifetime travels on the directive.
///
/// Both canaries. The wide count under the default policy says the walk found
/// runs; the same count with the widening off says it found them because it
/// was told to look and not because a recorder counts something. The narrow
/// arm's cells standing unmoved under the wide one is the third: widening
/// **adds** permissions and takes none away, so a pair the narrow arm named
/// is named by the wide arm at the same position and at the same cell.
#[test]
fn the_walk_carries_a_cell_across_the_steps_that_do_not_touch_it() {
    let bodies = opened();
    let wide = walked(&Running {
        bodies: &bodies,
        forwarding: true,
        widening: true,
        turning: false,
    });
    let narrow = walked(&Running {
        bodies: &bodies,
        forwarding: true,
        widening: false,
        turning: false,
    });

    assert_eq!(
        narrow.wide, 0,
        "the walk was told to claim no run and claimed {}, so the narrow arm \
         is handing a machine a lifetime it was never measured at",
        narrow.wide,
    );
    assert!(
        wide.wide > 0 && wide.wide < narrow.cells,
        "the walk claims no run of this guest at all, so every cell read two \
         steps after it was written is still reloaded out of the file: runs \
         {}, cells {}, narrow cells {}, steps {}, bodies {}",
        wide.wide,
        wide.cells,
        narrow.cells,
        wide.steps,
        wide.bodies,
    );
    assert_eq!(
        wide.cells - wide.wide,
        narrow.cells,
        "widening the window moved the pairs the narrow arm already named, \
         so it is not adding runs beside them: wide cells {}, wide runs {}, \
         narrow cells {}",
        wide.cells,
        wide.wide,
        narrow.cells,
    );
    assert_eq!(
        wide.directives, narrow.directives,
        "the two arms issue a different number of forwarding directives, so \
         they differ in more than how far the permission reaches: wide {}, \
         narrow {}",
        wide.directives, narrow.directives,
    );
    assert_eq!(
        wide.steps, narrow.steps,
        "widening the window changed what the walk directs and not only what \
         it says about it: wide {}, narrow {}",
        wide.steps, narrow.steps,
    );
}

/// Every row one walk directs, in the order it directs them.
///
/// Read off the recorder and not off the plan, because what is being measured
/// is the row the machine is handed and not the row the guest spelled. A
/// landing carries no row and is skipped; everything else is the spelling.
fn directed(named: &Running<'_>) -> Vec<Opcode> {
    let &Running {
        bodies,
        forwarding,
        widening,
        turning,
    } = named;
    let mut scratch: Vec<(u32, Shape)> = Vec::new();
    let mut answer = Vec::new();
    for body in bodies.bodies() {
        let mut recorder = Recorder {
            capabilities: Capabilities::NATIVE,
            ..Default::default()
        };
        if direct(Directing {
            bodies,
            body,
            plugin: &(),
            machine: &mut recorder,
            scratch: &mut scratch,
            placed: &[],
            here: 0,
            forwarding,
            widening,
            turning,
            ending: true,
        })
        .is_err()
        {
            continue;
        }
        for directive in recorder.directives() {
            if let Directive::Directed { opcode, .. } = directive {
                answer.push(*opcode);
            }
        }
    }
    answer
}

/// A comparison whose forwarded source is its second one is turned round.
///
/// The permission reaches one operand: the machine holds the host register
/// the step before wrote the cell out of, and the only place that register is
/// still the one it wrote is the first time the row reads the file. A
/// comparison whose forwarded cell stands in its second source therefore pays
/// the reload the permission exists to close, and the permission is spent
/// saying so.
///
/// Both canaries, and a third that is the whole of the correctness. The turn
/// changes rows, so the two arms are compared row by row: every position that
/// differs must differ into the row the registry calls that row's reversal,
/// and one that differs into anything else is a body that runs and answers a
/// different number. `BrIfXslt32` reverses to `BrIfXsgt32` and negates to
/// `BrIfXsgteq32`, and this is what refuses the second.
#[test]
fn a_comparison_reading_its_forwarded_cell_second_is_directed_the_other_way() {
    let bodies = opened();
    let turned = directed(&Running {
        bodies: &bodies,
        forwarding: true,
        widening: true,
        turning: true,
    });
    let standing = directed(&Running {
        bodies: &bodies,
        forwarding: true,
        widening: true,
        turning: false,
    });

    assert_eq!(
        turned.len(),
        standing.len(),
        "the two arms direct a different number of rows, so turning one \
         changed how many the walk issues: turned {}, standing {}",
        turned.len(),
        standing.len(),
    );
    let moved = turned
        .iter()
        .zip(standing.iter())
        .filter(|(turned, standing)| turned != standing)
        .count();
    assert!(
        moved > 0,
        "not one row of this guest is turned, so the permission is still \
         spent on comparisons that read their forwarded cell second: rows {}",
        standing.len(),
    );
    let wrong = turned
        .iter()
        .zip(standing.iter())
        .filter(|(turned, standing)| turned != standing)
        .filter(|(turned, standing)| {
            reversed_form(**standing) != Some(**turned)
        })
        .count();
    assert_eq!(
        wrong, 0,
        "{wrong} of the {moved} rows this walk turned are not the reversal \
         the registry names for the row they replaced, so the guest branches \
         where it does not and answers what it did not compute",
    );
}
