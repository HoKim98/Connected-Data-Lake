//! The one program, read the two ways anything downstream reads it.
//!
//! A lowered module leaves this frontend as something that answers
//! [`Program`], and two different readers ask it two different questions.
//! `steps.rs` beside this one asks [`Program::encoded`] for the container
//! bytes and decodes the executable image out of them, which is what a
//! PolyASM machine takes. `against_lli.rs` hands the same value to the
//! interpreter, which never looks at the bytes at all and walks
//! [`Program::record`], [`Program::steps`] and [`Program::step`] instead.
//!
//! Those are two readings of one value and nothing in the tree held them
//! against each other. Where they disagree, every number either judge reports
//! belongs to a body the other one never saw: a step count is counted in a
//! body the run never enters, and a wrong answer is produced by a body the
//! count never saw. So the two are read here side by side, body for body and
//! step for step, and a disagreement is named as one of the three things it
//! can be rather than as a single fault.
//!
//! # The three shapes a disagreement has
//!
//! A record index that is not a record ordinal: the walk answers a body, but
//! the wrong one, because the ordinal a caller names is used as a dense
//! position into a list built in image order. `record(ordinal).ordinal` says
//! so directly, and it is asked here at every record of every body.
//!
//! A body present in one reading and absent in the other: the two readings
//! disagree about which bodies exist at all, which makes a per-body
//! comparison of anything else meaningless before it starts.
//!
//! The same body spelled as different steps: both readings reach the body and
//! the encoding is undone differently on the two paths. That one is the only
//! shape that is about the encoding, and it is the only one whose repair
//! belongs where the bytes are unpacked.

#![feature(const_trait_impl)]

use ::polyasm_format::{
    decode_container, decode_sections, executable,
    executable::Opcode,
    ir::{Program, Site},
};
use ::polytime_backend_jit::analysis::{
    Metrics, ShapeOptions, shape_ir, steps::Bodies,
};
use ::polytime_frontend_llvm::{
    Frontend, LlvmFrontend, options::LlvmFrontendOptions,
};

/// Every bitwise step over a pair, asked alone and outside a loop.
const PAIR_BITWISE: &str = include_str!("fixtures/pair-bitwise.ll");

/// A pair handed to a record and read back, at four depths of body.
const PAIR_THROUGH_A_RECORD: &str =
    include_str!("fixtures/pair-through-a-record.ll");

/// A byte search's two halves, over lanes of one register.
const LANE_GATHER: &str = include_str!("fixtures/lane-gather.ll");

/// One lane written where the register's own width is named.
const LANE_WRITTEN: &str = include_str!("fixtures/vector-lane-written.ll");

/// The widest scalar this frontend spells, over many records at once.
const QUAD_RECORDS: &str = include_str!("fixtures/quad-records.ll");

/// The body `fmaximumf16` is, with the halves carried as their bits.
const HALF_MAXIMUM: &str = include_str!("fixtures/half-maximum.ll");

/// Four folded constants, one per arithmetic spelling that carries one.
const IMMEDIATES: &str = include_str!("fixtures/immediates.ll");

/// One module, entered once, and read both ways.
///
/// The entry is what the lowering is asked for; every body the lowering
/// emitted around it is read too, because a disagreement about a body nothing
/// entered is still a disagreement the interpreter would walk into through a
/// call.
struct Twin {
    /// The module text the bodies are lowered out of.
    source: &'static str,
    /// The function the lowering is entered at.
    entry: &'static str,
}

/// Every module read both ways here.
const TWINS: &[Twin] = &[
    Twin {
        source: PAIR_BITWISE,
        entry: "conjoined_then_apart_high",
    },
    Twin {
        source: PAIR_BITWISE,
        entry: "conjoined_then_both_high",
    },
    Twin {
        source: PAIR_THROUGH_A_RECORD,
        entry: "placed_low",
    },
    Twin {
        source: LANE_GATHER,
        entry: "lowest_lane_that_differs",
    },
    Twin {
        source: LANE_WRITTEN,
        entry: "lanes_written_into_a_register",
    },
    Twin {
        source: QUAD_RECORDS,
        entry: "quad_ordering",
    },
    Twin {
        source: QUAD_RECORDS,
        entry: "quad_eight_orderings",
    },
    Twin {
        source: HALF_MAXIMUM,
        entry: "half_maximum",
    },
    Twin {
        source: IMMEDIATES,
        entry: "masked",
    },
];

/// One body, as one of the two readings answers it.
struct Body {
    /// The name the reading gives the body.
    name: String,
    /// The opcodes the reading spells the body as, in order.
    opcodes: Vec<Opcode>,
}

/// One body the walk reached, and the two numbers that name it.
struct Walked {
    /// The ordinal the walk asked at.
    asked: u32,
    /// The ordinal the record answered it is.
    answered: u32,
    /// The body that came back.
    body: Body,
}

/// Answers every body the container bytes carry.
///
/// This is the machine's reading: the value's own encoding, decoded the way a
/// loader decodes a `.poly`.
fn encoded_bodies<P: Program>(program: &P) -> Vec<Body> {
    let bytes = match Program::encoded(program) {
        Some(bytes) => bytes.to_vec(),
        None => return Vec::new(),
    };
    let Ok(view) = decode_container(&bytes) else {
        return Vec::new();
    };
    let Ok(sections) = decode_sections(view.payload()) else {
        return Vec::new();
    };
    let mut held = Vec::new();
    for section in sections {
        let Ok(image) = executable::decode(&section) else {
            continue;
        };
        for function in image.functions() {
            held.push(Body {
                name: function.name().to_owned(),
                opcodes: function
                    .instructions()
                    .map(|instruction| instruction.opcode())
                    .collect(),
            });
        }
    }
    held
}

/// Answers every body a walk over the trait reaches.
///
/// This is the interpreter's reading: no bytes are touched, and every answer
/// comes from the accessors a backend calls.
fn walked_bodies<P: Program>(program: &P) -> Vec<Walked> {
    let mut held = Vec::new();
    for asked in 0..program.records() {
        let Some(record) = program.record(asked) else {
            continue;
        };
        let mut opcodes = Vec::new();
        for index in 0..program.length(asked) {
            match program.at(Site {
                record: asked,
                index,
            }) {
                Some(step) => opcodes.push(step.opcode()),
                None => break,
            }
        }
        held.push(Walked {
            asked,
            answered: record.ordinal,
            body: Body {
                name: program.record_name(asked).to_owned(),
                opcodes,
            },
        });
    }
    held
}

/// Answers every body the interpreter shapes, and what survives the shaping.
///
/// This is the third reading, and it is the one a run actually steps.
/// `InterpretBackend` does not walk the program it is handed: it opens it
/// through `shape_ir` and sweeps six passes over the result before the first
/// step, so the body a run performs is the shaped body with its dead steps
/// left behind. Every step counted anywhere else in this tree is counted
/// before that happens.
///
/// Each answer is the body's name, how many steps the shaping opened it as,
/// and how many of those are still live when the passes are done.
fn shaped_bodies<P: Program>(
    program: &P,
) -> (Metrics, Vec<(String, usize, usize)>) {
    let mut metrics = Metrics::default();
    let bodies: Bodies =
        match shape_ir(program, &ShapeOptions::default(), &mut metrics) {
            Ok(bodies) => bodies,
            Err(_) => return (metrics, Vec::new()),
        };
    let mut held = Vec::new();
    for body in bodies.bodies() {
        let name = String::from_utf8_lossy(bodies.name(body)).into_owned();
        let (Ok(first), Ok(count)) =
            (usize::try_from(body.first), usize::try_from(body.count))
        else {
            continue;
        };
        let Some(steps) =
            bodies.steps().get(first..first.saturating_add(count))
        else {
            continue;
        };
        held.push((
            name,
            steps.len(),
            steps.iter().filter(|step| step.live).count(),
        ));
    }
    (metrics, held)
}

/// What one module's two readings answered, and where they parted.
///
/// The shape of a reading is a value the judge carries whether or not the two
/// readings agree, so it is answered beside the partings rather than written
/// somewhere a passing run throws away.
struct Parted {
    /// What each reading answered for this module, as one line.
    pub tally: String,
    /// Every body whose shaping opened more registers than it kept live.
    pub shrank: Vec<String>,
    /// Every place the two readings part, one line each.
    pub told: Vec<String>,
}

/// Answers where the two readings of one module part, one line per parting.
fn apart(twin: &Twin) -> Parted {
    let mut options = LlvmFrontendOptions::default();
    options.entry = twin.entry.into();
    options.opt_level = 0;
    let program = match LlvmFrontend::new(options)
        .translate(twin.source.as_bytes())
    {
        Ok(program) => program,
        Err(error) => {
            return Parted {
                tally: format!("{}\tdoes not lower", twin.entry),
                shrank: Vec::new(),
                told: vec![format!("{} does not lower: {error}", twin.entry)],
            };
        }
    };
    let encoded = encoded_bodies(&program);
    let walked = walked_bodies(&program);
    let counted: usize =
        walked.iter().map(|held| held.body.opcodes.len()).sum();
    let (metrics, shaped) = shaped_bodies(&program);
    let opened: usize = shaped.iter().map(|(_, opened, _)| opened).sum();
    let live: usize = shaped.iter().map(|(_, _, live)| live).sum();
    let tally = format!(
        "{}\tencoded {}\twalked {}\tsteps {counted}\tshaped {}\topened \
         {opened}\tlive {live}\tin {}\tout {}",
        twin.entry,
        encoded.len(),
        walked.len(),
        shaped.len(),
        metrics.steps_in,
        metrics.steps_out
    );
    let shrank: Vec<String> = shaped
        .iter()
        .filter(|(_, opened, live)| opened != live)
        .map(|(name, opened, live)| {
            format!("{}\tshrank {name}\t{opened}\t{live}", twin.entry)
        })
        .collect();
    let mut told = Vec::new();
    for (name, _, _) in &shaped {
        if !encoded.iter().any(|body| &body.name == name) {
            told.push(format!(
                "{}: the shaping opens {name} and the bytes carry no such \
                 body",
                twin.entry
            ));
        }
    }
    for body in &encoded {
        if !shaped.iter().any(|(name, _, _)| name == &body.name) {
            told.push(format!(
                "{}: the bytes carry {} and the shaping opens no such body",
                twin.entry, body.name
            ));
        }
    }
    if encoded.is_empty() {
        told.push(format!("{}: the bytes carry no body at all", twin.entry));
    }
    if counted == 0 {
        told.push(format!("{}: the walk reaches no step at all", twin.entry));
    }
    if encoded.len() != walked.len() {
        told.push(format!(
            "{}: the bytes carry {} bodies and the walk reaches {}",
            twin.entry,
            encoded.len(),
            walked.len()
        ));
    }
    for held in &walked {
        if held.asked != held.answered {
            told.push(format!(
                "{}: record {} answers it is record {} ({})",
                twin.entry, held.asked, held.answered, held.body.name
            ));
        }
    }
    for body in &encoded {
        let mut reached =
            walked.iter().filter(|held| held.body.name == body.name);
        let Some(held) = reached.next() else {
            told.push(format!(
                "{}: the bytes carry {} and the walk never reaches it",
                twin.entry, body.name
            ));
            continue;
        };
        if reached.next().is_some() {
            told.push(format!(
                "{}: the walk reaches {} at more than one ordinal",
                twin.entry, body.name
            ));
        }
        if held.body.opcodes.len() != body.opcodes.len() {
            told.push(format!(
                "{}: {} is {} steps in the bytes and {} in the walk",
                twin.entry,
                body.name,
                body.opcodes.len(),
                held.body.opcodes.len()
            ));
            continue;
        }
        for (index, (mine, theirs)) in body
            .opcodes
            .iter()
            .zip(held.body.opcodes.iter())
            .enumerate()
        {
            if mine != theirs {
                told.push(format!(
                    "{}: {} step {index} is {mine:?} in the bytes and \
                     {theirs:?} in the walk",
                    twin.entry, body.name
                ));
            }
        }
    }
    for held in &walked {
        if !encoded.iter().any(|body| body.name == held.body.name) {
            told.push(format!(
                "{}: the walk reaches {} and the bytes carry no such body",
                twin.entry, held.body.name
            ));
        }
    }
    Parted {
        tally,
        shrank,
        told,
    }
}

/// The bytes and the walk answer the same bodies, spelled the same way.
#[test]
fn the_bytes_and_the_walk_answer_one_program() {
    let mut told = Vec::new();
    let mut tallies = Vec::new();
    let mut shrank = Vec::new();
    for twin in TWINS {
        let parted = apart(twin);
        tallies.push(format!("{}\tparted {}", parted.tally, parted.told.len()));
        shrank.extend(parted.shrank);
        told.extend(parted.told);
    }
    assert!(
        told.is_empty(),
        "the two readings part in {} places, over {} modules:\n{}\n\nwhat \
         each module answered:\n{}\n\nwhat shrank:\n{}",
        told.len(),
        TWINS.len(),
        told.join("\n"),
        tallies.join("\n"),
        shrank.join("\n")
    );
}
