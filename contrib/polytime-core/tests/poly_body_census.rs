//! Counts named bodies of one `.poly` row by row, with the denominators.
//!
//! # Why a second census gate
//!
//! [`::polyasm_format::census`] answers a whole image, and a whole image is
//! the wrong denominator for the question standing today. Fifteen cases run
//! behind wasmtime and twelve of them are `malloc` shaped, and the six
//! single-shot ones are behind by one even factor, which is the fixed cost of
//! one allocate-and-release pair. That pair is four bodies of the guest's
//! allocator, and a count over the whole image divides their rows by a
//! hundred thousand steps that never run in it.
//!
//! So the census is opened per record here, and the records are picked by the
//! name the compiler gave the body. Each body's row counts are reported
//! beside that body's own step count **and** beside the image's, so a row
//! standing forty times is read against the forty-something steps it shares a
//! body with and never against the image.
//!
//! # Why the bodies are named in the environment
//!
//! A name written here would be a name this crate states about a guest it
//! does not own. The bodies are handed in as substrings of the mangled
//! symbols, and every body whose name holds one is counted under it; the
//! reading reports how many bodies matched each substring, so a substring
//! that matched nothing and a substring that matched fifty are both visible
//! rather than answering an empty table.
//!
//! # The canary it carries
//!
//! The per-body counts are summed over every record of the image and the sum
//! is required to equal the whole-image census on the rows axis and on the
//! steps axis. A per-body walk that skipped a body, double-counted one, or
//! read a neighbouring record's steps fails there. That is the denominator
//! this file exists to keep: eleven plausible counts have been wrong today
//! and a denominator caught every one.

use std::{collections::BTreeMap, env, fmt::Write as _, fs};

use ::polyasm_format::{
    cell::{Cell, Touching, carried, touching},
    census::Census,
    compose::{Reading, Stepping, reading, reversed_form, stepped_form},
    decode_container, decode_sections,
    executable::{Opcode, OperandLayout},
    idle::{Idle, idle},
    immediate::{Immediate, immediate},
    place::moves,
    transfer::{branches, calls},
    width::seating_row,
};
use ::polytime_core::{
    geometry::{guest_address_bytes, guest_page_bytes, stack_base},
    portable::{
        decode::{Program, decode},
        link::{Linkable, link},
    },
};

/// The extent the image's heap boundary records are placed against.
///
/// The same answer [`poly_census`] takes, and taken by call rather than
/// written: this run's own geometry where the host states a stack, and the
/// ceiling a guest can name less the unreadable page above it where it does
/// not. No axis this file reports moves with it.
fn heap_end() -> Option<u64> {
    stack_base().or_else(|| {
        guest_address_bytes()
            .checked_sub(u64::try_from(guest_page_bytes()).ok()?)
    })
}

/// Answers the linked, decoded program one `.poly` file holds.
///
/// Every stage between the bytes and the count is the one the runtime walks,
/// so what is counted here is the program that runs.
fn program(path: &str) -> Program {
    let bytes = fs::read(path).expect("the image reads");
    let view = decode_container(&bytes).expect("the image is a container");
    let sections =
        decode_sections(view.payload()).expect("the image has sections");
    let linked = link(Linkable {
        sections: &sections,
        header: view.header(),
        heap_end: heap_end(),
    })
    .expect("the image links");
    decode(&linked.functions).expect("the image decodes")
}

/// Answers one path the run was told to read.
fn named(variable: &str) -> String {
    env::var(variable)
        .unwrap_or_else(|_| panic!("{variable} names what this run reads"))
}

/// Answers the census of one record's body, and nothing where the program
/// defines no body for it.
///
/// One record is opened and its steps counted through that one borrow, so no
/// adjacency is ever formed across a body boundary — the same promise
/// [`Program::census`] makes, held here for one body at a time.
fn body_census(program: &Program, record: u32) -> Option<Census> {
    let (_, body) = program.body_of(record)?;
    let mut census = Census::EMPTY;
    {
        let mut recording = census.record();
        for instruction in body {
            let Some(fields) = program.fields(instruction) else {
                continue;
            };
            recording.step(&fields);
        }
    }
    Some(census)
}

/// What one body's steps answered when each was asked whether it states
/// anything, and how many of them the question can be asked of at all.
///
/// `asked` is the denominator and it is not the body's step count: three
/// families of rows can answer [`idle`] and every other row answers nothing
/// by construction, so a count of idle steps against the body's whole size
/// would be a share of a population the question never reached. Eleven
/// readings went wrong today and a denominator caught every one.
struct Asked {
    /// Steps of a row [`idle`] can answer for.
    asked: u64,

    /// Steps that open or close a frame of no bytes and no mask.
    empty: u64,

    /// Steps that seat one register against itself.
    reseated: u64,

    /// Steps that carry a register's bits into that same register.
    restated: u64,
}

/// Answers what one record's steps state, where they state nothing.
fn asked(program: &Program, record: u32) -> Asked {
    let mut held = Asked {
        asked: 0,
        empty: 0,
        reseated: 0,
        restated: 0,
    };
    let Some((_, body)) = program.body_of(record) else {
        return held;
    };
    for instruction in body {
        let Some(fields) = program.fields(instruction) else {
            continue;
        };
        if matches!(
            fields.opcode.operand_layout(),
            OperandLayout::TwoU16 | OperandLayout::U32
        ) || moves(fields.opcode)
            || seating_row(fields.opcode) == Some(fields.opcode)
        {
            held.asked = held.asked.saturating_add(1);
        }
        match idle(&fields) {
            Some(Idle::Empty) => held.empty = held.empty.saturating_add(1),
            Some(Idle::Reseated) => {
                held.reseated = held.reseated.saturating_add(1);
            }
            Some(Idle::Restated) => {
                held.restated = held.restated.saturating_add(1);
            }
            None => continue,
        }
    }
    held
}

#[test]
#[ignore = "reads an image and a body list named in the environment"]
fn the_named_bodies_are_counted_row_by_row() {
    let program = program(&named("POLY_BODY_CENSUS_IMAGE"));
    let wanted = named("POLY_BODY_CENSUS_BODIES");
    let whole = program.census();

    let mut summed: BTreeMap<Opcode, u64> = BTreeMap::new();
    let mut steps = 0_u64;
    let mut records = 0_u64;
    let mut control = Asked {
        asked: 0,
        empty: 0,
        reseated: 0,
        restated: 0,
    };
    for record in program.records().collect::<Vec<_>>() {
        let Some(census) = body_census(&program, record) else {
            continue;
        };
        steps = steps.saturating_add(census.steps());
        records = records.saturating_add(census.records());
        for (opcode, count) in census.rows() {
            let held = summed.entry(opcode).or_insert(0);
            *held = held.saturating_add(count);
        }
        let body = asked(&program, record);
        control.asked = control.asked.saturating_add(body.asked);
        control.empty = control.empty.saturating_add(body.empty);
        control.reseated = control.reseated.saturating_add(body.reseated);
        control.restated = control.restated.saturating_add(body.restated);
    }
    assert_eq!(
        steps,
        whole.steps(),
        "the per-body walk and the whole-image census disagree on steps",
    );
    assert_eq!(
        records,
        whole.records(),
        "the per-body walk and the whole-image census disagree on records",
    );
    assert_eq!(
        summed,
        whole.rows().collect::<BTreeMap<_, _>>(),
        "the per-body walk and the whole-image census disagree on rows",
    );

    let mut held = String::new();
    let mut written = writeln!(
        held,
        "image\tsteps\t\t{}\nimage\trecords\t\t{}\nimage\talphabet\t\t{}",
        whole.steps(),
        whole.records(),
        whole.rows().count(),
    );
    written = written.and(writeln!(
        held,
        "image\tidle\tEmpty\t{}\nimage\tidle\tRestated\t{}\nimage\tidle\t\
         Reseated\t{}\nimage\tidle\tasked\t{}",
        control.empty, control.restated, control.reseated, control.asked,
    ));
    for (opcode, count) in whole.rows() {
        written =
            written.and(writeln!(held, "control\t{opcode:?}\t\t{count}"));
    }
    for record in program.records().collect::<Vec<_>>() {
        let Some((_, body)) = program.body_of(record) else {
            continue;
        };
        let Some(function) = program.function_by_record(record) else {
            continue;
        };
        for instruction in body {
            let Some(fields) = program.fields(instruction) else {
                continue;
            };
            let Some(Idle::Empty) = idle(&fields) else {
                continue;
            };
            written = written.and(writeln!(
                held,
                "empty\t{}\t{:?}\t{}",
                function.name, fields.opcode, fields.site,
            ));
        }
    }
    for key in wanted.split(',').filter(|key| !key.is_empty()) {
        let mut matched = 0_u64;
        for record in program.records().collect::<Vec<_>>() {
            let Some(function) = program.function_by_record(record) else {
                continue;
            };
            if !function.name.contains(key) {
                continue;
            }
            matched = matched.saturating_add(1);
            let Some(census) = body_census(&program, record) else {
                continue;
            };
            written = written.and(writeln!(
                held,
                "body\t{key}\tsteps\t{}\nbody\t{key}\talphabet\t{}\nbody\t\
                 {key}\tname\t{}",
                census.steps(),
                census.rows().count(),
                function.name,
            ));
            for (opcode, count) in census.rows() {
                written = written.and(writeln!(
                    held,
                    "row\t{key}\t{opcode:?}\t{count}",
                ));
            }
            for (pair, count) in census.transitions() {
                written = written.and(writeln!(
                    held,
                    "transition\t{key}\t{:?} {:?}\t{count}",
                    pair.lhs, pair.rhs,
                ));
            }
            let asked = asked(&program, record);
            written = written.and(writeln!(
                held,
                "idle\t{key}\tEmpty\t{}\nidle\t{key}\tRestated\t{}\nidle\t\
                 {key}\tReseated\t{}\nidle\t{key}\tasked\t{}",
                asked.empty, asked.restated, asked.reseated, asked.asked,
            ));
        }
        written = written.and(writeln!(held, "matched\t{key}\t\t{matched}"));
    }
    written.expect("the reading renders");
    fs::write(named("POLY_BODY_CENSUS_OUT"), held)
        .expect("the reading writes");
}
