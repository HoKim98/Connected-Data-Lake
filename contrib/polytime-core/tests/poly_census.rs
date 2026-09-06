//! Reads two `.poly` files and answers what they differ by, by row name.
//!
//! # Why a gate and not a tool
//!
//! Nothing in this tree could say what two images differ by in the format's
//! own words. Every reading of the question so far came off the `.so` the
//! image was turned into — an x86 pattern counted in a disassembly — and a
//! pattern is a word the machine's encoder owns and the format never said.
//! Ten such counts were plausible and ten were caught by a denominator.
//!
//! [`::polytime_core::portable::decode::Program::census`] is the answer, and
//! this is what runs it on two real files. It stands as a test rather than a
//! binary because this crate is a guest library: it links no `std` and takes
//! no arguments, and its test target is the one place here that has both.
//!
//! # Why it is ignored by default
//!
//! It reads two paths out of the environment, and a gate that passed quietly
//! when it was told nothing would be a green that lies — it would go on
//! passing after the census stopped answering. Ignored by default, it is
//! *skipped* visibly in an ordinary run and asks for its two paths when it is
//! named.
//!
//! # The canary it carries
//!
//! Before the two are compared, the left image is compared against itself.
//! Two censuses of one file agree on every axis, and a census that had
//! started answering a difference for everything fails there rather than
//! producing a reading nobody can check. The negative direction is gated in
//! `polyasm-format`'s own canaries, where a row can be replaced by hand.

use std::{env, fmt::Write as _, fs};

use ::polyasm_format::{
    Spanned,
    census::{Census, Compared, compared},
    decode_container, decode_sections,
};
use ::polytime_core::{
    geometry::{guest_address_bytes, guest_page_bytes, stack_base},
    portable::{
        decode::decode,
        link::{Linkable, link},
    },
};

/// The extent the two images' heap boundary records are placed against.
///
/// This run's own geometry where the host states a stack, and the ceiling a
/// guest can name less the unreadable page above it where the host states
/// none — which is what a test target of this crate is handed, because the
/// call that asks the kernel for a stack limit is behind a linked `std` this
/// guest library does not carry.
///
/// Both are calls and neither is a figure written here. The census reads no
/// address of either image, so what this answers cannot move a row, a bank,
/// a fill or a transition; it can only move a relocated immediate's
/// magnitude, and it moves both sides by the same amount because both sides
/// are linked against this one answer.
fn heap_end() -> Option<u64> {
    stack_base().or_else(|| {
        guest_address_bytes()
            .checked_sub(u64::try_from(guest_page_bytes()).ok()?)
    })
}

/// Answers the census of one `.poly` file.
///
/// Every stage between the bytes and the count is the one the runtime walks —
/// the container, the section table, the link and the decode — so a census
/// taken here is a census of the program that runs and not of a second
/// reading of the file.
fn census(path: &str) -> Census {
    let bytes = fs::read(path).expect("the image reads");
    let view = decode_container(&bytes).expect("the image is a container");
    let sections = match view.spanned() {
        Spanned::Table { sections } => {
            decode_sections(sections).expect("the image has sections")
        }
        Spanned::Domained { .. } => {
            ::polyasm::decode(&bytes)
                .expect("the image is a module")
                .sections
        }
    };
    let linked = link(Linkable {
        sections: &sections,
        header: view.header(),
        heap_end: heap_end(),
    })
    .expect("the image links");
    decode(&linked.functions)
        .expect("the image decodes")
        .census()
}

/// Answers one path the run was told to read.
fn named(variable: &str) -> String {
    env::var(variable)
        .unwrap_or_else(|_| panic!("{variable} names an image to read"))
}

#[test]
#[ignore = "reads two images named in the environment"]
fn two_images_differ_by_the_rows_this_names() {
    let lhs = census(&named("POLY_CENSUS_LHS"));
    let rhs = census(&named("POLY_CENSUS_RHS"));
    let itself = compared(Compared {
        lhs: &lhs,
        rhs: &lhs,
    });
    assert!(itself.agrees(), "one image differs from itself: {itself:?}");
    let difference = compared(Compared {
        lhs: &lhs,
        rhs: &rhs,
    });
    let mut held = String::new();
    let mut written = writeln!(
        held,
        "axis\tkey\tlhs\trhs\nrecords\t\t{}\t{}\nsteps\t\t{}\t{}",
        difference.records().lhs,
        difference.records().rhs,
        difference.steps().lhs,
        difference.steps().rhs
    );
    written = written.and(writeln!(
        held,
        "agrees\t\t{}\t{}",
        u8::from(itself.agrees()),
        u8::from(difference.agrees())
    ));
    written = written.and(writeln!(
        held,
        "alphabet\t\t{}\t{}",
        lhs.rows().count(),
        rhs.rows().count()
    ));
    for (opcode, counts) in difference.rows() {
        written = written.and(writeln!(
            held,
            "row\t{opcode:?}\t{}\t{}",
            counts.lhs, counts.rhs
        ));
    }
    for (bank, counts) in difference.banks() {
        written = written.and(writeln!(
            held,
            "bank\t{bank:?}\t{}\t{}",
            counts.lhs, counts.rhs
        ));
    }
    for (fill, counts) in difference.fills() {
        written = written.and(writeln!(
            held,
            "fill\t{fill:?}\t{}\t{}",
            counts.lhs, counts.rhs
        ));
    }
    for (magnitude, counts) in difference.magnitudes() {
        written = written.and(writeln!(
            held,
            "magnitude\t{magnitude:?}\t{}\t{}",
            counts.lhs, counts.rhs
        ));
    }
    for (pair, counts) in difference.transitions() {
        written = written.and(writeln!(
            held,
            "transition\t{:?} {:?}\t{}\t{}",
            pair.lhs, pair.rhs, counts.lhs, counts.rhs
        ));
    }
    written.expect("the reading renders");
    fs::write(named("POLY_CENSUS_OUT"), held).expect("the reading writes");
}
