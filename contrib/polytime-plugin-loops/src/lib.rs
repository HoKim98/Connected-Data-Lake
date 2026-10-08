//! The check that decides whether a body's loops are known to end.
//!
//! This is the one check in the tree whose output is a verdict over a whole
//! record. The others answer a permission, whether a site lowers a certain
//! way; this one reads a whole record and, where its walk settles the
//! question, states [`Attributes::BOUNDED_LOOPS`] about it. That statement is
//! what a machine demanding bounded loops (kernel eBPF is the one) is placed
//! against.
//!
//! # Why the walk is needed at all
//!
//! A `.poly` image names which conditions each of its records satisfies. That
//! value carries no trust: whoever produced the image wrote it, and once the
//! image is a file it is bytes anyone rewrites at will. Taking it at its word
//! would let a forged bit put an unbounded body in the kernel, where the
//! loader stops it, so the claim is an offload *request* and this crate is
//! what turns a request into an answer. Where the two disagree the request
//! loses, because [`::polytime_core::placement::Demands::met_by`] reads the
//! walk's verdict alone.
//!
//! It follows that a build assembling no plugins offloads nothing. Nothing
//! walks the IR, so nothing is proved, so every machine that demands a
//! condition declines every record. Benchmarks assemble no plugins, so every
//! measurement runs free of any accelerator this crate would have had to
//! justify.
//!
//! # What this walk proves, and where it stops
//!
//! A transfer whose target is at or before the step that names it closes a
//! loop. This walk proves a record's loops end when it finds no such transfer:
//! every loop in the record is bounded because the record holds no loop. That
//! is the whole of what reading steps proves without a value analysis: to say
//! that a *counted* loop ends, something has to follow the register the
//! condition tests through every write that reaches it, and this walk follows
//! no register. Widening the verdict takes that analysis; a bigger table here
//! widens nothing.
//!
//! The verdict therefore errs in one direction alone. A record it declines
//! stays home even when its loops end; a record it accepts has no backward
//! transfer at all, which every later stage leaves standing. Recursion belongs
//! to another check: a call leaves the record, and how deep calls nest is a
//! ceiling a check enforces, so it stands with the checks here and stays out
//! of a machine's capabilities.
//!
//! # Why it is a [`Plugin`] as well as a [`Guard`]
//!
//! [`Plugin::transform`] is the one method handed the whole IR. A verdict
//! about the shape of a record comes from reading the record, since a site
//! sees one step, and reading the record is what `transform` does. What it
//! reads is remembered, and [`Guard::proven`] answers it afterwards without
//! naming an IR, which is exactly the split the two traits draw.
//!
//! Benchmark targets, `benches/` and `benchmarks/progressing` stay clear of
//! this crate in every form, because a measurement that carries a check
//! measures the check.

#![feature(macro_attr)]
#![no_std]

extern crate alloc;
extern crate std;

pub mod consts;
mod global;

use ::alloc::vec::Vec;
use ::clap::{ArgAction, Parser, builder::BoolishValueParser};
use ::core::cell::RefCell;
use ::polyasm_format::{
    ir::{Attributes, Program, Site},
    transfer::Landings,
};
use ::polytime_core::Result;
pub use ::polytime_core::plugin::{Guard, Plugin, Stop, Transforming};
use ::std::string::String;
use ::wasm_direct_core::primitive::ShortPrimitive;

/// The check that reads a record's transfers and answers whether it loops.
///
/// One type is both the declaration of what is tuned and the walk that reads
/// it, as every check in this tree is. The ledger it fills is behind a
/// [`RefCell`] because every trait method answers from `&self`: one check is
/// shared by a whole compilation and by both halves of a chain.
#[derive(Debug, Parser)]
#[command(next_help_heading = "PolyASM loops")]
pub struct LoopsPlugin {
    /// Whether this check states anything at all.
    ///
    /// Off declines every record, which is what a caller asks for to see what
    /// a build without the verdict does: every machine that demands bounded
    /// loops receives nothing. On is the ordinary case.
    #[arg(
        long = "loops-proved",
        env = "POLYTIME_LOOPS_PROVED",
        default_value_t = crate::consts::PROVED,
        action = ArgAction::Set,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        value_parser = BoolishValueParser::new(),
    )]
    pub proved: bool,

    /// The most jump-table arms this walk reads for one step.
    ///
    /// A table is the one operand the program sizes, so it is read into a
    /// buffer the caller bounds. A wider table declines its record, because a
    /// verdict that skipped arms would describe a body other than the one
    /// being placed.
    #[arg(
        long = "loops-max-table-arms",
        env = "POLYTIME_LOOPS_MAX_TABLE_ARMS",
        default_value_t = crate::consts::MAX_TABLE_ARMS,
    )]
    pub max_table_arms: usize,

    /// Which records this walk stated [`Attributes::BOUNDED_LOOPS`] about.
    ///
    /// Indexed by record ordinal, so answering is a bounds check and a read,
    /// with no search to run. `clap` skips it: it is what the walk filled,
    /// and a verdict comes from the walk alone.
    #[arg(skip)]
    proved_records: RefCell<Vec<bool>>,
}

impl Clone for LoopsPlugin {
    /// Copies the options and starts an empty ledger.
    ///
    /// A cloned check has proved nothing, because a verdict belongs to the
    /// program the walk read and a clone has read none yet. A derived clone
    /// would carry the ledger across and let a check answer about a record of
    /// some other program.
    #[inline]
    fn clone(&self) -> Self {
        Self::new(self.proved, self.max_table_arms)
    }
}

impl Default for LoopsPlugin {
    /// Proves every record its walk settles, with the declared table ceiling
    /// and an empty ledger.
    #[inline]
    fn default() -> Self {
        Self::new(crate::consts::PROVED, crate::consts::MAX_TABLE_ARMS)
    }
}

impl LoopsPlugin {
    /// Builds a check that states what `proved` says and reads tables up to
    /// `max_table_arms` arms wide.
    ///
    /// The ledger starts empty, because a check that has read no program has
    /// proved nothing. A constructor keeps the ledger out of a caller's hands:
    /// a verdict belongs to the walk that reached it, and one written from
    /// outside would be a claim again.
    #[inline]
    pub const fn new(proved: bool, max_table_arms: usize) -> Self {
        Self {
            proved,
            max_table_arms,
            proved_records: RefCell::new(Vec::new()),
        }
    }

    /// Forgets every verdict, so this check reads another program afresh.
    #[inline]
    pub fn reset(&self) {
        self.proved_records.borrow_mut().clear();
    }

    /// Whether one step transfers backwards, closing a loop.
    ///
    /// At or before, the step itself included: a step that transfers to
    /// itself is the tightest loop there is, and a walk that looked strictly
    /// backwards would call it forward progress.
    #[inline]
    const fn closes_a_loop(target: u32, index: u32) -> bool {
        target <= index
    }

    /// Whether one record's loops are shown to end by reading its transfers.
    ///
    /// Answers `false` the moment a backward transfer is found, and `false`
    /// for a step whose jump table is wider than this policy reads: an unread
    /// arm earns no forward verdict.
    #[::wasm_direct_core::tracing::instrument(
        name = "loops_bounded",
        level = Level::INFO,
        fields(record = ?record),
    )]
    pub fn bounded<Ir: Program + ?Sized>(&self, ir: &Ir, record: u32) -> bool {
        for index in 0..ir.length(record) {
            let Some(step) = ir.at(Site { record, index }) else {
                return false;
            };
            let closes = match step.landings() {
                Landings::None => false,
                Landings::One(target) => Self::closes_a_loop(target, index),
                Landings::Table(arms) => {
                    arms.len() > self.max_table_arms
                        || arms
                            .iter()
                            .flatten()
                            .any(|&target| Self::closes_a_loop(target, index))
                }
            };
            if closes {
                return false;
            }
        }
        true
    }

    /// Answers whether this check stated anything about one record.
    ///
    /// The inherent spelling of what [`Guard::proven`] reports, so a caller
    /// that wants the verdict without going through the trait reads the
    /// one ledger both answers come from.
    #[inline]
    pub fn proved_record(&self, record: u32) -> bool {
        self.proved_records
            .borrow()
            .get(record.to_usize())
            .copied()
            .unwrap_or(false)
    }
}

impl Guard for LoopsPlugin {
    #[inline]
    fn name(&self) -> ::polyasm_format::plugin::Role {
        ::polyasm_format::plugin::Role::Loops
    }

    /// Answers [`Attributes::BOUNDED_LOOPS`] for a record this walk proved.
    ///
    /// Empty for every other record, an unread program's records included.
    /// That answer keeps a placement honest: an unread program has nothing
    /// proved about it, and an unproved record and an unbounded one receive
    /// one answer here on purpose.
    #[inline]
    fn proven(&self, record: u32) -> Attributes {
        if self.proved_record(record) {
            Attributes::BOUNDED_LOOPS
        } else {
            Attributes::NONE
        }
    }
}

impl<Ir: Program + ?Sized> Plugin<Ir> for LoopsPlugin {
    /// Reads every record and remembers which of them hold no loop.
    ///
    /// The IR stays as it is. This is the write half only because it is the
    /// method handed the whole program: a verdict about the shape of a record
    /// comes from the whole record, and every other method here sees one
    /// site.
    ///
    /// `capabilities` stays unread. What a body's loops do is a property of
    /// the body, so the answer is the same whichever machine it is destined
    /// for, which is what makes one verdict usable against a whole slice of
    /// offers.
    #[::wasm_direct_core::tracing::instrument(
        name = "loops_transform",
        level = Level::INFO,
        err(Display),
    )]
    fn transform(&self, transforming: Transforming<'_, Ir>) -> Result<()> {
        let ir: &Ir = transforming.ir;
        let mut proved = self.proved_records.borrow_mut();
        proved.clear();
        if self.proved {
            proved.extend(
                (0..ir.records()).map(|record| self.bounded(ir, record)),
            );
        }
        Ok(())
    }
}
