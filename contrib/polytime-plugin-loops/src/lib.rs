//! The check that decides whether a body's loops are known to end.
//!
//! This is the one check in the tree whose output is a *proof*. The others
//! answer a permission, whether a site can be lowered a certain way; this
//! one reads a whole record and, where it can, states
//! [`Attributes::BOUNDED_LOOPS`] about it. That statement is what a machine
//! demanding bounded loops (kernel eBPF is the one) is placed against.
//!
//! # Why a proof is needed at all
//!
//! A `.poly` image may say which conditions each of its records satisfies. That
//! value has no trust: whoever produced the image wrote it, and once the image
//! is a file it is bytes anyone may rewrite. Taking it at its word would mean a
//! forged bit puts an unbounded body in the kernel, where the loader refuses
//! it, so the claim is an offload *request* and this crate is what turns a
//! request into an answer. Where the two disagree the request loses, because
//! [`::polytime_core::placement::Demands::met_by`] reads only the proof.
//!
//! It follows that a build assembling no plugins offloads nothing. Nothing
//! walks the IR, so nothing is proved, so every machine that demands a
//! condition declines every record. Benchmarks assemble no plugins, which is
//! why a measurement never carries an accelerator this crate would have had
//! to justify.
//!
//! # What this walk actually proves, and what it does not
//!
//! A transfer whose target is at or before the step that names it closes a
//! loop. This walk proves a record's loops end when it finds no such transfer,
//! every loop in the record is bounded because there is no loop in it. That is
//! the whole of what reading steps proves without a value analysis: to say that
//! a *counted* loop ends, something would have to follow the register the
//! condition tests through every write that reaches it, and this walk follows
//! no register. Widening the verdict is that analysis and not a bigger table
//! here.
//!
//! The verdict is therefore conservative in one direction only. A record it
//! declines may well be fine and stays home; a record it accepts has no
//! backward transfer at all, which no later stage can contradict. Recursion is
//! not this check's: a call leaves the record, and how deep calls may nest is
//! a ceiling a check enforces, so it stands with the checks here and never in
//! a machine's capabilities.
//!
//! # Why it is a [`Plugin`] and not only a [`Guard`]
//!
//! [`Plugin::transform`] is the only method that is handed the whole IR. A
//! verdict about the shape of a record cannot be reached at a site, because a
//! site sees one step; it is reached by reading the record, which is what
//! `transform` does. What it reads is remembered, and [`Guard::proven`] answers
//! it afterwards without naming an IR, which is exactly the split the two
//! traits draw.
//!
//! Never linked into a benchmark, in any form. No bench target may name this
//! crate, no `benches` directory may reference it, and it must stay out of
//! `benchmarks/progressing` entirely. A measurement that carries a check is
//! measuring the check.

#![no_std]

extern crate alloc;
extern crate std;

use ::alloc::vec::Vec;
use ::clap::{ArgAction, Parser, builder::BoolishValueParser};
use ::core::cell::RefCell;
use ::polyasm_format::{
    ir::{Attributes, Program, Site},
    transfer::Landings,
};
use ::polytime_core::Result;
pub use ::polytime_core::plugin::{Guard, Plugin, Refusal, Transforming};
use ::std::string::String;
use ::wasm_direct_core::primitive::ShortPrimitive;

/// The check that reads a record's transfers and answers whether it loops.
///
/// One type is both the declaration of what can be tuned and the walk that
/// reads it, as every check in this tree is. The ledger it fills is behind a
/// [`RefCell`] because every trait method answers from `&self`: one check is
/// shared by a whole compilation and by both halves of a chain.
#[derive(Debug, Parser)]
#[command(next_help_heading = "PolyASM loops")]
pub struct LoopsPlugin {
    /// Whether this check states anything at all.
    ///
    /// Off means every record is declined, which is what a caller asks for
    /// when it wants to see what a build with no proof does: nothing is
    /// offloaded to a machine that demands one. On is the ordinary case.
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

    /// The most jump-table arms this walk will read for one step.
    ///
    /// A table is the one operand that is the program's to size, so it is read
    /// into a buffer the caller bounds. A table wider than this is not read
    /// further and the record is declined, because a proof that skipped arms
    /// would be a proof about a body that is not the one being placed.
    #[arg(
        long = "loops-max-table-arms",
        env = "POLYTIME_LOOPS_MAX_TABLE_ARMS",
        default_value_t = crate::consts::MAX_TABLE_ARMS,
    )]
    pub max_table_arms: usize,

    /// Which records this walk stated [`Attributes::BOUNDED_LOOPS`] about.
    ///
    /// Indexed by record ordinal, so answering is a bounds check and a read,
    /// with no search to run. Not an argument: it is what the walk filled, and
    /// `clap` is told to skip it because no caller states a verdict.
    #[arg(skip)]
    proved_records: RefCell<Vec<bool>>,
}

impl Clone for LoopsPlugin {
    /// Copies the options and not the ledger.
    ///
    /// A cloned check has proved nothing, because a verdict belongs to the
    /// program the walk read and a clone has not read one. Deriving this would
    /// have carried the ledger across, which would let a check answer about a
    /// record of some other program.
    #[inline]
    fn clone(&self) -> Self {
        Self {
            proved: self.proved,
            max_table_arms: self.max_table_arms,
            proved_records: RefCell::new(Vec::new()),
        }
    }
}

impl Default for LoopsPlugin {
    /// Proves what it can, with the declared table ceiling and no verdict yet.
    #[inline]
    fn default() -> Self {
        Self {
            proved: crate::consts::PROVED,
            max_table_arms: crate::consts::MAX_TABLE_ARMS,
            proved_records: RefCell::new(Vec::new()),
        }
    }
}

impl LoopsPlugin {
    /// Reads a check that states what `proved` says, reading tables that wide.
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

    /// Reads the policy out of the environment the build is started under.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "loops_from_env",
        level = tracing::Level::INFO,
        skip(),
    ))]
    #[inline]
    pub fn from_env() -> Self {
        <Self as Parser>::parse_from([env!("CARGO_PKG_NAME")])
    }

    /// Forgets every verdict, so this check may read another program.
    #[inline]
    pub fn reset(&self) {
        self.proved_records.borrow_mut().clear();
    }

    /// Whether one step transfers backwards, closing a loop.
    ///
    /// At or before, not before: a step that transfers to itself is the
    /// tightest loop there is, and a walk that only looked strictly backwards
    /// would call it forward progress.
    #[inline]
    const fn closes_a_loop(target: u32, index: u32) -> bool {
        target <= index
    }

    /// Whether one record's loops are shown to end by reading its transfers.
    ///
    /// Answers `false` the moment a backward transfer is found, and `false`
    /// for a step whose jump table is wider than this policy reads: an arm
    /// that is not looked at cannot be said to go forward.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "loops_bounded",
        level = tracing::Level::INFO,
        skip(self, ir),
    ))]
    pub fn bounded<Ir: Program + ?Sized>(&self, ir: &Ir, record: u32) -> bool {
        for index in 0..ir.length(record) {
            let Some(step) = ir.at(Site { record, index }) else {
                return false;
            };
            match step.landings() {
                Landings::None => {}
                Landings::One(target) => {
                    if Self::closes_a_loop(target, index) {
                        return false;
                    }
                }
                Landings::Table(arms) => {
                    if arms.len() > self.max_table_arms {
                        return false;
                    }
                    if arms.iter().any(|arm| {
                        arm.is_some_and(|target| {
                            Self::closes_a_loop(target, index)
                        })
                    }) {
                        return false;
                    }
                }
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
        usize::try_from(record).is_ok_and(|index| {
            self.proved_records
                .borrow()
                .get(index)
                .copied()
                .unwrap_or(false)
        })
    }
}

impl Guard for LoopsPlugin {
    #[inline]
    fn name(&self) -> ::polyasm_format::plugin::Role {
        ::polyasm_format::plugin::Role::Loops
    }

    /// Answers [`Attributes::BOUNDED_LOOPS`] for a record this walk proved.
    ///
    /// Empty for every other record, including every record of a program this
    /// check is never handed. That is the answer that keeps a placement
    /// honest: an unread program is proved nothing about, and "not
    /// proved" and "cannot" are one answer here on purpose.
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
    /// Reads every record and remembers which of them have no loop.
    ///
    /// The IR is not changed. This is the write half only because it is the
    /// method that is handed the whole program: a verdict about the shape of a
    /// record cannot be reached from a site that sees one step, and every
    /// other method here sees one site.
    ///
    /// `capabilities` is not read. What a body's loops do is a property of the
    /// body, so the answer is the same whichever machine it is destined for,
    /// which is what makes one verdict usable against a whole slice of offers.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "loops_transform",
        level = tracing::Level::INFO,
        skip(self, transforming),
        err(Display),
    ))]
    fn transform(&self, transforming: Transforming<'_, Ir>) -> Result<()> {
        let Transforming {
            ir,
            capabilities: _,
        } = transforming;
        let records = ir.records();
        let mut proved = self.proved_records.borrow_mut();
        proved.clear();
        let Ok(count) = usize::try_from(records) else {
            return Ok(());
        };
        proved.resize(count, false);
        if !self.proved {
            return Ok(());
        }
        for record in 0..records {
            let bounded = self.bounded(ir, record);
            if let Some(slot) = proved.get_mut(record.to_usize()) {
                *slot = bounded;
            }
        }
        Ok(())
    }
}

pub mod consts;
mod global;
