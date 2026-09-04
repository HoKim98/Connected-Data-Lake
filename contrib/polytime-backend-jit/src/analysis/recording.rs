//! The machine that writes down what it is directed.
//!
//! A backend is hardware-neutral, so what it can be tested on is the sequence
//! of directives it issues and nothing else. This machine turns that sequence
//! into a value: every `emit_*` call becomes a [`Directive`], and a test
//! names the one it expected to be there or not to be.
//!
//! What one directive says is **which registry row was directed**, because
//! that is what the emission trait carries: one method per row, and no method
//! taking a tag. A machine writing down an opcode number beside a family name
//! would be holding a second spelling of the instruction set, and the row's
//! own name is the whole of what a directive is.
//!
//! It answers a [`Capabilities`] the caller chose, so a backend can be driven
//! twice against two machines and the difference in what it directed is the
//! difference the capability made. That is the only way to test that a
//! backend branched on what a machine said rather than on what it assumed.
//!
//! This module is not behind a feature and must not be put behind one. A
//! `cfg` is branching, and branching on a feature is what the rules of this
//! tree forbid; an unreferenced `pub` item costs a production image nothing,
//! because nothing references it and the linker drops it.

extern crate alloc;

use alloc::vec::Vec;

use ::polyasm_format::{bank::Bank, executable::Opcode, ir::Program, transfer};
use ::polytime_core::{
    Result,
    capability::Capabilities,
    environment::Environment,
    machine::{Called, Emitter, Machine, Trapped},
    placement::Placed,
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{Primitive, ShortPrimitive},
};

use crate::rows::recorded_rows;

/// One directive a backend issued.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Directive {
    /// One registry row is directed.
    ///
    /// The row and not a family with a tag beside it. `Fadd32` and `Xadd32`
    /// are two rows and two directives, and which register file each writes is
    /// the row's own answer rather than something a reader of this has to
    /// reconstruct.
    Directed {
        /// The registry row the machine was directed to spell.
        opcode: Opcode,
        /// What the row's transfer reaches, where its schema names one.
        ///
        /// The ordinal of the directed step for a branch and a jump, and the
        /// record entered for a direct call. [`Directive::target`] answers the
        /// first of those two and nothing for the second, because a record
        /// number is not a position in this record.
        reached: Option<u32>,
    },
    /// A step something transfers to is named.
    Label {
        /// The directed step the next directive is.
        step: u32,
    },
    /// A call of a record that is placed on another machine.
    Foreign {
        /// The record entered.
        record: u32,
        /// Where the placement put it.
        machine: Placed,
    },
    /// A refusal one guard decided on.
    ///
    /// Apart from the `Trap` row's own directive, because a guard's refusal is
    /// a site the backend decided to close and never an instruction the
    /// program spelled.
    Trap {
        /// Which refusal, and the counter the closed site sits at.
        ///
        /// The pair the trait carries, kept as the pair. It stood here as a
        /// `u32` beside a `u32`: the reason arrived as a number an option
        /// held rather than the reason the guard gave, and the two fields
        /// were the same type with nothing between them but the order.
        trapped: Trapped,
    },
}

impl Directive {
    /// Answers whether this directive reaches somewhere else in the body.
    ///
    /// Read off the row through [`::polyasm_format::transfer`] rather than off
    /// a list written here, so a branch spelling added to the registry is
    /// carried without a word. An entry is not one of these: a call reaches
    /// another record and comes back, and the number it carries is a record
    /// and not a position in this one.
    #[inline]
    pub const fn transfers(&self) -> bool {
        match self {
            Self::Directed { opcode, .. } => {
                transfer::branches(*opcode) || self.unconditional()
            }
            Self::Label { .. } | Self::Foreign { .. } | Self::Trap { .. } => {
                false
            }
        }
    }

    /// Answers whether this directive reaches somewhere else with no test.
    ///
    /// A jump reaching backwards is a loop still tested at its top, which is
    /// what separates a rotated loop from one that is not.
    #[inline]
    pub const fn unconditional(&self) -> bool {
        matches!(
            self,
            Self::Directed {
                opcode: Opcode::Jump,
                ..
            }
        )
    }

    /// Answers whether this directive is one of the record's directed steps.
    ///
    /// A label names where the step after it sits; it is not one, and the
    /// ordinals a transfer carries count only steps.
    #[inline]
    pub const fn steps(&self) -> bool {
        !matches!(self, Self::Label { .. })
    }

    /// Answers the directed step one transfer reaches.
    #[inline]
    pub const fn target(&self) -> Option<u32> {
        if !self.transfers() {
            return None;
        }
        match self {
            Self::Directed { reached, .. } => *reached,
            Self::Label { .. } | Self::Foreign { .. } | Self::Trap { .. } => {
                None
            }
        }
    }
}

/// Where one record's directives sit in what is written down.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    /// The record opened.
    pub record: u32,
    /// Where its first directive sits.
    pub first: u32,
    /// How many directives it took, not counting the open and the close.
    pub count: u32,
    /// What its close answered.
    pub bytes: usize,
}

/// One row being written down, and where its transfer went.
///
/// The pair [`Directive::Directed`] carries, taken as the pair rather than as
/// two values in an order nothing states. It stood as `opcode` beside an
/// `Option<u32>` in a method every one of the registry's rows calls, which is
/// one order six hundred and eighty-five call sites had to agree on.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Reaching {
    /// The registry row being written down.
    pub opcode: Opcode,
    /// What the row's transfer reaches, where its schema names one.
    pub reached: Option<u32>,
}

/// A machine that writes down every directive instead of spelling one.
#[derive(Clone, Debug)]
pub struct RecordingMachine<const REGISTERS: usize> {
    /// What the machine being recorded for can spell.
    pub capabilities: Capabilities,
    /// Every directive, in the order it is issued.
    pub directives: Vec<Directive>,
    /// The guest memory this machine hands out.
    pub linear: Vec<u8>,
    /// Every record that has been opened and closed.
    pub opened: Vec<Opened>,
    /// The record now open, where one is.
    pub open: Option<Opening>,
    /// The register file this machine hands out.
    pub registers: [u64; REGISTERS],
    /// How many directed steps the record now open has taken.
    pub steps: u32,
}

/// The record a recorder has open, and where its directives began.
///
/// Named fields and not a pair of `u32`. One is a record number and the other
/// an index into everything written down, they are the same type, and the
/// only thing that told them apart was the order they were built in.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Opening {
    /// The record that is open.
    pub record: u32,
    /// Where its first directive sits in what is written down.
    pub first: u32,
}

impl<const REGISTERS: usize> Default for RecordingMachine<REGISTERS> {
    /// A recorder that has written nothing, for a machine that spells
    /// nothing and holds no memory.
    ///
    /// Written out rather than derived because the register file is wider
    /// than the array lengths `Default` is written for. It stands where a
    /// `new` did: a caller names the fields it chooses and the rest are what
    /// a recorder starts empty of.
    #[inline]
    fn default() -> Self {
        Self {
            capabilities: Capabilities::default(),
            directives: Vec::new(),
            linear: Vec::new(),
            opened: Vec::new(),
            open: None,
            registers: [0; REGISTERS],
            steps: 0,
        }
    }
}

impl<const REGISTERS: usize> RecordingMachine<REGISTERS> {
    /// Answers every directive, in the order it is issued.
    #[inline]
    pub fn directives(&self) -> &[Directive] {
        &self.directives
    }

    /// Answers every record that is opened, in the order it is opened.
    #[inline]
    pub fn opened(&self) -> &[Opened] {
        &self.opened
    }

    /// Answers one record's directives, without its open and its close.
    pub fn record(&self, record: u32) -> Option<&[Directive]> {
        let opened =
            self.opened.iter().find(|opened| opened.record == record)?;
        let first = opened.first.to_usize();
        self.directives.get(first..first + opened.count.to_usize())
    }

    /// Answers how many directives one record took.
    pub fn count(&self, record: u32) -> usize {
        self.record(record).map_or(0, <[Directive]>::len)
    }

    /// Answers how many directives of one record reach backwards.
    ///
    /// A rotated loop leaves exactly one, and it is a branch: an
    /// unconditional jump reaching backwards is a loop still tested at its
    /// top.
    pub fn backedges(&self, record: u32) -> usize {
        self.steps_of(record)
            .into_iter()
            .enumerate()
            .filter(|(at, directive)| {
                directive
                    .target()
                    .is_some_and(|target| target.to_usize() <= *at)
            })
            .count()
    }

    /// Answers how many unconditional transfers of one record reach
    /// backwards.
    pub fn unconditional_backedges(&self, record: u32) -> usize {
        self.steps_of(record)
            .into_iter()
            .enumerate()
            .filter(|(at, directive)| {
                directive.unconditional()
                    && directive
                        .target()
                        .is_some_and(|target| target.to_usize() <= *at)
            })
            .count()
    }

    /// Forgets everything written down, keeping what this machine can do.
    pub fn forget(&mut self) {
        self.directives.clear();
        self.opened.clear();
        self.open = None;
        self.steps = 0;
    }

    /// Answers one record's directed steps, without its labels.
    ///
    /// A transfer's target is an ordinal over these, so this is the sequence
    /// an ordinal indexes.
    pub fn steps_of(&self, record: u32) -> Vec<Directive> {
        self.record(record).map_or_else(Vec::new, |body| {
            body.iter()
                .filter(|directive| directive.steps())
                .copied()
                .collect()
        })
    }

    /// Writes one registry row down, and refuses one this machine cannot
    /// spell.
    ///
    /// The one place every row's method lands, so what a capability refuses is
    /// stated once rather than once per row. Which rows a machine with no
    /// vector unit refuses is read off the registry's own bank list and never
    /// off a list of vector spellings kept here: a row naming the vector file
    /// in any slot is a vector step whatever it computes.
    #[inline]
    fn directed(&mut self, named: &Reaching) -> Result<()> {
        let &Reaching { opcode, reached } = named;
        if self.capabilities.vector_bytes().is_none()
            && opcode
                .banks()
                .slots()
                .iter()
                .flatten()
                .any(|bank| matches!(bank, Bank::Vector))
        {
            bail!(Unsupported, "this machine spells no vector step")
        }
        self.push(Directive::Directed { opcode, reached })
    }

    #[inline]
    fn push(&mut self, directive: Directive) -> Result<()> {
        if self.open.is_none() {
            bail!(InvalidInput, "a directive arrived with no record open")
        }
        if directive.steps() {
            self.steps += 1;
        }
        self.directives.push(directive);
        Ok(())
    }
}

impl<const REGISTERS: usize> Environment for RecordingMachine<REGISTERS> {
    #[inline]
    fn capabilities(&self) -> Capabilities {
        self.capabilities
    }

    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        &mut self.linear
    }

    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    fn enter(&mut self, record: u32) -> Result<u32> {
        if self.record(record).is_none() {
            bail!(NotFound, "nothing is ever directed for that record")
        }
        Ok(0)
    }

    fn call(
        &mut self,
        _calling: ::polytime_core::environment::Calling<'_>,
    ) -> Result<usize> {
        Ok(0)
    }
}

/// Every row of the registry, written down as the row it is.
///
/// The method names are the registry's own spelling behind `emit_`, which is
/// not snake case and is not meant to be: reading `emit_Xadd32` as the row
/// `Xadd32` is the one way to read it.
#[allow(non_snake_case)]
impl<const REGISTERS: usize> Emitter for RecordingMachine<REGISTERS> {
    /// Nothing, because this machine has not been given a selection yet.
    ///
    /// The unit type is the truthful answer while [`Emitter::select`] and
    /// [`Emitter::finish`] refuse: naming a real instruction here would say
    /// bytes come out of that pair, and none do. It becomes this target's own
    /// instruction when the lowering below moves into a selection.
    type Emit = ();

    /// The width of the register file this machine holds.
    ///
    /// The machine's own parameter, so the file it hands out through
    /// [`Environment::registers`] and the width stated here are one value
    /// and cannot drift apart.
    const REGISTERS: usize = REGISTERS;

    ::polyasm_format::opcode_registry!(recorded_rows);

    /// Refuses, because this machine selects no instruction.
    ///
    /// It writes down what it is directed and nothing else, so a body that
    /// answered a count would say instructions come out of a machine that
    /// spells none.
    #[inline]
    fn select(
        &self,
        _selecting: ::polytime_core::machine::Selecting<'_, '_, Self::Emit>,
    ) -> Result<usize> {
        bail!(Unsupported, "a recorder selects no instruction")
    }

    /// Refuses, for the reason [`Emitter::select`] does here.
    #[inline]
    fn finish(
        &self,
        _finishing: ::polytime_core::machine::Finishing<'_, Self::Emit>,
    ) -> Result<usize> {
        bail!(Unsupported, "a recorder writes no byte")
    }

    fn open(&mut self, record: u32) -> Result<()> {
        if self.open.is_some() {
            bail!(InvalidInput, "a record opened while one is open")
        }
        let Some(first) = u32::try_from_usize(self.directives.len()) else {
            bail!(OutOfMemory, "more directives than the numbering can name")
        };
        self.open = Some(Opening { record, first });
        self.steps = 0;
        Ok(())
    }

    fn close(&mut self) -> Result<usize> {
        let Some(Opening { record, first }) = self.open.take() else {
            bail!(InvalidInput, "a record closed with none open")
        };
        let Some(count) = u32::try_from_usize(self.directives.len())
            .and_then(|written| written.checked_sub(first))
        else {
            bail!(InvalidData, "a record closed before where it opened")
        };
        self.opened.push(Opened {
            record,
            first,
            count,
            bytes: count.to_usize(),
        });
        Ok(count.to_usize())
    }

    /// Writes down a landing, and refuses one that names the wrong step.
    ///
    /// A label names the ordinal of the step it stands before, and a transfer
    /// carries the same ordinals. A backend whose labels have drifted from
    /// its targets emits a body that lands in the wrong place, and it is
    /// cheaper to refuse it here than to find it in the code a machine wrote.
    #[inline]
    fn emit_label(&mut self, step: u32) -> Result<()> {
        if step != self.steps {
            bail!(
                InvalidInput,
                "a label names a step other than the one it stands before"
            )
        }
        self.push(Directive::Label { step })
    }

    #[inline]
    fn emit_call_foreign(&mut self, called: Called) -> Result<()> {
        let Called { record, machine } = called;
        self.push(Directive::Foreign { record, machine })
    }

    #[inline]
    fn emit_trap(&mut self, trapped: Trapped) -> Result<()> {
        self.push(Directive::Trap { trapped })
    }
}

/// This machine walks the program it is handed, and nothing else here reads
/// one.
impl<P: Program + ?Sized, const REGISTERS: usize> Machine<P>
    for RecordingMachine<REGISTERS>
{
    /// No emits, which is what a machine that selects nothing produces.
    ///
    /// A caller sizing a buffer from this lends nothing, which is exactly
    /// right until [`Emitter::select`] answers instructions rather than
    /// refusing.
    #[inline]
    fn upper_bound(
        &self,
        _bounding: ::polytime_core::machine::Bounding<'_, P>,
    ) -> usize {
        0
    }
}
