//! The machine that writes down what it is directed.
//!
//! A backend is hardware-neutral, so what a reader checks it by is the sequence
//! of directives it issues. This machine turns that sequence into a value:
//! every `emit_*` call becomes a [`Directive`], and a reader names the one it
//! expects to be present or absent.
//!
//! What one directive says is **which registry row was directed**, because
//! that is what the emission trait carries: one method per row, and no method
//! taking a tag. A machine writing down an opcode number beside a family name
//! would be holding a second spelling of the instruction set, and the row's
//! own name is the whole of what a directive is.
//!
//! It answers a [`Capabilities`] the caller chose, so a backend is driven twice
//! against two machines and the difference in what it directed is the
//! difference the capability made. That is how a reader sees that a backend
//! branched on what a machine said.
//!
//! This module stands outside every feature. A `cfg` is branching, and
//! branching on a feature is what the rules of this tree forbid; an
//! unreferenced `pub` item costs a production image zero bytes, because the
//! linker drops every item left unreferenced.

extern crate alloc;

use alloc::vec::Vec;

use ::polyasm_format::{executable::Opcode, ir::Program, transfer};
use ::polytime_core::{
    Result,
    capability::Capabilities,
    environment::Environment,
    machine::{Called, Emitter, Forwarding, Labeled, Machine, Trapped},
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
    /// Exact symbolic operands issued by the backend.
    DataAddress(::polyasm_format::operands::DataAddress),
    /// Exact symbolic function address issued by the backend.
    FunctionAddress(::polyasm_format::operands::FunctionAddress),
    /// One complete private integer value snapshot.
    XSpill64(::polyasm_format::operands::XSpill64),
    /// One complete private integer value restoration.
    XRestore64(::polyasm_format::operands::XRestore64),
    /// The complete operands of `PacketDataLoad8Abs`, retained without
    /// reinterpreting them.
    PacketDataLoad8Abs(::polyasm_format::operands::PacketDataLoad8Abs),
    /// The complete operands of `PacketDataLoad16BeAbs`, retained without
    /// reinterpreting them.
    PacketDataLoad16BeAbs(::polyasm_format::operands::PacketDataLoad16BeAbs),
    /// The complete operands of `PacketDataLoad32BeAbs`, retained without
    /// reinterpreting them.
    PacketDataLoad32BeAbs(::polyasm_format::operands::PacketDataLoad32BeAbs),
    /// The complete operands of `PacketDataLoad8Ind`, retained without
    /// reinterpreting them.
    PacketDataLoad8Ind(::polyasm_format::operands::PacketDataLoad8Ind),
    /// The complete operands of `PacketDataLoad16BeInd`, retained without
    /// reinterpreting them.
    PacketDataLoad16BeInd(::polyasm_format::operands::PacketDataLoad16BeInd),
    /// The complete operands of `PacketDataLoad32BeInd`, retained without
    /// reinterpreting them.
    PacketDataLoad32BeInd(::polyasm_format::operands::PacketDataLoad32BeInd),
    /// The complete operands of `PacketMacLoad8Abs`, retained without
    /// reinterpreting them.
    PacketMacLoad8Abs(::polyasm_format::operands::PacketMacLoad8Abs),
    /// The complete operands of `PacketMacLoad16BeAbs`, retained without
    /// reinterpreting them.
    PacketMacLoad16BeAbs(::polyasm_format::operands::PacketMacLoad16BeAbs),
    /// The complete operands of `PacketMacLoad32BeAbs`, retained without
    /// reinterpreting them.
    PacketMacLoad32BeAbs(::polyasm_format::operands::PacketMacLoad32BeAbs),
    /// The complete operands of `PacketMacLoad8Ind`, retained without
    /// reinterpreting them.
    PacketMacLoad8Ind(::polyasm_format::operands::PacketMacLoad8Ind),
    /// The complete operands of `PacketMacLoad16BeInd`, retained without
    /// reinterpreting them.
    PacketMacLoad16BeInd(::polyasm_format::operands::PacketMacLoad16BeInd),
    /// The complete operands of `PacketMacLoad32BeInd`, retained without
    /// reinterpreting them.
    PacketMacLoad32BeInd(::polyasm_format::operands::PacketMacLoad32BeInd),
    /// The complete operands of `PacketNetworkLoad8Abs`, retained without
    /// reinterpreting them.
    PacketNetworkLoad8Abs(::polyasm_format::operands::PacketNetworkLoad8Abs),
    /// The complete operands of `PacketNetworkLoad16BeAbs`, retained without
    /// reinterpreting them.
    PacketNetworkLoad16BeAbs(
        ::polyasm_format::operands::PacketNetworkLoad16BeAbs,
    ),
    /// The complete operands of `PacketNetworkLoad32BeAbs`, retained without
    /// reinterpreting them.
    PacketNetworkLoad32BeAbs(
        ::polyasm_format::operands::PacketNetworkLoad32BeAbs,
    ),
    /// The complete operands of `PacketNetworkLoad8Ind`, retained without
    /// reinterpreting them.
    PacketNetworkLoad8Ind(::polyasm_format::operands::PacketNetworkLoad8Ind),
    /// The complete operands of `PacketNetworkLoad16BeInd`, retained without
    /// reinterpreting them.
    PacketNetworkLoad16BeInd(
        ::polyasm_format::operands::PacketNetworkLoad16BeInd,
    ),
    /// The complete operands of `PacketNetworkLoad32BeInd`, retained without
    /// reinterpreting them.
    PacketNetworkLoad32BeInd(
        ::polyasm_format::operands::PacketNetworkLoad32BeInd,
    ),
    /// The complete operands of `PacketDataStart`, retained without
    /// reinterpreting them.
    PacketDataStart(::polyasm_format::operands::PacketDataStart),
    /// The complete operands of `PacketDataEnd`, retained without
    /// reinterpreting them.
    PacketDataEnd(::polyasm_format::operands::PacketDataEnd),
    /// The complete operands of `PacketDataRange`, retained without
    /// reinterpreting them.
    PacketDataRange(::polyasm_format::operands::PacketDataRange),

    /// One registry row is directed.
    ///
    /// The row itself, apart from any family tag. `Fadd32` and `Xadd32` are two
    /// rows and two directives, and which register file each writes is the
    /// row's own answer, read directly.
    Directed {
        /// The registry row the machine was directed to spell.
        opcode: Opcode,
        /// What the row's transfer reaches, where its schema names one.
        ///
        /// The ordinal of the directed step for a branch and a jump, and the
        /// record entered for a direct call. [`Directive::target`] answers the
        /// first of those two and `None` for the second, because a record
        /// number names a record, apart from a position in this one.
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
    /// A stop one guard decided on.
    ///
    /// Apart from the `Trap` row's own directive, because a guard's stop is a
    /// site the backend decided to close, apart from every instruction the
    /// program spelled.
    Trap {
        /// Which stop, and the counter the closed site sits at.
        ///
        /// The pair the trait carries, kept as the pair, so the reason the
        /// guard gave and the counter each arrive by name.
        trapped: Trapped,
    },
}

impl Directive {
    /// Answers whether this directive reaches somewhere else in the body.
    ///
    /// Read off the row through [`::polyasm_format::transfer`], so a branch
    /// spelling added to the registry is carried with this file unchanged. An
    /// entry stands apart from these: a call reaches another record and comes
    /// back, and the number it carries is a record, apart from a position in
    /// this one.
    #[inline]
    pub const fn transfers(&self) -> bool {
        match self {
            Self::Directed { opcode, .. } => {
                transfer::branches(*opcode) || self.unconditional()
            }
            Self::DataAddress(..)
            | Self::FunctionAddress(..)
            | Self::Label { .. }
            | Self::Foreign { .. }
            | Self::Trap { .. }
            | Self::PacketDataLoad8Abs(..)
            | Self::PacketDataLoad16BeAbs(..)
            | Self::PacketDataLoad32BeAbs(..)
            | Self::PacketDataLoad8Ind(..)
            | Self::PacketDataLoad16BeInd(..)
            | Self::PacketDataLoad32BeInd(..)
            | Self::PacketMacLoad8Abs(..)
            | Self::PacketMacLoad16BeAbs(..)
            | Self::PacketMacLoad32BeAbs(..)
            | Self::PacketMacLoad8Ind(..)
            | Self::PacketMacLoad16BeInd(..)
            | Self::PacketMacLoad32BeInd(..)
            | Self::PacketNetworkLoad8Abs(..)
            | Self::PacketNetworkLoad16BeAbs(..)
            | Self::PacketNetworkLoad32BeAbs(..)
            | Self::PacketNetworkLoad8Ind(..)
            | Self::PacketNetworkLoad16BeInd(..)
            | Self::PacketNetworkLoad32BeInd(..)
            | Self::PacketDataStart(..)
            | Self::PacketDataEnd(..)
            | Self::XSpill64(..)
            | Self::XRestore64(..)
            | Self::PacketDataRange(..) => false,
        }
    }

    /// Answers whether this directive reaches somewhere else unconditionally.
    ///
    /// A jump reaching backwards is a loop that still checks its condition at
    /// its top, which is what separates a rotated loop from an unrotated
    /// one.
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
    /// A label names where the step after it sits; a label is apart from the
    /// steps, and the ordinals a transfer carries count steps alone.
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
            Self::DataAddress(..)
            | Self::FunctionAddress(..)
            | Self::Label { .. }
            | Self::Foreign { .. }
            | Self::Trap { .. }
            | Self::PacketDataLoad8Abs(..)
            | Self::PacketDataLoad16BeAbs(..)
            | Self::PacketDataLoad32BeAbs(..)
            | Self::PacketDataLoad8Ind(..)
            | Self::PacketDataLoad16BeInd(..)
            | Self::PacketDataLoad32BeInd(..)
            | Self::PacketMacLoad8Abs(..)
            | Self::PacketMacLoad16BeAbs(..)
            | Self::PacketMacLoad32BeAbs(..)
            | Self::PacketMacLoad8Ind(..)
            | Self::PacketMacLoad16BeInd(..)
            | Self::PacketMacLoad32BeInd(..)
            | Self::PacketNetworkLoad8Abs(..)
            | Self::PacketNetworkLoad16BeAbs(..)
            | Self::PacketNetworkLoad32BeAbs(..)
            | Self::PacketNetworkLoad8Ind(..)
            | Self::PacketNetworkLoad16BeInd(..)
            | Self::PacketNetworkLoad32BeInd(..)
            | Self::PacketDataStart(..)
            | Self::PacketDataEnd(..)
            | Self::XSpill64(..)
            | Self::XRestore64(..)
            | Self::PacketDataRange(..) => None,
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
    /// How many directives it took, the open and the close left out of the
    /// count.
    pub count: u32,
    /// What its close answered.
    pub bytes: usize,
}

/// A machine that writes down every directive instead of spelling one.
#[derive(Clone, Debug)]
pub struct RecordingMachine<const REGISTERS: usize> {
    /// What the machine being recorded for spells.
    pub capabilities: Capabilities,
    /// Every directive, in the order it is issued.
    pub directives: Vec<Directive>,
    /// The guest memory this machine hands out.
    pub linear: Vec<u8>,
    /// Every record opened and closed so far.
    pub opened: Vec<Opened>,
    /// The record now open, where one is.
    pub open: Option<Opening>,
    /// The register file this machine hands out.
    pub registers: [u64; REGISTERS],
    /// How many directed steps the record now open has taken.
    pub steps: u32,
    /// What every [`Machine::forwarded`] directive said, in the order it was
    /// said.
    ///
    /// Every one of them, absences included, because the directive is said at
    /// every step and the absences are what show that the walk clears the
    /// permission as often as it sets it, which is what makes the permission
    /// safe to hold in a field. The length of this beside the count of
    /// directed steps is what a reader reads to say so. The lifetime
    /// travels with the cell, because the directive carries it: the
    /// lifetime is how far the walk said the permission reaches, which is
    /// the half a machine learns from the walk alone.
    pub forwarded: Vec<Option<Forwarding>>,
}

/// The record a recorder has open, and where its directives began.
///
/// Named fields in place of a pair of `u32`. One is a record number and the
/// other an index into everything written down, they are the same type, and the
/// names are what tell them apart.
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
            forwarded: Vec::new(),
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

    /// Answers what every [`Machine::forwarded`] directive said.
    #[inline]
    pub fn forwarded(&self) -> &[Option<Forwarding>] {
        &self.forwarded
    }

    /// Answers how many of them named a cell.
    pub fn cells(&self) -> usize {
        self.forwarded.iter().filter(|cell| cell.is_some()).count()
    }

    /// Answers how many directives one record took.
    pub fn count(&self, record: u32) -> usize {
        self.record(record).map_or(0, <[Directive]>::len)
    }

    /// Answers how many directives of one record reach backwards.
    ///
    /// A rotated loop leaves exactly one, and it is a branch: an
    /// unconditional jump reaching backwards is a loop that still checks its
    /// condition at its top.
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

    /// Forgets everything written down, keeping what this machine spells.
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
/// The method names are the registry's own spelling behind `emit_`, outside
/// snake case by design: reading `emit_Xadd32` as the row `Xadd32` is the one
/// way to read it.
#[allow(non_snake_case)]
impl<const REGISTERS: usize> Emitter for RecordingMachine<REGISTERS> {
    /// The unit, because this machine holds its selection empty.
    ///
    /// The unit type is the truthful answer while [`Emitter::select`] and
    /// [`Emitter::finish`] stop: naming a real instruction here would say
    /// bytes come out of that pair, and none do. It becomes this target's own
    /// instruction when the lowering below moves into a selection.
    type Emit = ();

    /// The width of the register file this machine holds.
    ///
    /// The machine's own parameter, so the file it hands out through
    /// [`Environment::registers`] and the width stated here are one value and
    /// stay in step.
    const REGISTERS: usize = REGISTERS;

    ::polyasm_format::opcode_registry!(recorded_rows);

    /// Stops, because this machine selects no instruction.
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

    /// Stops, for the reason [`Emitter::select`] does here.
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

    /// Writes down what the walk said about a cell already in a register.
    ///
    /// Every call, absence and cell alike. What a real machine does with this
    /// is choose an operand; what a recorder does is keep the sequence, so a
    /// reader holds the walk to saying it once per step, at every step.
    #[inline]
    fn forwarded(&mut self, forwarding: Option<Forwarding>) {
        self.forwarded.push(forwarding);
    }

    /// Writes down a landing, and stops one that names the wrong step.
    ///
    /// A label names the ordinal of the step it stands before, and a transfer
    /// carries the same ordinals. A backend whose labels have drifted from
    /// its targets emits a body that lands in the wrong place, and it is
    /// cheaper to stop it here than to find it in the code a machine wrote.
    #[inline]
    fn emit_label(&mut self, labeled: Labeled) -> Result<()> {
        let Labeled { step } = labeled;
        (step == self.steps).then_some(()).ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.directives.push(Directive::Label { step });
        Ok(())
    }

    #[inline]
    fn emit_call_foreign(&mut self, called: Called) -> Result<()> {
        let Called { record, machine } = called;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Foreign { record, machine });
        Ok(())
    }

    #[inline]
    fn emit_trap(&mut self, trapped: Trapped) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Trap { trapped });
        Ok(())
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
    /// stopping.
    #[inline]
    fn upper_bound(
        &self,
        _bounding: ::polytime_core::machine::Bounding<'_, P>,
    ) -> usize {
        0
    }
}
