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
    /// How many directives it took, not counting the open and the close.
    pub count: u32,
    /// What its close answered.
    pub bytes: usize,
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
    /// What every [`Machine::forwarded`] directive said, in the order it was
    /// said.
    ///
    /// Every one of them, absences included, because the directive is said at
    /// every step and a recorder that wrote down only the cells would answer
    /// nothing about the thing that makes the permission safe to hold in a
    /// field: that the walk clears it as often as it sets it. The length of
    /// this beside the count of directed steps is what a test reads to say so.
    /// The lifetime travels with the cell, because the directive carries it:
    /// a recorder that kept the cell alone would answer nothing about how far
    /// the walk said the permission reaches, which is the half a machine
    /// cannot supply for itself.
    pub forwarded: Vec<Option<Forwarding>>,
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

    #[inline]
    fn emit_Nop(
        &mut self,
        operands: &::polyasm_format::operands::carried::Nop<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Nop,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Ret(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ret<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Ret,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Call(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Call,
            reached: Some(operands.record),
        });
        Ok(())
    }

    #[inline]
    fn emit_Call1(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call1<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Call1,
            reached: Some(operands.record),
        });
        Ok(())
    }

    #[inline]
    fn emit_Call2(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call2<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Call2,
            reached: Some(operands.record),
        });
        Ok(())
    }

    #[inline]
    fn emit_Call3(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call3<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Call3,
            reached: Some(operands.record),
        });
        Ok(())
    }

    #[inline]
    fn emit_Call4(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call4<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Call4,
            reached: Some(operands.record),
        });
        Ok(())
    }

    #[inline]
    fn emit_CallIndirect(
        &mut self,
        operands: &::polyasm_format::operands::carried::CallIndirect<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::CallIndirect,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Jump(
        &mut self,
        operands: &::polyasm_format::operands::carried::Jump<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Jump,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIf(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIf<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIf,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfNot(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfNot<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfNot,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXeq32,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXneq32,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXslt32,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXslteq32,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXult32,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXulteq32,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXsgt32,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXsgteq32,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXugt32,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXugteq32,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXsgt64,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXsgteq64,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXugt64,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXugteq64,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXeq64,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXneq64,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXslt64,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXslteq64,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXult64,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXulteq64,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32I8<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXeq32I8,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32I32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXeq32I32,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32I8<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXneq32I8,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32I32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXneq32I32,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32I8<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXslt32I8,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32I32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXslt32I32,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32I8<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXsgt32I8,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32I32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXsgt32I32,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32I8<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXslteq32I8,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32I32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXslteq32I32,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32I8<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXsgteq32I8,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32I32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXsgteq32I32,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32U8<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXult32U8,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32U32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXult32U32,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32U8<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXulteq32U8,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32U32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXulteq32U32,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32U8<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXugt32U8,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32U32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXugt32U32,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32U8<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXugteq32U8,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32U32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXugteq32U32,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64I8<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXeq64I8,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64I32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXeq64I32,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64I8<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXneq64I8,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64I32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXneq64I32,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64I8<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXslt64I8,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64I32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXslt64I32,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64I8<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXsgt64I8,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64I32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXsgt64I32,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64I8<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXslteq64I8,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64I32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXslteq64I32,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64I8<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXsgteq64I8,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64I32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXsgteq64I32,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64U8<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXult64U8,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64U32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXult64U32,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64U8<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXulteq64U8,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64U32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXulteq64U32,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64U8<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXugt64U8,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64U32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXugt64U32,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64U8<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXugteq64U8,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64U32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrIfXugteq64U32,
            reached: Some(operands.target),
        });
        Ok(())
    }

    #[inline]
    fn emit_BrTable32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrTable32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BrTable32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XSpill64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSpill64<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::XSpill64(*operands));
        Ok(())
    }

    #[inline]
    fn emit_XRestore64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRestore64<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::XRestore64(*operands));
        Ok(())
    }

    #[inline]
    fn emit_Xmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmov<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xmov,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xzero(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xzero<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xzero,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xone(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xone<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xone,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xconst8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xconst8,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xconst16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst16<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xconst16,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xconst32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xconst32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xconst64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xconst64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xadd32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xadd32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32U8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xadd32U8,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xadd32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32U32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xadd32U32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xadd64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xadd64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64U8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xadd64U8,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xadd64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64U32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xadd64U32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xmadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmadd32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xmadd32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xmadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmadd64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xmadd64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xsub32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xsub32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xsub32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32U8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xsub32U8,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xsub32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32U32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xsub32U32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xsub64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xsub64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xsub64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64U8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xsub64U8,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xsub64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64U32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xsub64U32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XMul32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMul32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XMul32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xmul32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul32S8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xmul32S8,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xmul32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul32S32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xmul32S32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XMul64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMul64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XMul64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xmul64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul64S8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xmul64S8,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xmul64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul64S32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xmul64S32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xctz32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xctz32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xctz32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xctz64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xctz64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xctz64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xclz32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xclz32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xclz32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xclz64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xclz64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xclz64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xpopcnt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpopcnt32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xpopcnt32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xpopcnt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpopcnt64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xpopcnt64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xlowbits32U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xlowbits32U6<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xlowbits32U6,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xlowbits64U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xlowbits64U6<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xlowbits64U6,
            reached: None,
        });
        Ok(())
    }

    /// Adds an unsigned constant into the cell it reads it out of.
    #[inline]
    fn emit_Xacc32U32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xacc32U32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xacc32U32,
            reached: None,
        });
        Ok(())
    }

    /// Adds an unsigned constant into the whole cell it reads it out of.
    #[inline]
    fn emit_Xacc64U32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xacc64U32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xacc64U32,
            reached: None,
        });
        Ok(())
    }

    /// Masks the cell it reads it out of with an unsigned constant.
    #[inline]
    fn emit_Xand32U32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xand32U32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xand32U32,
            reached: None,
        });
        Ok(())
    }

    /// Masks the whole cell it reads it out of with an unsigned constant.
    #[inline]
    fn emit_Xand64U32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xand64U32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xand64U32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XaddBrIfXneq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XaddBrIfXneq32I32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XaddBrIfXneq32I32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XaddBrIfXneq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XaddBrIfXneq64I32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XaddBrIfXneq64I32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xrotl32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotl32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xrotl32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xrotl64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotl64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xrotl64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xrotr32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotr32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xrotr32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xrotr64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotr64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xrotr64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xshl32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xshl32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xshr32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xshr32S,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xshr32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xshr32U,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xshl64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xshl64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xshr64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xshr64S,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xshr64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xshr64U,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xshl32U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl32U6<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xshl32U6,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xshr32SU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32SU6<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xshr32SU6,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xshr32UU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32UU6<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xshr32UU6,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xshl64U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl64U6<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xshl64U6,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xshr64SU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64SU6<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xshr64SU6,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xshr64UU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64UU6<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xshr64UU6,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xneg32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneg32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xneg32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xneg64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneg64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xneg64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xeq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xeq64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xeq64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneq64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xneq64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xslt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslt64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xslt64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xslteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslteq64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xslteq64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xult64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xult64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xult64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xulteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xulteq64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xulteq64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xeq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xeq32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xeq32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneq32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xneq32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xslt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslt32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xslt32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xslteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslteq32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xslteq32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xult32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xult32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xult32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xulteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xulteq32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xulteq32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xsgt32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xsgt32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xsgt32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xsgteq32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xsgteq32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xsgteq32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xugt32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xugt32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xugt32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xugteq32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xugteq32<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xugteq32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xsgt64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xsgt64<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xsgt64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xsgteq64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xsgteq64<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xsgteq64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xugt64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xugt64<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xugt64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xugteq64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xugteq64<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xugteq64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32O32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad8U32O32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32O32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad8S32O32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32O32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad16LeU32O32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32O32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad16LeS32O32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad32LeO32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad64LeO32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore8O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8O32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore8O32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore16LeO32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore32LeO32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore64LeO32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32Z<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad8U32Z,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32Z<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad8S32Z,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32Z<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad16LeU32Z,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32Z<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad16LeS32Z,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad32LeZ,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad64LeZ,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore8Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8Z<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore8Z,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore16LeZ,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore32LeZ,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore64LeZ,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad8U32G32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad8S32G32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad16LeU32G32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad16LeS32G32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad32LeG32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad64LeG32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore8G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore8G32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore16LeG32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore32LeG32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore64LeG32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad8U32G32Bne,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad8S32G32Bne,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad16LeU32G32Bne,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad16LeS32G32Bne,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad32LeG32Bne,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad64LeG32Bne,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore8G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore8G32Bne,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore16LeG32Bne,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore32LeG32Bne,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore64LeG32Bne,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_PushFrame(
        &mut self,
        operands: &::polyasm_format::operands::carried::PushFrame<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::PushFrame,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_PopFrame(
        &mut self,
        operands: &::polyasm_format::operands::carried::PopFrame<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::PopFrame,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_PushFrameSave(
        &mut self,
        operands: &::polyasm_format::operands::carried::PushFrameSave<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::PushFrameSave,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_PopFrameRestore(
        &mut self,
        operands: &::polyasm_format::operands::carried::PopFrameRestore<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::PopFrameRestore,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_StackAlloc32(
        &mut self,
        operands: &::polyasm_format::operands::carried::StackAlloc32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::StackAlloc32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_StackFree32(
        &mut self,
        operands: &::polyasm_format::operands::carried::StackFree32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::StackFree32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Zext8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Zext8,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Zext16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext16<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Zext16,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Zext32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Zext32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Sext8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Sext8,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Sext16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext16<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Sext16,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Sext32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Sext32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XAbs32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XAbs32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XAbs32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XAbs64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XAbs64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XAbs64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XDiv32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv32S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XDiv32S,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XDiv64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XDiv64S,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XDiv32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv32U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XDiv32U,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XDiv64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XDiv64U,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XRem32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem32S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XRem32S,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XRem64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XRem64S,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XRem32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem32U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XRem32U,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XRem64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XRem64U,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XBand32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBand32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XBand32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xband32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband32S8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xband32S8,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xband32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband32S32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xband32S32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XBand64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBand64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XBand64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xband64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband64S8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xband64S8,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xband64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband64S32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xband64S32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XBor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBor32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XBor32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xbor32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor32S8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xbor32S8,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xbor32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor32S32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xbor32S32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XBor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBor64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XBor64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xbor64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor64S8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xbor64S8,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xbor64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor64S32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xbor64S32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XBxor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBxor32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XBxor32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xbxor32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor32S8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xbxor32S8,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xbxor32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor32S32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xbxor32S32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XBxor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBxor64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XBxor64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xbxor64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor64S8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xbxor64S8,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xbxor64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor64S32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xbxor64S32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XBnot32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBnot32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XBnot32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XBnot64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBnot64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XBnot64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xmin32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin32U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xmin32U,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xmin32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin32S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xmin32S,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xmax32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax32U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xmax32U,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xmax32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax32S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xmax32S,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xmin64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xmin64U,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xmin64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xmin64S,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xmax64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xmax64U,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xmax64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xmax64S,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XSelect32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSelect32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XSelect32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XSelect64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSelect64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XSelect64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Trap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Trap<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Trap,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_CallIndirectHost(
        &mut self,
        operands: &::polyasm_format::operands::carried::CallIndirectHost<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::CallIndirectHost,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_EpipeRunHost(
        &mut self,
        operands: &::polyasm_format::operands::carried::EpipeRunHost<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::EpipeRunHost,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_RuntimeWorkRead(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkRead<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::RuntimeWorkRead,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_RuntimeWorkAbort(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkAbort<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::RuntimeWorkAbort,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_RuntimeWorkWake(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkWake<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::RuntimeWorkWake,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_RuntimeWorkWakeCurrent(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkWakeCurrent<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::RuntimeWorkWakeCurrent,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xpcadd(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpcadd<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xpcadd,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XmovFp(
        &mut self,
        operands: &::polyasm_format::operands::carried::XmovFp<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XmovFp,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XmovLr(
        &mut self,
        operands: &::polyasm_format::operands::carried::XmovLr<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XmovLr,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Bswap16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap16<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Bswap16,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Bswap32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Bswap32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Bswap64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Bswap64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xadd32UoverflowTrap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32UoverflowTrap<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xadd32UoverflowTrap,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xadd64UoverflowTrap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64UoverflowTrap<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xadd64UoverflowTrap,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XMulHi64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMulHi64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XMulHi64S,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XMulHi64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMulHi64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XMulHi64U,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xbmask32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbmask32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xbmask32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xbmask64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbmask64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xbmask64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad16BeU32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16BeU32O32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad16BeU32O32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad16BeS32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16BeS32O32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad16BeS32O32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32BeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad32BeO32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64BeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad64BeO32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore16BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16BeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore16BeO32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32BeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore32BeO32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64BeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore64BeO32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fload32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32BeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fload32BeO32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fload64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64BeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fload64BeO32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fstore32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32BeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fstore32BeO32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fstore64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64BeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fstore64BeO32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fload32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fload32LeO32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fload64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fload64LeO32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fstore32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fstore32LeO32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fstore64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fstore64LeO32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fload32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeO64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fload32LeO64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fload64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeO64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fload64LeO64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fstore32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeO64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fstore32LeO64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fstore64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeO64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fstore64LeO64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fload32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fload32LeZ,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fload64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fload64LeZ,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fstore32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fstore32LeZ,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fstore64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fstore64LeZ,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fload32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fload32LeG32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fload64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fload64LeG32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fstore32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fstore32LeG32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fstore64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fstore64LeG32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VLoad128O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128O32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VLoad128O32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Vstore128LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Vstore128LeO32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VLoad128Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128Z<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VLoad128Z,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Vstore128LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Vstore128LeZ,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VLoad128G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128G32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VLoad128G32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Vstore128LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Vstore128LeG32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmov<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fmov,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Vmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vmov<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Vmov,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_BitcastIntFromFloat32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastIntFromFloat32<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BitcastIntFromFloat32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_BitcastIntFromFloat64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastIntFromFloat64<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BitcastIntFromFloat64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_BitcastFloatFromInt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastFloatFromInt32<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BitcastFloatFromInt32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_BitcastFloatFromInt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastFloatFromInt64<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::BitcastFloatFromInt64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_FConst32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FConst32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::FConst32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_FConst64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FConst64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::FConst64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Feq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Feq32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Feq32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneq32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fneq32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Flt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flt32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Flt32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Flteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flteq32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Flteq32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Feq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Feq64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Feq64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneq64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fneq64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Flt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flt64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Flt64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Flteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flteq64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Flteq64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_FSelect32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FSelect32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::FSelect32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_FSelect64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FSelect64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::FSelect64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_F32FromF64(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromF64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::F32FromF64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_F64FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromF32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::F64FromF32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_F32FromX32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX32S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::F32FromX32S,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_F32FromX32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX32U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::F32FromX32U,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_F32FromX64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::F32FromX64S,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_F32FromX64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::F32FromX64U,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_F64FromX32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX32S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::F64FromX32S,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_F64FromX32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX32U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::F64FromX32U,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_F64FromX64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::F64FromX64S,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_F64FromX64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::F64FromX64U,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_X32FromF32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::X32FromF32S,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_X32FromF32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::X32FromF32U,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_X32FromF64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::X32FromF64S,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_X32FromF64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::X32FromF64U,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_X64FromF32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::X64FromF32S,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_X64FromF32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::X64FromF32U,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_X64FromF64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::X64FromF64S,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_X64FromF64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::X64FromF64U,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_X32FromF32SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32SSat<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::X32FromF32SSat,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_X32FromF32USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32USat<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::X32FromF32USat,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_X32FromF64SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64SSat<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::X32FromF64SSat,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_X32FromF64USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64USat<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::X32FromF64USat,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_X64FromF32SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32SSat<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::X64FromF32SSat,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_X64FromF32USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32USat<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::X64FromF32USat,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_X64FromF64SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64SSat<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::X64FromF64SSat,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_X64FromF64USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64USat<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::X64FromF64USat,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_FCopySign32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FCopySign32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::FCopySign32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_FCopySign64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FCopySign64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::FCopySign64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fadd32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fadd32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fsub32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsub32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fsub32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fmul32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmul32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fmul32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fdiv32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fdiv32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fdiv32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fmaximum32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmaximum32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fmaximum32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fminimum32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fminimum32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fminimum32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Ftrunc32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftrunc32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Ftrunc32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Ffloor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ffloor32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Ffloor32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fceil32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fceil32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fceil32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fnearest32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fnearest32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fnearest32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fsqrt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsqrt32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fsqrt32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fexp32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fexp32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fexp32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fexp64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fexp64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fexp64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Flog32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flog32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Flog32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Flog64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flog64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Flog64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fsin32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsin32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fsin32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fsin64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsin64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fsin64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fcos32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fcos32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fcos32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fcos64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fcos64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fcos64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Ftanh32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftanh32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Ftanh32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Ftanh64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftanh64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Ftanh64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Ferf32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ferf32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Ferf32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Ferf64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ferf64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Ferf64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fround32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fround32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fround32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fround64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fround64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fround64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fpow32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fpow32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fpow32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fpow64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fpow64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fpow64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_F32FromF16(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromF16<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::F32FromF16,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_F32FromBf16(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromBf16<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::F32FromBf16,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_F32FromF8E4m3(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromF8E4m3<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::F32FromF8E4m3,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_F32FromF8E5m2(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromF8E5m2<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::F32FromF8E5m2,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_F16FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::F16FromF32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::F16FromF32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Bf16FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bf16FromF32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Bf16FromF32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_F8E4m3FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::F8E4m3FromF32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::F8E4m3FromF32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_F8E5m2FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::F8E5m2FromF32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::F8E5m2FromF32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fneg32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneg32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fneg32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fabs32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fabs32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fabs32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fadd64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fadd64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fsub64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsub64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fsub64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fmul64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmul64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fmul64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fdiv64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fdiv64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fdiv64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fmaximum64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmaximum64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fmaximum64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fminimum64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fminimum64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fminimum64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Ftrunc64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftrunc64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Ftrunc64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Ffloor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ffloor64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Ffloor64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fceil64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fceil64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fceil64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fnearest64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fnearest64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fnearest64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fsqrt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsqrt64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fsqrt64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fneg64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneg64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fneg64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fabs64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fabs64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Fabs64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Vconst128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vconst128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Vconst128,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VLoad8x8SZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad8x8SZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VLoad8x8SZ,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VLoad8x8UZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad8x8UZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VLoad8x8UZ,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VLoad16x4LeSZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad16x4LeSZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VLoad16x4LeSZ,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VLoad16x4LeUZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad16x4LeUZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VLoad16x4LeUZ,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VLoad32x2LeSZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad32x2LeSZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VLoad32x2LeSZ,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VLoad32x2LeUZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad32x2LeUZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VLoad32x2LeUZ,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XExtractV8x16(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV8x16<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XExtractV8x16,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XExtractV16x8(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV16x8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XExtractV16x8,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XExtractV32x4(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV32x4<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XExtractV32x4,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XExtractV64x2(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV64x2<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XExtractV64x2,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_FExtractV32x4(
        &mut self,
        operands: &::polyasm_format::operands::carried::FExtractV32x4<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::FExtractV32x4,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_FExtractV64x2(
        &mut self,
        operands: &::polyasm_format::operands::carried::FExtractV64x2<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::FExtractV64x2,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VInsertX8(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VInsertX8,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VInsertX16(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX16<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VInsertX16,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VInsertX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VInsertX32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VInsertX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VInsertX64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VInsertF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertF32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VInsertF32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VInsertF64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertF64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VInsertF64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VShuffle(
        &mut self,
        operands: &::polyasm_format::operands::carried::VShuffle<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VShuffle,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xadd128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xadd128,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xsub128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xsub128,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xwidemul64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xwidemul64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xwidemul64S,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xwidemul64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xwidemul64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::Xwidemul64U,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicLoadI8,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI16Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicLoadI16Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI16Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicLoadI16Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI32Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicLoadI32Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI32Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicLoadI32Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI64Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicLoadI64Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI64Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicLoadI64Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicStoreI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicStoreI8,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicStoreI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI16Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicStoreI16Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicStoreI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI16Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicStoreI16Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicStoreI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI32Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicStoreI32Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicStoreI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI32Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicStoreI32Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicStoreI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI64Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicStoreI64Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicStoreI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI64Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicStoreI64Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI8<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicCompareAndSwapI8,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicCompareAndSwapI16Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicCompareAndSwapI16Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicCompareAndSwapI32Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicCompareAndSwapI32Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicCompareAndSwapI64Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicCompareAndSwapI64Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicAddI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicAddI8,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicAddI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI16Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicAddI16Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicAddI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI16Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicAddI16Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicAddI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI32Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicAddI32Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicAddI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI32Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicAddI32Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicAddI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI64Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicAddI64Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicAddI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI64Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicAddI64Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSubI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicSubI8,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSubI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI16Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicSubI16Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSubI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI16Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicSubI16Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSubI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI32Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicSubI32Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSubI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI32Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicSubI32Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSubI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI64Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicSubI64Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSubI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI64Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicSubI64Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicAndI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicAndI8,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicAndI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI16Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicAndI16Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicAndI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI16Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicAndI16Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicAndI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI32Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicAndI32Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicAndI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI32Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicAndI32Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicAndI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI64Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicAndI64Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicAndI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI64Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicAndI64Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicNandI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicNandI8,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicNandI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI16Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicNandI16Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicNandI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI16Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicNandI16Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicNandI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI32Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicNandI32Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicNandI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI32Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicNandI32Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicNandI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI64Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicNandI64Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicNandI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI64Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicNandI64Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicOrI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicOrI8,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicOrI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI16Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicOrI16Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicOrI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI16Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicOrI16Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicOrI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI32Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicOrI32Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicOrI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI32Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicOrI32Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicOrI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI64Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicOrI64Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicOrI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI64Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicOrI64Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicXorI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicXorI8,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicXorI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI16Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicXorI16Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicXorI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI16Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicXorI16Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicXorI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI32Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicXorI32Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicXorI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI32Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicXorI32Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicXorI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI64Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicXorI64Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicXorI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI64Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicXorI64Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicExchangeI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicExchangeI8,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicExchangeI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI16Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicExchangeI16Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicExchangeI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI16Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicExchangeI16Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicExchangeI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI32Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicExchangeI32Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicExchangeI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI32Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicExchangeI32Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicExchangeI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI64Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicExchangeI64Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicExchangeI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI64Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicExchangeI64Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMinI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicSignedMinI8,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMinI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI16Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicSignedMinI16Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMinI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI16Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicSignedMinI16Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMinI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI32Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicSignedMinI32Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMinI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI32Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicSignedMinI32Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMinI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI64Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicSignedMinI64Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMinI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI64Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicSignedMinI64Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMaxI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicSignedMaxI8,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI16Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicSignedMaxI16Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI16Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicSignedMaxI16Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI32Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicSignedMaxI32Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI32Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicSignedMaxI32Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI64Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicSignedMaxI64Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI64Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicSignedMaxI64Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMinI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicUnsignedMinI8,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMinI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicUnsignedMinI16Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMinI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicUnsignedMinI16Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMinI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicUnsignedMinI32Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMinI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicUnsignedMinI32Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMinI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicUnsignedMinI64Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMinI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicUnsignedMinI64Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicUnsignedMaxI8,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicUnsignedMaxI16Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicUnsignedMaxI16Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicUnsignedMaxI32Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicUnsignedMaxI32Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicUnsignedMaxI64Little,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicUnsignedMaxI64Big,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicFence(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicFence<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::AtomicFence,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorSplat8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorSplat8X128,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorLoadX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorLoadX128,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorStoreX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorStoreX128,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorCompareEq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X128<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorCompareEq8X128,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorAndX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorAndX128,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorOrX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorOrX128,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorBitmask8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorBitmask8X128,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorSwizzle8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorSwizzle8X128,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftLeft8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X128<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorShiftLeft8X128,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X128<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorShiftRightUnsigned8X128,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X128<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorShiftRightSigned8X128,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorShuffle8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorShuffle8X128,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorCompareSlt8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareSlt8X128<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorCompareSlt8X128,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorCompareSlteq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareSlteq8X128<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorCompareSlteq8X128,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorCompareUlt8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareUlt8X128<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorCompareUlt8X128,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorCompareUlteq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareUlteq8X128<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorCompareUlteq8X128,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorSplat8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X256<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorSplat8X256,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorLoadX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX256<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorLoadX256,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorStoreX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX256<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorStoreX256,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorCompareEq8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X256<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorCompareEq8X256,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorAndX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX256<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorAndX256,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorOrX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX256<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorOrX256,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorBitmask8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X256<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorBitmask8X256,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorSwizzle8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X256<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorSwizzle8X256,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftLeft8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X256<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorShiftLeft8X256,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X256<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorShiftRightUnsigned8X256,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X256<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorShiftRightSigned8X256,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorShuffle8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X256<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorShuffle8X256,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorSplat8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X512<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorSplat8X512,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorLoadX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX512<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorLoadX512,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorStoreX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX512<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorStoreX512,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorCompareEq8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X512<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorCompareEq8X512,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorAndX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX512<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorAndX512,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorOrX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX512<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorOrX512,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorBitmask8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X512<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorBitmask8X512,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorSwizzle8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X512<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorSwizzle8X512,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftLeft8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X512<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorShiftLeft8X512,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X512<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorShiftRightUnsigned8X512,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X512<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorShiftRightSigned8X512,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorShuffle8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X512<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorShuffle8X512,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32O64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad8U32O64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32O64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad8S32O64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32O64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad16LeU32O64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32O64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad16LeS32O64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeO64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad32LeO64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeO64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad64LeO64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore8O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8O64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore8O64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeO64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore16LeO64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeO64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore32LeO64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeO64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore64LeO64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad8U32G64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad8S32G64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad16LeU32G64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad16LeS32G64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad32LeG64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad64LeG64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore8G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore8G64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore16LeG64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore32LeG64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore64LeG64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64O32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad32LeS64O32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64Z<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad32LeS64Z,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad32LeS64G32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad32LeS64G32Bne,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64O64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad32LeS64O64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad32LeS64G64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad32BeS64O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32BeS64O32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad32BeS64O32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorXorX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorXorX128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.capabilities.vector_bytes().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            )
        })?;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::VectorXorX128,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32X32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad8U32X32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32X32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad8S32X32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32X32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad16LeU32X32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32X32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad16LeS32X32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeX32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad32LeX32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeX32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad64LeX32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64X32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad32LeS64X32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore8X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8X32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore8X32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeX32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore16LeX32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeX32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore32LeX32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeX32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore64LeX32,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32X64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad8U32X64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32X64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad8S32X64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32X64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad16LeU32X64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32X64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad16LeS32X64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeX64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad32LeX64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeX64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad64LeX64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64X64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XLoad32LeS64X64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore8X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8X64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore8X64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeX64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore16LeX64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeX64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore32LeX64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeX64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::XStore64LeX64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_MemoryCopy(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::MemoryCopy,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_MemoryMove(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryMove<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::MemoryMove,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_MemorySet(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemorySet<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::MemorySet,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_MemoryCompare(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCompare<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::MemoryCompare,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_MemoryCopy8(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::MemoryCopy8,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_MemoryCopy64(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::Directed {
            opcode: Opcode::MemoryCopy64,
            reached: None,
        });
        Ok(())
    }

    #[inline]
    fn emit_DataAddress(
        &mut self,
        operands: &::polyasm_format::operands::carried::DataAddress<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::DataAddress(*operands));
        Ok(())
    }

    #[inline]
    fn emit_FunctionAddress(
        &mut self,
        operands: &::polyasm_format::operands::carried::FunctionAddress<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::FunctionAddress(*operands));
        Ok(())
    }

    #[inline]
    fn emit_PacketDataLoad8Abs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad8Abs<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives
            .push(Directive::PacketDataLoad8Abs(*operands));
        Ok(())
    }

    #[inline]
    fn emit_PacketDataLoad16BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad16BeAbs<
            '_,
        >,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives
            .push(Directive::PacketDataLoad16BeAbs(*operands));
        Ok(())
    }

    #[inline]
    fn emit_PacketDataLoad32BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad32BeAbs<
            '_,
        >,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives
            .push(Directive::PacketDataLoad32BeAbs(*operands));
        Ok(())
    }

    #[inline]
    fn emit_PacketDataLoad8Ind(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad8Ind<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives
            .push(Directive::PacketDataLoad8Ind(*operands));
        Ok(())
    }

    #[inline]
    fn emit_PacketDataLoad16BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad16BeInd<
            '_,
        >,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives
            .push(Directive::PacketDataLoad16BeInd(*operands));
        Ok(())
    }

    #[inline]
    fn emit_PacketDataLoad32BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad32BeInd<
            '_,
        >,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives
            .push(Directive::PacketDataLoad32BeInd(*operands));
        Ok(())
    }

    #[inline]
    fn emit_PacketMacLoad8Abs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad8Abs<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives
            .push(Directive::PacketMacLoad8Abs(*operands));
        Ok(())
    }

    #[inline]
    fn emit_PacketMacLoad16BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad16BeAbs<
            '_,
        >,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives
            .push(Directive::PacketMacLoad16BeAbs(*operands));
        Ok(())
    }

    #[inline]
    fn emit_PacketMacLoad32BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad32BeAbs<
            '_,
        >,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives
            .push(Directive::PacketMacLoad32BeAbs(*operands));
        Ok(())
    }

    #[inline]
    fn emit_PacketMacLoad8Ind(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad8Ind<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives
            .push(Directive::PacketMacLoad8Ind(*operands));
        Ok(())
    }

    #[inline]
    fn emit_PacketMacLoad16BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad16BeInd<
            '_,
        >,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives
            .push(Directive::PacketMacLoad16BeInd(*operands));
        Ok(())
    }

    #[inline]
    fn emit_PacketMacLoad32BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad32BeInd<
            '_,
        >,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives
            .push(Directive::PacketMacLoad32BeInd(*operands));
        Ok(())
    }

    #[inline]
    fn emit_PacketNetworkLoad8Abs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad8Abs<
            '_,
        >,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives
            .push(Directive::PacketNetworkLoad8Abs(*operands));
        Ok(())
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad16BeAbs<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives
            .push(Directive::PacketNetworkLoad16BeAbs(*operands));
        Ok(())
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad32BeAbs<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives
            .push(Directive::PacketNetworkLoad32BeAbs(*operands));
        Ok(())
    }

    #[inline]
    fn emit_PacketNetworkLoad8Ind(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad8Ind<
            '_,
        >,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives
            .push(Directive::PacketNetworkLoad8Ind(*operands));
        Ok(())
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad16BeInd<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives
            .push(Directive::PacketNetworkLoad16BeInd(*operands));
        Ok(())
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad32BeInd<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives
            .push(Directive::PacketNetworkLoad32BeInd(*operands));
        Ok(())
    }

    #[inline]
    fn emit_PacketDataStart(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataStart<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::PacketDataStart(*operands));
        Ok(())
    }

    #[inline]
    fn emit_PacketDataEnd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataEnd<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::PacketDataEnd(*operands));
        Ok(())
    }

    #[inline]
    fn emit_PacketDataRange(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataRange<'_>,
    ) -> Result<()> {
        self.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        self.steps += 1;
        self.directives.push(Directive::PacketDataRange(*operands));
        Ok(())
    }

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

    /// Writes down what the walk said about a cell already in a register.
    ///
    /// Every call, absence and cell alike. What a real machine does with this
    /// is choose an operand; what a recorder does is keep the sequence, so a
    /// test can hold the walk to saying it once per step rather than only at
    /// the interesting ones.
    #[inline]
    fn forwarded(&mut self, forwarding: Option<Forwarding>) {
        self.forwarded.push(forwarding);
    }

    /// Writes down a landing, and refuses one that names the wrong step.
    ///
    /// A label names the ordinal of the step it stands before, and a transfer
    /// carries the same ordinals. A backend whose labels have drifted from
    /// its targets emits a body that lands in the wrong place, and it is
    /// cheaper to refuse it here than to find it in the code a machine wrote.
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
    /// refusing.
    #[inline]
    fn upper_bound(
        &self,
        _bounding: ::polytime_core::machine::Bounding<'_, P>,
    ) -> usize {
        0
    }
}
