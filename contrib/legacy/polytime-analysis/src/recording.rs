//! The machine that writes down what it was directed.
//!
//! A backend is hardware-neutral, so what it can be tested on is the sequence
//! of directives it issues and nothing else. This machine turns that sequence
//! into a value: every `emit_*` call becomes a [`Directive`], and a test
//! names the one it expected to be there or not to be.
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

use alloc::{vec, vec::Vec};

use ::polytime_core::{
    Result, capability::Capabilities, environment::Environment,
    machine::Machine,
};
use ::wasm_direct_core::error::bail;

/// One directive a backend issued.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Directive {
    /// A record was opened.
    Open {
        /// The record opened.
        record: u32,
    },
    /// The open record was closed.
    Close,
    /// A constant was directed into a register.
    Const {
        /// The register written.
        register: u8,
        /// The value written.
        value: u64,
    },
    /// A register was directed into another.
    Move {
        /// The register written.
        into: u8,
        /// The register read.
        from: u8,
    },
    /// A one-operand step was directed.
    Unary {
        /// The PolyASM opcode tag the step came from.
        operation: u32,
        /// The register written.
        into: u8,
        /// The register read.
        from: u8,
    },
    /// A step whose right operand is a constant was directed.
    BinaryConstant {
        /// The PolyASM opcode tag the step came from.
        operation: u32,
        /// The register written.
        into: u8,
        /// The register read.
        left: u8,
        /// The constant combined into it.
        immediate: i64,
    },
    /// A two-operand step was directed.
    Binary {
        /// The PolyASM opcode tag the step came from.
        operation: u32,
        /// The register written.
        into: u8,
        /// The register read first.
        left: u8,
        /// The register read second.
        right: u8,
    },
    /// A read of the guest linear memory was directed.
    Load {
        /// The PolyASM opcode tag, which carries width, sign and family.
        operation: u32,
        /// The register written.
        into: u8,
        /// The register the address is displaced from.
        base: u8,
        /// How far the address is displaced.
        offset: i64,
    },
    /// A write of the guest linear memory was directed.
    Store {
        /// The PolyASM opcode tag, which carries width and family.
        operation: u32,
        /// The register read.
        from: u8,
        /// The register the address is displaced from.
        base: u8,
        /// How far the address is displaced.
        offset: i64,
    },
    /// An unconditional transfer was directed.
    Jump {
        /// The directed step reached.
        target: u32,
    },
    /// A conditional transfer was directed.
    Branch {
        /// The PolyASM branch tag, which carries the comparison.
        operation: u32,
        /// The register compared first.
        left: u8,
        /// The register compared second, where the tag names one.
        right: u8,
        /// The immediate compared against, where the tag names one.
        immediate: i64,
        /// The directed step reached.
        target: u32,
    },
    /// A step something transfers to was named.
    Label {
        /// The directed step the next directive is.
        step: u32,
    },
    /// The frame pointer was directed into a register.
    FramePointer {
        /// The register written.
        into: u8,
    },
    /// An entry into another record was directed.
    Call {
        /// The record entered.
        record: u32,
    },
    /// An entry into whatever record a register names was directed.
    CallIndirect {
        /// The register naming the record.
        register: u8,
    },
    /// A host operation was directed.
    HostCall {
        /// The ordinal the guest named.
        ordinal: u32,
    },
    /// The frame was directed to open.
    FrameOpen {
        /// How far it opens.
        bytes: u32,
    },
    /// The frame was directed to close.
    FrameClose {
        /// How far it closes.
        bytes: u32,
    },
    /// A bulk memory step was directed with its length in a register.
    Memory {
        /// The helper tag.
        helper: u32,
        /// The register the destination address is in.
        destination: u8,
        /// The register the source address is in.
        source: u8,
        /// The register the length is in.
        count: u8,
    },
    /// A bulk memory step was directed with its length known.
    MemoryConstant {
        /// The helper tag.
        helper: u32,
        /// The register the destination address is in.
        destination: u8,
        /// The register the source address is in.
        source: u8,
        /// How many bytes it covers.
        bytes: u64,
        /// Whether this machine took it.
        taken: bool,
    },
    /// A vector step was directed.
    Vector {
        /// The PolyASM opcode tag the step came from.
        operation: u32,
        /// The register written.
        into: u8,
        /// The register read first.
        left: u8,
        /// The register read second.
        right: u8,
    },
    /// An atomic step was directed.
    Atomic {
        /// The PolyASM opcode tag the step came from.
        operation: u32,
        /// The register written.
        into: u8,
        /// The register the address is in.
        base: u8,
        /// The register the operand is in.
        operand: u8,
    },
    /// A refusal was directed.
    Trap {
        /// Which refusal.
        kind: u32,
        /// Where the body was when it refused.
        pc: u32,
    },
    /// A return was directed.
    Return,
}

impl Directive {
    /// Answers whether this directive reaches somewhere else in the body.
    #[inline]
    pub const fn transfers(&self) -> bool {
        matches!(self, Self::Jump { .. } | Self::Branch { .. })
    }

    /// Answers whether this directive is one of the record's directed steps.
    ///
    /// A label names where the next step is; it is not one, and the ordinals
    /// a transfer carries count only steps.
    #[inline]
    pub const fn steps(&self) -> bool {
        !matches!(self, Self::Label { .. })
    }

    /// Answers the directed step one transfer reaches.
    #[inline]
    pub const fn target(&self) -> Option<u32> {
        match self {
            Self::Jump { target } | Self::Branch { target, .. } => {
                Some(*target)
            }
            _ => None,
        }
    }
}

/// Where one record's directives sit in what was written down.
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
    capabilities: Capabilities,
    directives: Vec<Directive>,
    linear: Vec<u8>,
    opened: Vec<Opened>,
    open: Option<(u32, u32)>,
    registers: [u64; REGISTERS],
    steps: u32,
}

impl<const REGISTERS: usize> RecordingMachine<REGISTERS> {
    /// Reads a machine that can do whatever `capabilities` says it can.
    pub fn new(capabilities: Capabilities, linear: usize) -> Self {
        Self {
            capabilities,
            directives: Vec::new(),
            linear: vec![0; linear],
            opened: Vec::new(),
            open: None,
            registers: [0; REGISTERS],
            steps: 0,
        }
    }

    /// Answers every directive, in the order it was issued.
    #[inline]
    pub fn directives(&self) -> &[Directive] {
        &self.directives
    }

    /// Answers every record that was opened, in the order it was opened.
    #[inline]
    pub fn opened(&self) -> &[Opened] {
        &self.opened
    }

    /// Answers one record's directives, without its open and its close.
    pub fn record(&self, record: u32) -> Option<&[Directive]> {
        let opened =
            self.opened.iter().find(|opened| opened.record == record)?;
        let first = opened.first as usize;
        self.directives.get(first..first + opened.count as usize)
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
                    .is_some_and(|target| (target as usize) <= *at)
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
                matches!(directive, Directive::Jump { .. })
                    && directive
                        .target()
                        .is_some_and(|target| (target as usize) <= *at)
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

impl<const REGISTERS: usize> Default for RecordingMachine<REGISTERS> {
    #[inline]
    fn default() -> Self {
        Self::new(Capabilities::NATIVE, 0)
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
            bail!(NotFound, "nothing was ever directed for that record")
        }
        Ok(0)
    }

    fn call(
        &mut self,
        _ordinal: u32,
        _arguments: &[u64],
        _answers: &mut [u64],
    ) -> Result<usize> {
        Ok(0)
    }
}

impl<const REGISTERS: usize> Machine for RecordingMachine<REGISTERS> {
    /// The width of the register file this machine holds.
    ///
    /// The machine's own parameter, so the file it hands out through
    /// [`Environment::registers`] and the width stated here are one value
    /// and cannot drift apart.
    const REGISTERS: usize = REGISTERS;

    fn open(&mut self, record: u32) -> Result<()> {
        if self.open.is_some() {
            bail!(InvalidInput, "a record opened while one was already open")
        }
        self.open = Some((record, self.directives.len() as u32));
        self.steps = 0;
        Ok(())
    }

    fn close(&mut self) -> Result<usize> {
        let Some((record, first)) = self.open.take() else {
            bail!(InvalidInput, "a record closed with none open")
        };
        let count = self.directives.len() as u32 - first;
        self.opened.push(Opened {
            record,
            first,
            count,
            bytes: count as usize,
        });
        Ok(count as usize)
    }

    fn emit_const(&mut self, register: u8, value: u64) -> Result<()> {
        self.push(Directive::Const { register, value })
    }

    fn emit_move(&mut self, into: u8, from: u8) -> Result<()> {
        self.push(Directive::Move { into, from })
    }

    fn emit_binary(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        self.push(Directive::Binary {
            operation,
            into,
            left,
            right,
        })
    }

    /// Writes the folded step down.
    ///
    /// Whether a backend directs this at all is decided before it walks, by
    /// what this machine's capabilities say about folding, so arriving here
    /// is itself the answer to whether it folds.
    fn emit_binary_constant(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        immediate: i64,
    ) -> Result<()> {
        self.push(Directive::BinaryConstant {
            operation,
            into,
            left,
            immediate,
        })
    }

    fn emit_load(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        self.push(Directive::Load {
            operation,
            into,
            base,
            offset,
        })
    }

    fn emit_store(
        &mut self,
        operation: u32,
        from: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        self.push(Directive::Store {
            operation,
            from,
            base,
            offset,
        })
    }

    fn emit_jump(&mut self, target: u32) -> Result<()> {
        self.push(Directive::Jump { target })
    }

    fn emit_branch(
        &mut self,
        operation: u32,
        left: u8,
        right: u8,
        immediate: i64,
        target: u32,
    ) -> Result<()> {
        self.push(Directive::Branch {
            operation,
            left,
            right,
            immediate,
            target,
        })
    }

    /// Writes down a landing, and refuses one that names the wrong step.
    ///
    /// A label names the ordinal of the step it stands before, and a transfer
    /// carries the same ordinals. A backend whose labels have drifted from
    /// its targets emits a body that lands in the wrong place, and it is
    /// cheaper to refuse it here than to find it in the code a machine wrote.
    fn emit_label(&mut self, step: u32) -> Result<()> {
        if step != self.steps {
            bail!(
                InvalidInput,
                "a label names a step other than the one it stands before"
            )
        }
        self.push(Directive::Label { step })
    }

    fn emit_frame_pointer(&mut self, into: u8) -> Result<()> {
        self.push(Directive::FramePointer { into })
    }

    fn emit_call(&mut self, record: u32) -> Result<()> {
        self.push(Directive::Call { record })
    }

    fn emit_call_indirect(&mut self, register: u8) -> Result<()> {
        self.push(Directive::CallIndirect { register })
    }

    fn emit_host_call(&mut self, ordinal: u32) -> Result<()> {
        self.push(Directive::HostCall { ordinal })
    }

    fn emit_frame_open(&mut self, bytes: u32) -> Result<()> {
        self.push(Directive::FrameOpen { bytes })
    }

    fn emit_frame_close(&mut self, bytes: u32) -> Result<()> {
        self.push(Directive::FrameClose { bytes })
    }

    fn emit_unary(&mut self, operation: u32, into: u8, from: u8) -> Result<()> {
        self.push(Directive::Unary {
            operation,
            into,
            from,
        })
    }

    fn emit_memory(
        &mut self,
        helper: u32,
        destination: u8,
        source: u8,
        count: u8,
    ) -> Result<()> {
        self.push(Directive::Memory {
            helper,
            destination,
            source,
            count,
        })
    }

    /// Takes a constant copy exactly when this machine's ceiling admits one.
    ///
    /// A backend that asks and then directs the register form anyway is
    /// visible in what was written down, and so is one that never asks.
    fn emit_memory_constant(
        &mut self,
        helper: u32,
        destination: u8,
        source: u8,
        bytes: u64,
    ) -> Result<bool> {
        let taken = self.capabilities.expands_copy(bytes);
        self.push(Directive::MemoryConstant {
            helper,
            destination,
            source,
            bytes,
            taken,
        })?;
        Ok(taken)
    }

    fn emit_vector(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        if self.capabilities.vector_bytes() == 0 {
            bail!(Unsupported, "this machine spells no vector step")
        }
        self.push(Directive::Vector {
            operation,
            into,
            left,
            right,
        })
    }

    fn emit_atomic(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        operand: u8,
    ) -> Result<()> {
        self.push(Directive::Atomic {
            operation,
            into,
            base,
            operand,
        })
    }

    fn emit_trap(&mut self, kind: u32, pc: u32) -> Result<()> {
        self.push(Directive::Trap { kind, pc })
    }

    fn emit_return(&mut self) -> Result<()> {
        self.push(Directive::Return)
    }
}
