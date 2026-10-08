//! Operator rows on the RNGD units: a replayed stage as one static TUC
//! command schedule.
//!
//! Every operator row (`Gemm` .. `Attend`) names its operation by its opcode
//! and its operands by its descriptor. A stage's planned rows
//! ([`super::replay::Planned::schedule`]) compile here into one command
//! stream ([`compile`]): each row takes the first unit program whose rules
//! hold ([`programs`]: the tables of [`super::dma`], [`super::vector`],
//! [`super::reduce`] and [`super::dpe`]), and the program appends TUC
//! commands (EXEC on the DPE, vector and tensor units, LOADSFR and SETSFR of
//! Main and Sub images, DMA_W tensor descriptors, WAIT on EXEC IDs and DMA
//! tags) whose cells and descriptor fields name symbolic addresses
//! ([`Address`]). The rules read operation kinds, ranks, extents, strides,
//! encodings, roles and attributes alone, so any model, existing, future or
//! synthetic, takes the same programs.
//!
//! [`Compiled::lower`] writes the stage text: the data blocks, the batch
//! table and the relocation groups, and an entry that resolves the run-time
//! fields (the linear base, the invocation words, the text's own address and
//! the lead PE window), streams the batches into the TUC ring and waits for
//! the queue to drain. The PE core computes nothing else.
//!
//! The observed descriptors of a stage that runs its own code keep their
//! description ([`Forms`], [`form_label`]) for the stage plan.

use std::collections::BTreeSet;

use polyasm_format::{executable::Opcode, operator};
use polytime::RuntimeImage;

use crate::compiler::{
    native_stream::{self, Stream},
    native_vector,
};
use crate::consts::compiler::lower::rngd::rows::{
    AREA_HEADER, BARRIER, BATCH_CELLS, BATCH_COMMANDS, COHERENT,
    ENGINE_PROGRAMS, ENTRY_FRAME, GROUP_BLOCK, GROUP_GLOBAL, GROUP_LINEAR,
    GROUP_VALUE, GROUP_WORD, GROUP_ZERO, LOAD_RUN, LOAD_TAG, MARK, POLL_LIMIT,
    STALL_RECORD, STALLED, UNPATCHED, WINDOW_BYTES, WINDOW_LIMIT,
};
pub use crate::consts::compiler::lower::rngd::rows::{
    BASE_ALIGN, DECLINED, EMPTY_DMA, HBM_WRITE_BACK_ALIAS, TEXT_BYTES, TRAPPED,
    WORKSPACE_BYTES,
};

// ---------------------------------------------------------------------------
// Stage schedule: every row of a replayed stage compiles to unit commands
// ---------------------------------------------------------------------------

/// One data block of a schedule, by ordinal.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct BlockId(pub u32);

/// What a run-time address or value counts from.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Base {
    /// The addend alone: slice SRAM, SFR fields, immediates.
    Zero,
    /// The device address of guest linear-memory byte `addend`.
    Linear,
    /// The device address of the guest byte invocation word `w` points at.
    Word(u32),
    /// The value invocation word `w` holds.
    Value(u32),
    /// The PE-local address of a schedule block: LOADSFR sources and the
    /// lead PE's DMA descriptors.
    Block(BlockId),
    /// A schedule block in the lead PE's global window: the descriptors the
    /// other fused PEs' DMA engines read.
    Global(BlockId),
    /// Scratch bytes of the row ([`Unit::scratch`]); the layout places them
    /// in linear memory.
    Scratch,
    /// Constant bytes of the stage ([`Unit::constant`]); the layout places
    /// them in linear memory and the load writes them.
    Constant,
}

/// An integer the call's memory holds at entry, scaled into an address:
/// `scale` times the signed little-endian integer of `bytes` (4 or 8) at the
/// guest address invocation word `word` holds plus `offset`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Index {
    pub word: u32,
    pub offset: i64,
    pub bytes: u8,
    pub scale: i64,
}

/// A run-time address or value: `base` plus `addend`, plus the scaled
/// integer of `index`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address {
    pub base: Base,
    pub addend: i64,
    pub index: Option<Index>,
}

impl Address {
    /// The value `value` itself.
    pub const fn zero(value: u64) -> Self {
        Self {
            base: Base::Zero,
            addend: value as i64,
            index: None,
        }
    }

    /// Guest linear-memory byte `offset`.
    pub const fn linear(offset: u64) -> Self {
        Self {
            base: Base::Linear,
            addend: offset as i64,
            index: None,
        }
    }

    /// The guest byte invocation word `word` points at, plus `offset`.
    pub const fn word(word: u32, offset: i64) -> Self {
        Self {
            base: Base::Word(word),
            addend: offset,
            index: None,
        }
    }

    /// The value of invocation word `word`.
    pub const fn value(word: u32) -> Self {
        Self {
            base: Base::Value(word),
            addend: 0,
            index: None,
        }
    }

    /// The PE-local address of `block`.
    pub const fn block(block: BlockId) -> Self {
        Self {
            base: Base::Block(block),
            addend: 0,
            index: None,
        }
    }

    /// `block` in the lead PE's global window.
    pub const fn global(block: BlockId) -> Self {
        Self {
            base: Base::Global(block),
            addend: 0,
            index: None,
        }
    }

    /// This address `bytes` further on.
    pub const fn offset(self, bytes: i64) -> Self {
        Self {
            addend: self.addend + bytes,
            ..self
        }
    }

    /// `block` as fused PE `pe`'s DMA engine reads it.
    pub const fn descriptor(block: BlockId, pe: usize) -> Self {
        if pe == 0 {
            Self::block(block)
        } else {
            Self::global(block)
        }
    }

    /// The power of two the run-time address is a multiple of: linear
    /// memory, ports, scratch and constants start on 256-byte boundaries,
    /// schedule blocks on 8-byte ones.
    pub fn align(&self) -> u64 {
        let base = match self.base {
            Base::Zero => 1 << 62,
            Base::Linear | Base::Word(_) | Base::Scratch | Base::Constant => {
                BASE_ALIGN
            }
            Base::Block(_) | Base::Global(_) => 8,
            Base::Value(_) => 1,
        };
        let addend = if self.addend == 0 {
            1 << 62
        } else {
            1 << self.addend.trailing_zeros().min(62)
        };
        let index = self.index.map_or(1 << 62, |index| {
            if index.scale == 0 {
                1 << 62
            } else {
                1 << index.scale.trailing_zeros().min(62)
            }
        });
        base.min(addend).min(index)
    }
}

/// One operand of a row: where element (0, .., 0) sits and how its axes step.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct View {
    pub at: Address,
    pub encoding: operator::Encoding,
    pub rank: usize,
    /// Outermost first.
    pub extents: [u64; operator::RANK],
    /// Signed, in elements; 0 broadcasts.
    pub strides: [i64; operator::RANK],
    /// What the row does with the operand.
    pub role: operator::Role,
}

impl View {
    /// Elements the view names.
    pub fn elements(&self) -> u64 {
        self.extents[..self.rank].iter().product()
    }

    /// Bytes of one element; nothing for block encodings.
    pub fn element_bytes(&self) -> Option<u64> {
        match self.encoding.block() {
            (1, bytes) => Some(bytes),
            _ => None,
        }
    }

    /// The element count of a dense row-major view.
    pub fn dense(&self) -> Option<u64> {
        let mut step = 1_u64;
        for axis in (0..self.rank).rev() {
            if self.extents[axis] != 1 && self.strides[axis] != step as i64 {
                return None;
            }
            step = step.checked_mul(self.extents[axis])?;
        }
        Some(step)
    }

    /// The byte span the view's elements cover from its address: the
    /// offset of its first byte and the bytes up to its last.
    pub fn span(&self) -> Option<(i64, u64)> {
        let bytes = self.element_bytes()? as i64;
        let (mut low, mut high) = (0_i64, 0_i64);
        for axis in 0..self.rank {
            let reach = (self.extents[axis] as i64 - 1) * self.strides[axis];
            if reach < 0 {
                low += reach;
            } else {
                high += reach;
            }
        }
        Some((low * bytes, ((high - low + 1) * bytes) as u64))
    }

    /// The view of one descriptor operand at `at`.
    pub fn of(operand: &operator::Operand, at: Address) -> Self {
        let mut extents = [1_u64; operator::RANK];
        let mut strides = [0_i64; operator::RANK];
        extents[..operand.rank]
            .copy_from_slice(&operand.extents[..operand.rank]);
        strides[..operand.rank]
            .copy_from_slice(&operand.strides[..operand.rank]);
        Self {
            at,
            encoding: operand.encoding,
            rank: operand.rank,
            extents,
            strides,
            role: operand.role,
        }
    }
}

/// One row as a program reads it.
#[derive(Clone, Debug)]
pub struct Form {
    pub row: Opcode,
    /// Descriptor slot order; an absent slot is `None`.
    pub operands: Vec<Option<View>>,
    pub attributes: Vec<u64>,
}

impl Form {
    pub fn operand(&self, slot: usize) -> Option<&View> {
        self.operands.get(slot).and_then(Option::as_ref)
    }

    pub fn attribute(&self, index: usize) -> u64 {
        self.attributes.get(index).copied().unwrap_or(0)
    }

    /// The form as text: the row, its attribute words, each present
    /// operand's encoding code, extents and strides.
    pub fn label(&self) -> String {
        let mut text = format!("{:?}", self.row);
        for (index, attribute) in self.attributes.iter().enumerate() {
            text += &format!(" a{index}={attribute:#x}");
        }
        for (slot, view) in self.operands.iter().enumerate() {
            if let Some(view) = view {
                text += &format!(
                    " {slot}:{}{:?}{:?}",
                    view.encoding.code(),
                    &view.extents[..view.rank],
                    &view.strides[..view.rank]
                );
            }
        }
        text
    }
}

/// One operand cell of a command: the resolved address or value, OR `bits`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Cell {
    pub at: Address,
    pub bits: u64,
}

impl Cell {
    pub const fn immediate(value: u64) -> Self {
        Self {
            at: Address::zero(0),
            bits: value,
        }
    }

    pub const fn at(at: Address, bits: u64) -> Self {
        Self { at, bits }
    }
}

/// A tensor DMA descriptor whose bases resolve at entry: the 256-byte
/// layout of `isa::DirectDmaDescriptor` with its mode, selector, access
/// count and tail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dma {
    /// +0x00: direct 0, source indirect 1, destination indirect 2.
    pub mode: u64,
    /// +0x08: selected axis (bits 0..2) and list-address form (bit 8).
    pub select: u16,
    /// +0x0c: indirect accesses.
    pub accesses: u32,
    pub source: Address,
    pub destination: Address,
    pub source_limits: [u16; 8],
    pub source_strides: [i32; 8],
    pub destination_limits: [u16; 8],
    pub destination_strides: [i32; 8],
    /// +0x80: list addresses or byte deltas.
    pub tail: [i32; 32],
}

impl Dma {
    /// A direct transfer.
    pub fn direct(
        source: Address,
        source_limits: [u16; 8],
        source_strides: [i32; 8],
        destination: Address,
        destination_limits: [u16; 8],
        destination_strides: [i32; 8],
    ) -> Self {
        Self {
            mode: 0,
            select: 0,
            accesses: 0,
            source,
            destination,
            source_limits,
            source_strides,
            destination_limits,
            destination_strides,
            tail: [0; 32],
        }
    }

    /// A direct copy of `count` runs of `run` bytes, each `step` bytes past
    /// the one before on both ends (`run` at most 8 KiB, `count` at most
    /// 65535).
    pub fn runs(
        source: Address,
        destination: Address,
        run: u64,
        count: u64,
        step: u64,
    ) -> Result<Self, String> {
        let (run32, count16, step32) = (
            i32::try_from(run).map_err(|_| "DMA run")?,
            u16::try_from(count).map_err(|_| "DMA run count")?,
            i32::try_from(step).map_err(|_| "DMA run step")?,
        );
        let mut limits = [1_u16; 8];
        limits[1] = count16;
        let mut strides = [0_i32; 8];
        strides[0] = run32;
        strides[1] = step32;
        Ok(Self::direct(
            source,
            limits,
            strides,
            destination,
            limits,
            strides,
        ))
    }

    fn bytes(&self) -> [u8; 256] {
        let mut output = [0_u8; 256];
        output[0..8].copy_from_slice(&self.mode.to_le_bytes());
        output[8..10].copy_from_slice(&self.select.to_le_bytes());
        output[12..16].copy_from_slice(&self.accesses.to_le_bytes());
        for index in 0..8 {
            output[0x20 + 2 * index..0x22 + 2 * index]
                .copy_from_slice(&self.source_limits[index].to_le_bytes());
            output[0x30 + 4 * index..0x34 + 4 * index]
                .copy_from_slice(&self.source_strides[index].to_le_bytes());
            output[0x50 + 2 * index..0x52 + 2 * index]
                .copy_from_slice(&self.destination_limits[index].to_le_bytes());
            output[0x60 + 4 * index..0x64 + 4 * index].copy_from_slice(
                &self.destination_strides[index].to_le_bytes(),
            );
        }
        for (index, value) in self.tail.iter().enumerate() {
            output[0x80 + 4 * index..0x84 + 4 * index]
                .copy_from_slice(&value.to_le_bytes());
        }
        output
    }
}

/// A unit program: `Ok(true)` when it compiled the row into the unit,
/// `Ok(false)` when the form lies outside its rules.
pub type Program = fn(&Form, &mut Unit) -> Result<bool, String>;

/// Every program the engine asks, in order.
pub fn programs() -> Vec<(&'static str, Program)> {
    let mut programs: Vec<(&'static str, Program)> = Vec::new();
    programs.extend_from_slice(ENGINE_PROGRAMS);
    programs.extend_from_slice(super::dma::PROGRAMS);
    programs.extend_from_slice(super::vector::PROGRAMS);
    programs.extend_from_slice(super::reduce::PROGRAMS);
    programs.extend_from_slice(super::dpe::PROGRAMS);
    programs.extend_from_slice(super::dma::ELEMENT_PROGRAMS);
    programs
}

/// One block of schedule bytes and the u64 fields the entry writes.
#[derive(Clone, Debug)]
struct Block {
    bytes: Vec<u8>,
    alignment: u64,
    fields: Vec<(u32, Address)>,
    /// A place of its own: the commands write it, or the entry does.
    own: bool,
}

/// One command and its operand cells.
#[derive(Clone, Debug)]
struct Command {
    word: u32,
    cells: Vec<Cell>,
}

/// Operand cells one TUC opcode consumes.
fn cells_of(opcode: u32) -> Option<usize> {
    Some(match opcode {
        2 | 5 | 10 | 11 => 2,
        1 | 4 | 7 => 1,
        8 => 3,
        12 | 13 | 22 => 4,
        16 | 17 | 18 => 0,
        _ => return None,
    })
}

/// What one row's program adds to its stage's schedule.
pub struct Unit {
    pes: u8,
    first_block: u32,
    blocks: Vec<Block>,
    commands: Vec<Command>,
    /// The stage's constant bytes, this row's appended past `pool_mark`.
    pool: Vec<u8>,
    scratch: u64,
}

impl Unit {
    /// Fused PEs of the stage, 1..=4.
    pub fn pes(&self) -> u8 {
        self.pes
    }

    fn push_block(&mut self, block: Block) -> BlockId {
        self.blocks.push(block);
        BlockId(self.first_block + self.blocks.len() as u32 - 1)
    }

    /// Read-only bytes in the PE-local text (Main and Sub images, page
    /// tables); equal bytes of the stage share one place.
    pub fn block(&mut self, bytes: &[u8], alignment: u64) -> BlockId {
        self.push_block(Block {
            bytes: bytes.to_vec(),
            alignment: alignment.max(8),
            fields: Vec::new(),
            own: false,
        })
    }

    /// PE-local bytes the row's commands write (index lists, staged words):
    /// a place of the block's own, holding `bytes` at load.
    pub fn local(&mut self, bytes: &[u8], alignment: u64) -> BlockId {
        self.push_block(Block {
            bytes: bytes.to_vec(),
            alignment: alignment.max(8),
            fields: Vec::new(),
            own: true,
        })
    }

    /// Bytes with u64 fields at `fields` (byte offsets) the entry writes
    /// with their resolved addresses.
    pub fn patched(
        &mut self,
        bytes: &[u8],
        alignment: u64,
        fields: &[(u32, Address)],
    ) -> BlockId {
        self.push_block(Block {
            bytes: bytes.to_vec(),
            alignment: alignment.max(8),
            fields: fields.to_vec(),
            own: true,
        })
    }

    /// A 256-byte aligned tensor DMA descriptor.
    pub fn dma(&mut self, descriptor: &Dma) -> BlockId {
        let bytes = descriptor.bytes();
        self.patched(
            &bytes,
            256,
            &[(0x10, descriptor.source), (0x18, descriptor.destination)],
        )
    }

    /// `bytes` of linear memory, 256-byte aligned, the row's own.
    pub fn scratch(&mut self, bytes: u64) -> Address {
        let at = self.scratch.next_multiple_of(256);
        self.scratch = at + bytes.max(1);
        Address {
            base: Base::Scratch,
            addend: at as i64,
            index: None,
        }
    }

    /// `bytes` of linear memory the load writes, 256-byte aligned; equal
    /// bytes share one place.
    pub fn constant(&mut self, bytes: &[u8]) -> Address {
        let step = bytes.len().next_multiple_of(256).max(256);
        let mut at = 0;
        while at + bytes.len() <= self.pool.len() {
            if &self.pool[at..at + bytes.len()] == bytes {
                return Address {
                    base: Base::Constant,
                    addend: at as i64,
                    index: None,
                };
            }
            at += 256;
        }
        let at = self.pool.len();
        self.pool.extend_from_slice(bytes);
        self.pool.resize(at + step, 0);
        Address {
            base: Base::Constant,
            addend: at as i64,
            index: None,
        }
    }

    /// One command with the cells of its operands, in operand order.
    pub fn command(
        &mut self,
        command: crate::compiler::isa::TucCommand,
        cells: &[Cell],
    ) -> Result<(), String> {
        let opcode = command.0 >> 25;
        let count = cells_of(opcode).ok_or_else(|| {
            format!("TUC opcode {opcode} lacks an operand layout")
        })?;
        if cells.len() != count {
            return Err(format!(
                "TUC opcode {opcode} takes {count} cells, the program gave {}",
                cells.len()
            ));
        }
        self.commands.push(Command {
            word: command.0,
            cells: cells.to_vec(),
        });
        Ok(())
    }
}

/// One step of a stage: an operator row, or bytes the stage's own code
/// stores (the guest values of `fields` at their offsets).
#[derive(Clone, Debug)]
pub enum Step {
    Row(Form),
    Store {
        at: Address,
        bytes: Vec<u8>,
        fields: Vec<(u32, Address)>,
    },
    /// Every PE cluster of a stage over several clusters meets here: each
    /// drains its queue and the next step starts once every cluster has
    /// ([`Sync`]).
    Barrier,
}

/// The meeting words of a stage over several PE clusters of one chip: one
/// u64 per cluster at linear offset `at`, each the count of barriers its
/// cluster has passed. A cluster passes a barrier once every other
/// cluster's word reaches its own.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Sync {
    pub at: u64,
    pub cluster: u8,
    pub clusters: u8,
}

/// A compiled stage: its commands, blocks and constants, and per step the
/// program that took it.
#[derive(Clone, Debug)]
pub struct Compiled {
    pub pes: u8,
    blocks: Vec<Block>,
    commands: Vec<Command>,
    /// Per step: the program's name, the step's form and its first command.
    pub steps: Vec<(&'static str, String, usize)>,
    /// Constant bytes, 256-byte aligned pieces.
    pub constants: Vec<u8>,
    /// Scratch bytes of the widest row.
    pub scratch_bytes: u64,
    /// Per step: its first block.
    step_blocks: Vec<usize>,
}

impl Compiled {
    pub(crate) fn command_count(&self) -> usize {
        self.commands.len()
    }

    /// Commands by TUC opcode.
    pub fn opcodes(&self) -> std::collections::BTreeMap<u32, usize> {
        let mut counts = std::collections::BTreeMap::new();
        for command in &self.commands {
            *counts.entry(command.word >> 25).or_default() += 1;
        }
        counts
    }
}

/// The stores of a stage's code: one patched block of the bytes and an
/// eight-byte-fragment DMA into place.
fn store(
    unit: &mut Unit,
    at: Address,
    bytes: &[u8],
    fields: &[(u32, Address)],
) -> Result<(), String> {
    let length = bytes.len().next_multiple_of(8);
    let mut held = bytes.to_vec();
    held.resize(length, 0);
    let source = unit.patched(&held, 256, fields);
    // Eight-byte fragments keep the bytes past the end in place.
    let whole = bytes.len() / 8;
    let tag = 1_u64;
    if whole > 0 {
        let descriptor = unit.dma(&Dma::runs(
            Address::block(source),
            at,
            8,
            whole as u64,
            8,
        )?);
        unit.command(
            crate::compiler::isa::TucCommand::dma_w([0, 1, 2, 3])?,
            &[
                Cell::at(Address::block(descriptor), tag << 40),
                Cell::immediate(EMPTY_DMA),
                Cell::immediate(EMPTY_DMA),
                Cell::immediate(EMPTY_DMA),
            ],
        )?;
        unit.command(
            crate::compiler::isa::TucCommand::wait(false, 1, tag as u16),
            &[],
        )?;
    }
    for byte in whole * 8..bytes.len() {
        let descriptor = unit.dma(&Dma::runs(
            Address::block(source).offset(byte as i64),
            at.offset(byte as i64),
            1,
            1,
            1,
        )?);
        unit.command(
            crate::compiler::isa::TucCommand::dma_w([0, 1, 2, 3])?,
            &[
                Cell::at(Address::block(descriptor), tag << 40),
                Cell::immediate(EMPTY_DMA),
                Cell::immediate(EMPTY_DMA),
                Cell::immediate(EMPTY_DMA),
            ],
        )?;
        unit.command(
            crate::compiler::isa::TucCommand::wait(false, 1, tag as u16),
            &[],
        )?;
    }
    Ok(())
}

/// Compile `steps` over `pes` fused PEs: each row takes the first program
/// whose rules hold. A row no program takes answers its index and form.
pub fn compile(steps: &[Step], pes: u8) -> Result<Compiled, (usize, String)> {
    let programs = programs();
    let mut compiled = Compiled {
        pes,
        blocks: Vec::new(),
        commands: Vec::new(),
        steps: Vec::new(),
        constants: Vec::new(),
        scratch_bytes: 0,
        step_blocks: Vec::new(),
    };
    // Every step compiles, so a stage some program leaves names each form it
    // leaves once, at its first step.
    let mut missing = Vec::<(usize, String)>::new();
    for (index, step) in steps.iter().enumerate() {
        let fresh = |compiled: &mut Compiled| Unit {
            pes,
            first_block: compiled.blocks.len() as u32,
            blocks: Vec::new(),
            commands: Vec::new(),
            pool: std::mem::take(&mut compiled.constants),
            scratch: 0,
        };
        let first = compiled.commands.len();
        let mut taken = None;
        let mut failed = None;
        match step {
            Step::Barrier => taken = Some(("barrier", fresh(&mut compiled))),
            Step::Store { at, bytes, fields } => {
                let mut unit = fresh(&mut compiled);
                match store(&mut unit, *at, bytes, fields) {
                    Ok(_) => taken = Some(("store", unit)),
                    Err(error) => {
                        compiled.constants = unit.pool;
                        failed = Some(error);
                    }
                }
            }
            Step::Row(form) => {
                for &(name, program) in &programs {
                    let mut unit = fresh(&mut compiled);
                    let mark = unit.pool.len();
                    match program(form, &mut unit) {
                        Ok(true) => {
                            taken = Some((name, unit));
                            break;
                        }
                        Ok(false) => {
                            unit.pool.truncate(mark);
                            compiled.constants = unit.pool;
                        }
                        Err(error) => {
                            unit.pool.truncate(mark);
                            compiled.constants = unit.pool;
                            failed = Some(format!(
                                "{name}: {error}: {}",
                                form.label()
                            ));
                            break;
                        }
                    }
                }
            }
        }
        let Some((name, unit)) = taken else {
            let reason = failed.unwrap_or_else(|| match step {
                Step::Row(form) => {
                    format!("no unit program takes {}", form.label())
                }
                Step::Store { .. } => {
                    String::from("the store takes no program")
                }
                Step::Barrier => String::from("the barrier takes no program"),
            });
            if !missing.iter().any(|(_, held)| *held == reason) {
                missing.push((index, reason));
            }
            continue;
        };
        compiled.step_blocks.push(compiled.blocks.len());
        compiled.blocks.extend(unit.blocks);
        compiled.commands.extend(unit.commands);
        compiled.constants = unit.pool;
        compiled.scratch_bytes = compiled.scratch_bytes.max(unit.scratch);
        let label = match step {
            Step::Row(form) => form.label(),
            Step::Store { bytes, .. } => format!("Store {} bytes", bytes.len()),
            Step::Barrier => String::from("Barrier"),
        };
        compiled.steps.push((name, label, first));
    }
    match missing.split_first() {
        None => Ok(compiled),
        Some(((step, reason), rest)) => Err((
            *step,
            rest.iter().fold(reason.clone(), |all, (step, reason)| {
                format!("{all}; step {step}: {reason}")
            }),
        )),
    }
}

/// Where a compiled stage's linear-memory parts sit and what its entry reads.
#[derive(Copy, Clone, Debug)]
pub struct Layout {
    /// Invocation words below the guest register file.
    pub words: usize,
    /// First linear-memory byte the scratch span may take.
    pub offset: u64,
    /// `{count, ticks}` pairs at this PE address and their count: step `s`
    /// of `n` drains the queue at its end and adds its ticks to pair
    /// `1 + s * pairs / n`.
    pub profile: Option<(u64, usize)>,
}

/// The text of a compiled stage.
#[derive(Clone, Debug)]
pub struct StageText {
    pub text: Vec<u8>,
    /// Linear-memory offset of the constants and their bytes.
    pub table: (u64, Vec<u8>),
    /// First linear-memory byte past the scratch span and the constants.
    pub end: u64,
    pub native_stack_bytes: usize,
    /// Batches, commands, operand cells and patched fields.
    pub counts: (usize, usize, usize, usize),
    /// Text load alignment.
    pub alignment: usize,
}

/// Where a field's bytes live: the text's data, or a segmented text's area.
#[derive(Copy, Clone, Debug)]
enum Target {
    Text(u64),
    Area(u64),
}

impl Target {
    fn offset(self, bytes: u64) -> Self {
        match self {
            Self::Text(at) => Self::Text(at + bytes),
            Self::Area(at) => Self::Area(at + bytes),
        }
    }
}

/// The window offsets of `range` of `blocks` (static equal bytes share a
/// place) and the bytes they span.
fn window_layout(
    blocks: &[Block],
    range: std::ops::Range<usize>,
) -> (Vec<u64>, u64) {
    let mut offsets = Vec::with_capacity(range.len());
    let mut shared = std::collections::BTreeMap::<&[u8], Vec<u64>>::new();
    let mut cursor = 0_u64;
    for block in &blocks[range] {
        if !block.own
            && let Some(&at) = shared
                .get(block.bytes.as_slice())
                .into_iter()
                .flatten()
                .find(|&&at| at % block.alignment == 0)
        {
            offsets.push(at);
            continue;
        }
        let at = cursor.next_multiple_of(block.alignment);
        cursor = at + block.bytes.len() as u64;
        offsets.push(at);
        if !block.own {
            shared.entry(block.bytes.as_slice()).or_default().push(at);
        }
    }
    (offsets, cursor)
}

impl Compiled {
    /// The stage text: entry, relocations, the batch submitter, and the data.
    /// A stage whose bytes pass one PE task program ([`TEXT_BYTES`]) keeps
    /// them in linear memory ([`Self::segments`]): its text holds the entry
    /// and one window, and each segment of steps first loads its blocks into
    /// the window with one DMA_W.
    /// `POLYTIME_SCHEDULE_WINDOW` (bytes) segments every stage with that
    /// window at least.
    pub fn lower(&self, layout: &Layout) -> Result<StageText, String> {
        self.lower_synced(layout, None)
    }

    /// [`Self::lower`] for one cluster of a stage over several: its
    /// barriers meet the other clusters at `sync`'s words.
    pub fn lower_synced(
        &self,
        layout: &Layout,
        sync: Option<Sync>,
    ) -> Result<StageText, String> {
        let forced = std::env::var("POLYTIME_SCHEDULE_WINDOW")
            .ok()
            .and_then(|value| value.parse::<u64>().ok());
        if forced.is_none() {
            let whole = self.lower_in(layout, None, sync)?;
            if whole.text.len() <= TEXT_BYTES {
                return Ok(whole);
            }
        }
        let window = self.window(forced.unwrap_or(WINDOW_BYTES))?;
        let segments = self.segments(window)?;
        let text = self.lower_in(layout, Some((window, segments)), sync)?;
        if text.text.len() > TEXT_BYTES {
            return Err(format!(
                "the segmented text spans {} bytes, past {TEXT_BYTES}",
                text.text.len()
            ));
        }
        Ok(text)
    }

    /// The window of a segmented text: `least` bytes, or the widest step's
    /// blocks.
    fn window(&self, least: u64) -> Result<u64, String> {
        let mut widest = 0_u64;
        for step in 0..self.step_blocks.len() {
            widest = widest
                .max(window_layout(&self.blocks, self.block_range(step)).1);
        }
        let window = least.max(widest).next_multiple_of(LOAD_RUN);
        if window > WINDOW_LIMIT {
            return Err(format!(
                "one step's blocks span {widest} bytes, past the window's {WINDOW_LIMIT}"
            ));
        }
        Ok(window)
    }

    /// The blocks step `step` appended.
    fn block_range(&self, step: usize) -> std::ops::Range<usize> {
        self.step_blocks[step]
            ..self
                .step_blocks
                .get(step + 1)
                .copied()
                .unwrap_or(self.blocks.len())
    }

    /// Steps by segment, `[first, end)`: consecutive steps whose blocks fit
    /// `window` bytes together.
    fn segments(&self, window: u64) -> Result<Vec<(usize, usize)>, String> {
        let mut segments = Vec::new();
        let mut first = 0;
        for step in 0..self.step_blocks.len() {
            let range = self.step_blocks[first]..self.block_range(step).end;
            if step > first && window_layout(&self.blocks, range).1 > window {
                segments.push((first, step));
                first = step;
            }
        }
        if first < self.step_blocks.len() || segments.is_empty() {
            segments.push((first, self.step_blocks.len()));
        }
        Ok(segments)
    }

    fn lower_in(
        &self,
        layout: &Layout,
        segmented: Option<(u64, Vec<(usize, usize)>)>,
        sync: Option<Sync>,
    ) -> Result<StageText, String> {
        use crate::compiler::isa::{Condition, RngdAssembler, Width};
        // Linear memory: scratch, the constants, then a segmented text's
        // area (its coherence word, the segment images, the batch table and
        // the area's relocation groups).
        let scratch_at = layout.offset.next_multiple_of(256);
        let constants_at =
            (scratch_at + self.scratch_bytes).next_multiple_of(256);
        let area_at =
            (constants_at + self.constants.len() as u64).next_multiple_of(256);
        let mut area = vec![0_u8; AREA_HEADER as usize];
        // Data: blocks at their alignment, then the batch table.
        // A static block equal to an earlier one at its alignment shares its
        // place. A segmented text holds the segment loads' descriptors and
        // the window: every block takes its place in the window and its
        // bytes in its segment's image.
        let mut data = Vec::<u8>::new();
        let mut places = vec![0_u64; self.blocks.len()];
        let mut homes = vec![Target::Text(0); self.blocks.len()];
        let mut commands = Vec::<Command>::new();
        let mut firsts = Vec::<usize>::with_capacity(self.steps.len());
        // Synthetic blocks past the stage's: the window, then each load.
        let mut loads = Vec::<(u64, Dma)>::new();
        match &segmented {
            None => {
                let mut shared =
                    std::collections::BTreeMap::<&[u8], Vec<u64>>::new();
                for (index, block) in self.blocks.iter().enumerate() {
                    if !block.own
                        && let Some(&at) = shared
                            .get(block.bytes.as_slice())
                            .into_iter()
                            .flatten()
                            .find(|&&at| at % block.alignment == 0)
                    {
                        places[index] = at;
                        homes[index] = Target::Text(at);
                        continue;
                    }
                    let at =
                        data.len().next_multiple_of(block.alignment as usize);
                    data.resize(at, 0);
                    data.extend_from_slice(&block.bytes);
                    places[index] = at as u64;
                    homes[index] = Target::Text(at as u64);
                    if !block.own {
                        shared
                            .entry(block.bytes.as_slice())
                            .or_default()
                            .push(at as u64);
                    }
                }
                commands.extend(self.commands.iter().cloned());
                firsts.extend(self.steps.iter().map(|step| step.2));
            }
            Some((window, segments)) => {
                let window_at =
                    (segments.len() as u64 * 256).next_multiple_of(256);
                data.resize((window_at + window) as usize, 0);
                let window_id = BlockId(self.blocks.len() as u32);
                places.push(window_at);
                homes.push(Target::Text(window_at));
                for (segment, &(first, end)) in segments.iter().enumerate() {
                    let range = self.step_blocks[first]
                        ..self
                            .step_blocks
                            .get(end)
                            .copied()
                            .unwrap_or(self.blocks.len());
                    let (offsets, used) =
                        window_layout(&self.blocks, range.clone());
                    let image_at = area.len().next_multiple_of(256) as u64;
                    let length = used.next_multiple_of(LOAD_RUN).max(LOAD_RUN);
                    area.resize((image_at + length) as usize, 0);
                    for (index, offset) in range.zip(offsets) {
                        let block = &self.blocks[index];
                        let at = (image_at + offset) as usize;
                        area[at..at + block.bytes.len()]
                            .copy_from_slice(&block.bytes);
                        places[index] = window_at + offset;
                        homes[index] = Target::Area(image_at + offset);
                    }
                    let load = Dma::runs(
                        Address::linear(area_at + image_at),
                        Address::block(window_id),
                        LOAD_RUN,
                        length / LOAD_RUN,
                        LOAD_RUN,
                    )?;
                    loads.push((segment as u64 * 256, load));
                    places.push(segment as u64 * 256);
                    homes.push(Target::Text(segment as u64 * 256));
                    // The load enters before the segment's first command:
                    // every row before it has retired its commands.
                    let start = self
                        .steps
                        .get(first)
                        .map_or(self.commands.len(), |step| step.2);
                    let stop = self
                        .steps
                        .get(end)
                        .map_or(self.commands.len(), |step| step.2);
                    let descriptor =
                        BlockId(self.blocks.len() as u32 + 1 + segment as u32);
                    let at = commands.len();
                    commands.push(Command {
                        word: crate::compiler::isa::TucCommand::dma_w([
                            0, 1, 2, 3,
                        ])?
                        .0,
                        cells: vec![
                            Cell::at(
                                Address::block(descriptor),
                                LOAD_TAG << 40,
                            ),
                            Cell::immediate(EMPTY_DMA),
                            Cell::immediate(EMPTY_DMA),
                            Cell::immediate(EMPTY_DMA),
                        ],
                    });
                    commands.push(Command {
                        word: crate::compiler::isa::TucCommand::wait(
                            false,
                            1,
                            LOAD_TAG as u16,
                        )
                        .0,
                        cells: Vec::new(),
                    });
                    for step in first..end {
                        firsts.push(self.steps[step].2 - start + at + 2);
                    }
                    commands.extend(self.commands[start..stop].iter().cloned());
                }
            }
        }
        // Fields: (place, address) the entry writes; addresses of the Zero
        // base resolve here.
        let mut fields = Vec::<(Target, Address)>::new();
        let settle = |address: Address| -> Address {
            match address.base {
                Base::Scratch => Address {
                    base: Base::Linear,
                    addend: address.addend + scratch_at as i64,
                    ..address
                },
                Base::Constant => Address {
                    base: Base::Linear,
                    addend: address.addend + constants_at as i64,
                    ..address
                },
                _ => address,
            }
        };
        let place_field = |data: &mut Vec<u8>,
                           area: &mut Vec<u8>,
                           at: Target,
                           address: Address,
                           bits: u64,
                           fields: &mut Vec<(Target, Address)>|
         -> Result<(), String> {
            let address = settle(address);
            // A relocated field takes its bits in the addend: every base
            // stays below the bits a cell ORs in (tags from bit 40, SFR
            // fields from bit 24 over 24-bit local addresses).
            let value = match (address.base, address.index) {
                (Base::Zero, None) => address.addend as u64 | bits,
                _ => {
                    fields.push((
                        at,
                        Address {
                            addend: address.addend.wrapping_add(bits as i64),
                            ..address
                        },
                    ));
                    bits
                }
            };
            let (bytes, offset) = match at {
                Target::Text(offset) => (data, offset),
                Target::Area(offset) => (area, offset),
            };
            bytes[offset as usize..offset as usize + 8]
                .copy_from_slice(&value.to_le_bytes());
            Ok(())
        };
        for (index, block) in self.blocks.iter().enumerate() {
            for &(offset, address) in &block.fields {
                // A field's own bytes hold the bits ORed into it.
                let start = offset as usize;
                let bits = u64::from_le_bytes(
                    block.bytes[start..start + 8]
                        .try_into()
                        .map_err(|_| "field")?,
                );
                place_field(
                    &mut data,
                    &mut area,
                    homes[index].offset(u64::from(offset)),
                    address,
                    bits,
                    &mut fields,
                )?;
            }
        }
        for (at, load) in &loads {
            let bytes = load.bytes();
            data[*at as usize..*at as usize + 256].copy_from_slice(&bytes);
            place_field(
                &mut data,
                &mut area,
                Target::Text(at + 0x10),
                load.source,
                0,
                &mut fields,
            )?;
            place_field(
                &mut data,
                &mut area,
                Target::Text(at + 0x18),
                load.destination,
                0,
                &mut fields,
            )?;
        }
        // The batch table: per batch a header (commands | cells << 8 |
        // half << 16), the cells, the command words; a profiled step ends
        // with a mark header (MARK | step << 32). A segmented text keeps it
        // in its area.
        let in_area = segmented.is_some();
        let table_at = if in_area {
            area.len().next_multiple_of(8)
        } else {
            data.len().next_multiple_of(8)
        };
        if in_area {
            area.resize(table_at, 0);
        } else {
            data.resize(table_at, 0);
        }
        let mut table = Vec::<u8>::new();
        let mut table_fields = Vec::<(u64, Address, u64)>::new();
        let marks: std::collections::BTreeMap<usize, usize> = if layout
            .profile
            .is_some()
        {
            firsts
                .iter()
                .enumerate()
                .map(|(step, &first)| {
                    let end =
                        firsts.get(step + 1).copied().unwrap_or(commands.len());
                    (end, step, first)
                })
                .filter(|&(end, _, first)| end > first)
                .map(|(end, step, _)| (end, step))
                .collect()
        } else {
            Default::default()
        };
        // Barriers by the command they stand before.
        let mut barriers = std::collections::BTreeMap::<usize, usize>::new();
        for (step, &first) in firsts.iter().enumerate() {
            if self.steps[step].0 == "barrier" {
                *barriers.entry(first).or_default() += 1;
            }
        }
        let barrier_header = |table: &mut Vec<u8>, at: usize| {
            for _ in 0..barriers.get(&at).copied().unwrap_or(0) {
                table.extend_from_slice(&BARRIER.to_le_bytes());
            }
        };
        let (mut batches, mut cell_count) = (0_usize, 0_usize);
        let mut index = 0;
        let mut half = 0_u64;
        while index < commands.len() {
            barrier_header(&mut table, index);
            // One batch: commands while both bounds hold, up to a mark or
            // a barrier.
            let mut end = index;
            let mut cells = 0;
            while end < commands.len()
                && end - index < BATCH_COMMANDS
                && cells + commands[end].cells.len() <= BATCH_CELLS
            {
                cells += commands[end].cells.len();
                end += 1;
                if marks.contains_key(&end) || barriers.contains_key(&end) {
                    break;
                }
            }
            if end == index {
                return Err(String::from(
                    "a command takes more cells than a batch holds",
                ));
            }
            let header =
                (end - index) as u64 | (cells as u64) << 8 | half << 16;
            table.extend_from_slice(&header.to_le_bytes());
            let mut cell = 0_u32;
            let mut words = Vec::new();
            for command in &commands[index..end] {
                let mut word = command.word;
                for (slot, value) in command.cells.iter().enumerate() {
                    table_fields.push((
                        table.len() as u64,
                        value.at,
                        value.bits,
                    ));
                    table.extend_from_slice(&[0; 8]);
                    let shift = 19 - 6 * slot as u32;
                    word = (word & !(63 << shift))
                        | ((half as u32 * 32 + cell) << shift);
                    cell += 1;
                }
                words.push(word);
            }
            for word in words {
                table.extend_from_slice(&word.to_le_bytes());
            }
            table.resize(table.len().next_multiple_of(8), 0);
            if let Some(&step) = marks.get(&end) {
                let pairs = layout.profile.map_or(1, |(_, pairs)| pairs.max(1));
                let pair = step * pairs / self.steps.len().max(1);
                table.extend_from_slice(
                    &(MARK | (pair as u64) << 32).to_le_bytes(),
                );
            }
            cell_count += cells;
            batches += 1;
            half ^= 1;
            index = end;
        }
        barrier_header(&mut table, commands.len());
        table.extend_from_slice(&0_u64.to_le_bytes());
        if in_area {
            area.extend_from_slice(&table);
        } else {
            data.extend_from_slice(&table);
        }
        for (offset, at, bits) in table_fields {
            let target = if in_area {
                Target::Area(table_at as u64 + offset)
            } else {
                Target::Text(table_at as u64 + offset)
            };
            place_field(&mut data, &mut area, target, at, bits, &mut fields)?;
        }
        // Relocation groups: per base a header (kind | word << 8, count,
        // last base), then (field, addend) pairs; indexed fields last, each
        // whole. Fields in the area take the area's own groups there.
        let mut groups = [
            std::collections::BTreeMap::<(u64, u64), Vec<(u64, i64)>>::new(),
            std::collections::BTreeMap::new(),
        ];
        let mut indexed = [Vec::new(), Vec::new()];
        for &(target, address) in &fields {
            let key = match address.base {
                Base::Linear => (GROUP_LINEAR, 0),
                Base::Word(word) => (GROUP_WORD, u64::from(word)),
                Base::Value(word) => (GROUP_VALUE, u64::from(word)),
                Base::Block(_) => (GROUP_BLOCK, 0),
                Base::Global(_) => (GROUP_GLOBAL, 0),
                Base::Zero => (GROUP_ZERO, 0),
                Base::Scratch | Base::Constant => {
                    return Err(String::from("an unsettled linear field"));
                }
            };
            let addend = address.addend
                + match address.base {
                    Base::Block(block) | Base::Global(block) => places
                        .get(block.0 as usize)
                        .copied()
                        .ok_or("a field names a block past the schedule")?
                        as i64,
                    _ => 0,
                };
            let (side, at) = match target {
                Target::Text(at) => (0, at),
                Target::Area(at) => (1, at),
            };
            match address.index {
                Some(index) => indexed[side].push((at, key, addend, index)),
                None => groups[side].entry(key).or_default().push((at, addend)),
            }
        }
        let mut relocations_at = [0_u64; 2];
        let mut indexed_at = [0_u64; 2];
        for side in 0..2 {
            let bytes = if side == 0 { &mut data } else { &mut area };
            relocations_at[side] = bytes.len().next_multiple_of(8) as u64;
            bytes.resize(relocations_at[side] as usize, 0);
            for (&(kind, word), entries) in &groups[side] {
                bytes.extend_from_slice(&(kind | word << 8).to_le_bytes());
                bytes.extend_from_slice(&(entries.len() as u64).to_le_bytes());
                bytes.extend_from_slice(&UNPATCHED.to_le_bytes());
                for &(at, addend) in entries {
                    bytes.extend_from_slice(&at.to_le_bytes());
                    bytes.extend_from_slice(&addend.to_le_bytes());
                }
            }
            bytes.extend_from_slice(&0_u64.to_le_bytes());
        }
        // The indexed fields stay in the text: the entry reads them on
        // every call.
        for side in 0..2 {
            indexed_at[side] = data.len() as u64;
            for &(at, (kind, word), addend, index) in &indexed[side] {
                for value in [
                    at,
                    kind | word << 8,
                    addend as u64,
                    u64::from(index.word) | u64::from(index.bytes) << 32,
                    index.offset as u64,
                    index.scale as u64,
                ] {
                    data.extend_from_slice(&value.to_le_bytes());
                }
            }
            data.extend_from_slice(&[0_u8; 16]);
        }
        let area_bytes = area.len().next_multiple_of(256) as u64;
        area.resize(area_bytes as usize, 0);

        let mut a = RngdAssembler::new();
        let (stalled, done) = (a.label(), a.label());
        a.reserve_stack(ENTRY_FRAME)?;
        for register in 19..=30_u8 {
            a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
        }
        // X25: invocation words below the register file; X26: the data.
        let words_bytes = (layout.words as u64 * 8).next_multiple_of(64);
        a.mov_imm64(9, words_bytes)?;
        a.sub_reg64(25, 19, 9)?;
        let data_label = a.label();
        a.adr(26, data_label)?;

        // X27: the lead PE window of the fused group (global = window +
        // local); zero on one PE.
        a.mov_imm64(27, 0)?;
        if self.pes > 1 {
            a.mov_imm64(9, 0xfffe0)?;
            a.load(Width::Dword, 10, 9, 0)?;
            a.load(Width::Dword, 11, 9, 8)?;
            a.add_imm64(10, 10, 0x80)?;
            a.lsl_imm64(10, 10, 3)?;
            a.mov_imm64(12, 3)?;
            a.and_reg64(11, 11, 12)?;
            a.add_reg64(10, 10, 11)?;
            a.lsl_imm64(27, 10, 29)?;
        }
        // X28: the area through the PE caches. Its coherence word, read
        // through the device map, holds COHERENT once the caches hold no
        // line of the area older than its load: a fresh area first drops
        // every cached line of it.
        if in_area {
            a.mov_imm64(9, area_at)?;
            a.add_reg64(9, 20, 9)?;
            a.mov_imm64(10, HBM_WRITE_BACK_ALIAS)?;
            a.add_reg64(28, 9, 10)?;
            a.load(Width::Dword, 10, 9, 0)?;
            a.cmp_imm64(10, COHERENT as u16)?;
            let (coherent, sweep) = (a.label(), a.label());
            a.b_cond(Condition::Eq, coherent)?;
            a.mov_reg64(11, 28)?;
            a.mov_imm64(12, area_bytes)?;
            a.add_reg64(12, 28, 12)?;
            a.bind(sweep)?;
            a.dc_ivac(11)?;
            a.add_imm64(11, 11, 64)?;
            a.cmp_reg64(11, 12)?;
            a.b_cond(Condition::Cc, sweep)?;
            a.dsb_sy();
            a.mov_imm64(10, COHERENT)?;
            a.store(Width::Dword, 10, 28, 0)?;
            a.dc_cvac(28)?;
            a.dsb_sy();
            a.bind(coherent)?;
        }
        // Relocation groups: X21 cursor; a group whose base equals the one
        // it was patched with keeps its fields. X29: the fields' base.
        for side in 0..2 {
            if groups[side].is_empty() {
                continue;
            }
            let base = if side == 0 { 26 } else { 28 };
            let (group, base_ready, entries, next_group, groups_done) =
                (a.label(), a.label(), a.label(), a.label(), a.label());
            a.mov_reg64(29, base)?;
            a.mov_imm64(9, relocations_at[side])?;
            a.add_reg64(21, 29, 9)?;
            a.bind(group)?;
            a.load(Width::Dword, 9, 21, 0)?;
            a.cmp_imm64(9, 0)?;
            a.b_cond(Condition::Eq, groups_done)?;
            a.load(Width::Dword, 22, 21, 8)?;
            // X10: the group's base by kind.
            self.base_value(&mut a, 9, 10, base_ready)?;
            a.bind(base_ready)?;
            a.load(Width::Dword, 11, 21, 16)?;
            a.add_imm64(23, 21, 24)?;
            a.lsl_imm64(12, 22, 4)?;
            a.add_reg64(24, 23, 12)?;
            a.cmp_reg64(11, 10)?;
            a.b_cond(Condition::Eq, next_group)?;
            a.add_imm64(11, 21, 16)?;
            a.store(Width::Dword, 10, 11, 0)?;
            a.dc_cvac(11)?;
            a.bind(entries)?;
            a.cmp_reg64(23, 24)?;
            a.b_cond(Condition::Eq, next_group)?;
            a.load(Width::Dword, 11, 23, 0)?;
            a.load(Width::Dword, 12, 23, 8)?;
            a.add_reg64(12, 12, 10)?;
            a.add_reg64(11, 11, 29)?;
            a.store(Width::Dword, 12, 11, 0)?;
            a.dc_cvac(11)?;
            a.add_imm64(23, 23, 16)?;
            a.b(entries)?;
            a.bind(next_group)?;
            a.mov_reg64(21, 24)?;
            a.b(group)?;
            a.bind(groups_done)?;
        }
        // Indexed fields: base + addend + scale · the integer at entry.
        for side in 0..2 {
            if indexed[side].is_empty() {
                continue;
            }
            let (field, base_ready, wide, read, fields_done) =
                (a.label(), a.label(), a.label(), a.label(), a.label());
            a.mov_reg64(29, if side == 0 { 26 } else { 28 })?;
            a.mov_imm64(9, indexed_at[side])?;
            a.add_reg64(21, 26, 9)?;
            a.bind(field)?;
            a.load(Width::Dword, 9, 21, 8)?;
            a.cmp_imm64(9, 0)?;
            a.b_cond(Condition::Eq, fields_done)?;
            a.load(Width::Dword, 11, 21, 0)?;
            self.base_value(&mut a, 9, 10, base_ready)?;
            a.bind(base_ready)?;
            a.load(Width::Dword, 12, 21, 16)?;
            a.add_reg64(10, 10, 12)?;
            // X12: the integer's guest address; X13 its bytes.
            a.load(Width::Dword, 12, 21, 24)?;
            a.lsr_imm64(13, 12, 32)?;
            a.mov_imm64(14, 0xffff_ffff)?;
            a.and_reg64(12, 12, 14)?;
            a.lsl_imm64(12, 12, 3)?;
            a.add_reg64(12, 25, 12)?;
            a.load(Width::Dword, 12, 12, 0)?;
            a.load(Width::Dword, 14, 21, 32)?;
            a.add_reg64(12, 12, 14)?;
            a.add_reg64(12, 12, 20)?;
            a.cmp_imm64(13, 8)?;
            a.b_cond(Condition::Eq, wide)?;
            a.emit_word(0xb980_018c); // ldrsw x12, [x12]
            a.b(read)?;
            a.bind(wide)?;
            a.load(Width::Dword, 12, 12, 0)?;
            a.bind(read)?;
            a.load(Width::Dword, 14, 21, 40)?;
            a.mul_reg64(12, 12, 14)?;
            a.add_reg64(10, 10, 12)?;
            a.add_reg64(11, 11, 29)?;
            a.store(Width::Dword, 10, 11, 0)?;
            a.dc_cvac(11)?;
            a.add_imm64(21, 21, 48)?;
            a.b(field)?;
            a.bind(fields_done)?;
        }
        a.dsb_sy();
        // X24: the meeting words; X23: the barriers this cluster passed.
        if let Some(sync) = sync {
            a.mov_imm64(9, sync.at)?;
            a.add_reg64(24, 20, 9)?;
            a.load(Width::Dword, 23, 24, 8 * u32::from(sync.cluster))?;
        }
        // The batch submitter. X9 TUC base, X10 table cursor, X11 tail,
        // X12 commands of the batch before, X21 poll budget, X22 the tick
        // of the last mark.
        a.mov_imm64(9, 0x0c00_0000)?;
        a.mov_imm64(10, table_at as u64)?;
        a.add_reg64(10, if in_area { 28 } else { 26 }, 10)?;
        a.load(Width::Dword, 11, 9, 0x28)?;
        let idle = a.label();
        a.mov_imm64(21, POLL_LIMIT)?;
        a.bind(idle)?;
        a.load(Width::Dword, 13, 9, 0x20)?;
        a.cmp_reg64(13, 11)?;
        let started = a.label();
        a.b_cond(Condition::Eq, started)?;
        a.sub_imm64(21, 21, 1)?;
        a.cmp_imm64(21, 0)?;
        a.b_cond(Condition::Ne, idle)?;
        a.b(stalled)?;
        a.bind(started)?;
        a.mov_imm64(12, 0)?;
        a.emit_word(0xd53b_e056); // mrs x22, cntvct_el0
        let (next, room, copy, copied, place, placed, mark, drain) = (
            a.label(),
            a.label(),
            a.label(),
            a.label(),
            a.label(),
            a.label(),
            a.label(),
            a.label(),
        );
        let barrier = a.label();
        a.bind(next)?;
        a.emit_word(0xf840_854d); // ldr x13, [x10], #8
        a.cmp_imm64(13, 0)?;
        a.b_cond(Condition::Eq, drain)?;
        a.mov_imm64(14, MARK)?;
        a.and_reg64(14, 13, 14)?;
        a.cmp_imm64(14, 0)?;
        a.b_cond(Condition::Ne, mark)?;
        a.mov_imm64(14, BARRIER)?;
        a.and_reg64(14, 13, 14)?;
        a.cmp_imm64(14, 0)?;
        a.b_cond(Condition::Ne, barrier)?;
        // X14 commands, X15 cells, X16 half.
        a.emit_word(0x9240_1dae); // and x14, x13, #0xff
        a.emit_word(0xd348_3daf); // ubfx x15, x13, #8, #8
        a.emit_word(0xd350_5db0); // ubfx x16, x13, #16, #8
        // Room: every command but the batch before's has issued.
        a.mov_imm64(21, POLL_LIMIT)?;
        a.bind(room)?;
        a.load(Width::Dword, 17, 9, 0x20)?;
        a.sub_reg64(17, 11, 17)?;
        a.emit_word(0x9240_1631); // and x17, x17, #63
        a.cmp_reg64(17, 12)?;
        let roomy = a.label();
        a.b_cond(Condition::Ls, roomy)?;
        a.sub_imm64(21, 21, 1)?;
        a.cmp_imm64(21, 0)?;
        a.b_cond(Condition::Ne, room)?;
        a.b(stalled)?;
        a.bind(roomy)?;
        // Cells into the batch's half.
        a.add_imm64(17, 9, 0x200)?;
        a.emit_word(0x8b10_2231); // add x17, x17, x16, lsl #8
        a.bind(copy)?;
        a.cmp_imm64(15, 0)?;
        a.b_cond(Condition::Eq, copied)?;
        a.emit_word(0xf840_854d); // ldr x13, [x10], #8
        a.emit_word(0xf800_862d); // str x13, [x17], #8
        a.sub_imm64(15, 15, 1)?;
        a.b(copy)?;
        a.bind(copied)?;
        // Command words at ring cells (tail + i) mod 64.
        a.mov_reg64(15, 14)?;
        a.bind(place)?;
        a.cmp_imm64(15, 0)?;
        a.b_cond(Condition::Eq, placed)?;
        a.emit_word(0xb840_454d); // ldr w13, [x10], #4
        a.emit_word(0x9240_1570); // and x16, x11, #63
        a.emit_word(0x8b10_0930); // add x16, x9, x16, lsl #2
        a.store(Width::Word, 13, 16, 0x100)?;
        a.add_imm64(11, 11, 1)?;
        a.sub_imm64(15, 15, 1)?;
        a.b(place)?;
        a.bind(placed)?;
        a.add_imm64(10, 10, 7)?;
        a.emit_word(0x927d_f14a); // and x10, x10, #~7
        a.emit_word(0x9240_156b); // and x11, x11, #63
        a.dsb_sy();
        a.store(Width::Dword, 11, 9, 0x28)?;
        a.mov_reg64(12, 14)?;
        a.b(next)?;
        // A mark: drain, then add the ticks since the last mark to the
        // step's pair.
        a.bind(mark)?;
        if let Some((profile, _)) = layout.profile {
            let (poll, drained) = (a.label(), a.label());
            a.mov_imm64(21, POLL_LIMIT)?;
            a.bind(poll)?;
            a.load(Width::Dword, 17, 9, 0x20)?;
            a.cmp_reg64(17, 11)?;
            a.b_cond(Condition::Eq, drained)?;
            a.sub_imm64(21, 21, 1)?;
            a.cmp_imm64(21, 0)?;
            a.b_cond(Condition::Ne, poll)?;
            a.b(stalled)?;
            a.bind(drained)?;
            a.emit_word(0xd53b_e051); // mrs x17, cntvct_el0
            a.sub_reg64(15, 17, 22)?;
            a.mov_reg64(22, 17)?;
            a.lsr_imm64(13, 13, 32)?;
            a.lsl_imm64(13, 13, 4)?;
            a.mov_imm64(16, profile + 16)?;
            a.add_reg64(16, 16, 13)?;
            a.load(Width::Dword, 13, 16, 0)?;
            a.add_imm64(13, 13, 1)?;
            a.store(Width::Dword, 13, 16, 0)?;
            a.load(Width::Dword, 13, 16, 8)?;
            a.add_reg64(13, 13, 15)?;
            a.store(Width::Dword, 13, 16, 8)?;
            a.dc_civac(16)?;
            a.mov_imm64(12, 0)?;
        }
        a.b(next)?;
        // A barrier: drain, count it in this cluster's word, then wait for
        // every other cluster's word to reach the count.
        a.bind(barrier)?;
        {
            let (poll, drained) = (a.label(), a.label());
            a.mov_imm64(21, POLL_LIMIT)?;
            a.bind(poll)?;
            a.load(Width::Dword, 17, 9, 0x20)?;
            a.cmp_reg64(17, 11)?;
            a.b_cond(Condition::Eq, drained)?;
            a.sub_imm64(21, 21, 1)?;
            a.cmp_imm64(21, 0)?;
            a.b_cond(Condition::Ne, poll)?;
            a.b(stalled)?;
            a.bind(drained)?;
            a.dsb_sy();
            if let Some(sync) = sync {
                a.add_imm64(23, 23, 1)?;
                a.store(Width::Dword, 23, 24, 8 * u32::from(sync.cluster))?;
                a.dsb_sy();
                for other in
                    (0..sync.clusters).filter(|&other| other != sync.cluster)
                {
                    let (wait, met) = (a.label(), a.label());
                    a.mov_imm64(21, POLL_LIMIT)?;
                    a.bind(wait)?;
                    a.load(Width::Dword, 17, 24, 8 * u32::from(other))?;
                    a.cmp_reg64(17, 23)?;
                    a.b_cond(Condition::Cs, met)?;
                    a.sub_imm64(21, 21, 1)?;
                    a.cmp_imm64(21, 0)?;
                    a.b_cond(Condition::Ne, wait)?;
                    a.b(stalled)?;
                    a.bind(met)?;
                }
            }
            a.mov_imm64(12, 0)?;
            a.b(next)?;
        }
        // The queue drains: every command and its waits retire.
        a.bind(drain)?;
        let (poll, drained) = (a.label(), a.label());
        a.mov_imm64(21, POLL_LIMIT)?;
        a.bind(poll)?;
        a.load(Width::Dword, 17, 9, 0x20)?;
        a.cmp_reg64(17, 11)?;
        a.b_cond(Condition::Eq, drained)?;
        a.sub_imm64(21, 21, 1)?;
        a.cmp_imm64(21, 0)?;
        a.b_cond(Condition::Ne, poll)?;
        a.b(stalled)?;
        a.bind(drained)?;
        a.dsb_sy();
        a.mov_imm64(0, 0)?;
        a.b(done)?;
        // A stalled queue records the command head and tail and answers
        // STALLED: the call then runs its CPU body.
        a.bind(stalled)?;
        a.mov_imm64(2, 0x0c00_0000)?;
        a.load(Width::Dword, 3, 2, 0x20)?;
        a.load(Width::Dword, 4, 2, 0x28)?;
        a.lsl_imm64(4, 4, 8)?;
        a.orr_reg64(3, 3, 4)?;
        a.mov_imm64(10, STALL_RECORD)?;
        a.load(Width::Dword, 11, 10, 0)?;
        a.add_imm64(11, 11, 1)?;
        a.store(Width::Dword, 11, 10, 0)?;
        a.store(Width::Dword, 3, 10, 8)?;
        a.dc_civac(10)?;
        a.dsb_sy();
        a.mov_imm64(0, STALLED)?;
        a.bind(done)?;
        for register in 19..=30_u8 {
            a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
        }
        a.release_stack(ENTRY_FRAME)?;
        a.ret(30)?;
        while a.word_count() % 64 != 0 {
            a.emit_word(0);
        }
        a.bind(data_label)?;
        for chunk in data.chunks(4) {
            let mut word = [0_u8; 4];
            word[..chunk.len()].copy_from_slice(chunk);
            a.emit_word(u32::from_le_bytes(word));
        }
        let (table, end) = if in_area {
            let mut table = self.constants.clone();
            table.resize((area_at - constants_at) as usize, 0);
            table.extend_from_slice(&area);
            (table, area_at + area_bytes)
        } else {
            (
                self.constants.clone(),
                (constants_at + self.constants.len() as u64)
                    .next_multiple_of(256),
            )
        };
        Ok(StageText {
            text: a.finish()?,
            table: (constants_at, table),
            end,
            native_stack_bytes: ENTRY_FRAME as usize + 64,
            counts: (batches, commands.len(), cell_count, fields.len()),
            alignment: 256,
        })
    }

    /// X`out` = the base of relocation kind word X`kind` (kind | word << 8);
    /// branches to `ready`. Uses X13, X14.
    fn base_value(
        &self,
        a: &mut crate::compiler::isa::RngdAssembler,
        kind: u8,
        out: u8,
        ready: crate::compiler::isa::Label,
    ) -> Result<(), String> {
        use crate::compiler::isa::{Condition, Width};
        a.mov_imm64(13, 0xff)?;
        a.and_reg64(13, kind, 13)?;
        a.lsr_imm64(14, kind, 8)?;
        a.lsl_imm64(14, 14, 3)?;
        a.add_reg64(14, 25, 14)?;
        let cases = [
            GROUP_LINEAR,
            GROUP_WORD,
            GROUP_VALUE,
            GROUP_BLOCK,
            GROUP_GLOBAL,
        ];
        let labels = cases.map(|_| a.label());
        for (case, label) in cases.iter().zip(&labels) {
            a.cmp_imm64(13, *case as u16)?;
            a.b_cond(Condition::Eq, *label)?;
        }
        a.mov_imm64(out, 0)?;
        a.b(ready)?;
        for (case, label) in cases.iter().zip(labels) {
            a.bind(label)?;
            match *case {
                GROUP_LINEAR => a.mov_reg64(out, 20)?,
                GROUP_WORD => {
                    a.load(Width::Dword, out, 14, 0)?;
                    a.add_reg64(out, out, 20)?;
                }
                GROUP_VALUE => a.load(Width::Dword, out, 14, 0)?,
                GROUP_BLOCK => a.mov_reg64(out, 26)?,
                _ => a.add_reg64(out, 26, 27)?,
            }
            a.b(ready)?;
        }
        Ok(())
    }
}

/// One operator row kind of a closure and the record its rows carry.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Entry {
    pub row: Opcode,
    pub record: u32,
}

/// The operator rows of `records` by kind: every row kind and record pair
/// the rows of those records carry, read from the rows themselves.
pub fn entries(
    image: &RuntimeImage,
    records: impl IntoIterator<Item = u32>,
) -> Vec<Entry> {
    use polyasm_format::ir::{Program, Site};
    let program = image.program();
    let mut found = Vec::new();
    for record in records {
        for index in 0..Program::length(program, record) {
            let Some(opcode) = Program::at(program, Site { record, index })
            else {
                continue;
            };
            let Some(call) = operator::call(&opcode) else {
                continue;
            };
            found.push(Entry {
                row: opcode.opcode(),
                record: call.record,
            });
        }
    }
    found.sort_unstable();
    found.dedup();
    found
}

/// The row kinds among `entries`, each once.
pub fn kinds(entries: &[Entry]) -> Vec<Opcode> {
    let mut kinds = entries.iter().map(|entry| entry.row).collect::<Vec<_>>();
    kinds.sort_unstable();
    kinds.dedup();
    kinds
}

/// An arithmetic operation of the vector units, by `MapBinary` op code.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Arith {
    Add,
    Sub,
    Mul,
    Div,
    SigmoidMul,
}

impl Arith {
    fn of(code: u64) -> Option<Self> {
        Some(match code {
            0 => Self::Add,
            1 => Self::Sub,
            2 => Self::Mul,
            3 => Self::Div,
            _ => return None,
        })
    }
}

/// The encodings of one vector-unit arithmetic: left, right, output.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Format {
    F32,
    Bf16,
    F32ToBf16,
    F32Bf16ToBf16,
}

impl Format {
    const ALL: [Self; 4] =
        [Self::F32, Self::Bf16, Self::F32ToBf16, Self::F32Bf16ToBf16];

    fn codes(self) -> (u64, u64, u64) {
        let (f, b) = (
            operator::Encoding::F32.code(),
            operator::Encoding::Bf16.code(),
        );
        match self {
            Self::F32 => (f, f, f),
            Self::Bf16 => (b, b, b),
            Self::F32ToBf16 => (f, f, b),
            Self::F32Bf16ToBf16 => (f, b, b),
        }
    }

    /// The format of left, right and output codes; a scalar right operand
    /// takes the left's encoding.
    fn of(left: u64, right: Option<u64>, output: u64) -> Option<Self> {
        Self::ALL.into_iter().find(|format| {
            let (l, r, o) = format.codes();
            l == left
                && o == output
                && right.is_none_or(|right| right == r)
                && (right.is_some() || *format != Self::F32Bf16ToBf16)
        })
    }
}

/// The stream that answers one dense elementwise row, and whether it takes
/// the row's two inputs swapped: `MapBinary` op `op` over encodings (left,
/// right, out), `MapUnary` op `op` over (x, x, y) and `Convert` (op 0) over
/// (x, x, y). Square (op 37) is the product of the input with itself.
pub(crate) fn stream_rule(
    row: Opcode,
    op: u64,
    left: u64,
    right: u64,
    out: u64,
) -> Option<(Stream, bool)> {
    let (f, b) = (
        operator::Encoding::F32.code(),
        operator::Encoding::Bf16.code(),
    );
    let product = |left: u64, right: u64, out: u64| match (left, right, out) {
        (l, r, o) if l == b && r == b && o == b => {
            Some((Stream::MulBf16, false))
        }
        (l, r, o) if l == f && r == f && o == f => {
            Some((Stream::MulF32, false))
        }
        (l, r, o) if l == f && r == f && o == b => {
            Some((Stream::MulF32ToBf16, false))
        }
        _ => None,
    };
    match row {
        Opcode::MapBinary => match op {
            0 => match (left, right, out) {
                (l, r, o) if l == b && r == b && o == b => {
                    Some((Stream::AddBf16, false))
                }
                (l, r, o) if l == f && r == b && o == b => {
                    Some((Stream::AddF32Bf16ToBf16, false))
                }
                (l, r, o) if l == b && r == f && o == b => {
                    Some((Stream::AddF32Bf16ToBf16, true))
                }
                (l, r, o) if l == f && r == f && o == f => {
                    Some((Stream::AddF32, false))
                }
                (l, r, o) if l == f && r == f && o == b => {
                    Some((Stream::AddF32ToBf16, false))
                }
                (l, r, o) if l == f && r == b && o == f => {
                    Some((Stream::AddF32Bf16ToF32, false))
                }
                (l, r, o) if l == b && r == f && o == f => {
                    Some((Stream::AddF32Bf16ToF32, true))
                }
                _ => None,
            },
            2 => product(left, right, out),
            _ => None,
        },
        Opcode::MapUnary if op == 37 => product(left, left, out),
        Opcode::MapUnary if op == 13 && left == f && out == b => {
            Some((Stream::SiluF32ToBf16, false))
        }
        Opcode::MapUnary if op == 12 && left == f && out == f => {
            Some((Stream::SigmoidF32, false))
        }
        Opcode::MapUnary if op == 3 && left == f && out == f => {
            Some((Stream::ExpF32, false))
        }
        Opcode::MapUnary | Opcode::Convert
            if op == 0 && left == b && out == f =>
        {
            Some((Stream::WidenBf16, false))
        }
        Opcode::MapUnary | Opcode::Convert
            if op == 0 && left == f && out == b =>
        {
            Some((Stream::NarrowF32, false))
        }
        _ => None,
    }
}

/// One device program a dispatcher holds.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Routine {
    /// The matrix body over [`Forms::gemm_widths`].
    Matrix,
    /// [`crate::compiler::native_binary`]: operation, encodings, scalar right operand.
    Binary(Arith, Format, bool),
    /// [`crate::compiler::native_vector`]: Exp (true) or Sqrt (false) over FP32.
    Vector(bool),
    /// [`crate::compiler::native_reduce`]: Max (true) or Sum (false) over FP32.
    Reduce(bool),
    /// [`crate::compiler::native_argmax`]: the first index of the BF16 maximum.
    Argmax,
    /// [`crate::compiler::native_stream`]: one elementwise stream over dense arrays
    /// on the vector units of the fused PEs.
    Stream(Stream),
}

impl Routine {
    /// Every program, the binary ones in each operation, format and form.
    pub fn all() -> Vec<Self> {
        let mut all = vec![
            Self::Matrix,
            Self::Vector(true),
            Self::Vector(false),
            Self::Reduce(false),
            Self::Reduce(true),
            Self::Argmax,
        ];
        all.extend(native_stream::STREAMS.map(Self::Stream));
        for arith in [
            Arith::Add,
            Arith::Sub,
            Arith::Mul,
            Arith::Div,
            Arith::SigmoidMul,
        ] {
            for format in Format::ALL {
                all.push(Self::Binary(arith, format, false));
                if format != Format::F32Bf16ToBf16 {
                    all.push(Self::Binary(arith, format, true));
                }
            }
        }
        all
    }

    /// The program one [`Self::name`] names.
    pub fn named(name: &str) -> Option<Self> {
        Self::all()
            .into_iter()
            .find(|program| program.name() == name)
    }

    /// The program's name in a stage record.
    pub fn name(self) -> String {
        match self {
            Self::Matrix => String::from("matrix"),
            Self::Binary(arith, format, scalar) => format!(
                "binary-{arith:?}-{format:?}{}",
                if scalar { "-scalar" } else { "" }
            )
            .to_lowercase(),
            Self::Vector(exp) => {
                String::from(if exp { "vector-exp" } else { "vector-sqrt" })
            }
            Self::Reduce(max) => {
                String::from(if max { "reduce-max" } else { "reduce-sum" })
            }
            Self::Argmax => String::from("argmax"),
            Self::Stream(stream) => format!("stream-{stream:?}").to_lowercase(),
        }
    }
}

/// What the observed calls of a closure fix for its programs.
#[derive(Clone, Debug)]
pub struct Forms {
    /// Reduction lengths K of the `Gemm` calls: each compiles its own
    /// stationary, K-group or streamed block.
    pub gemm_widths: BTreeSet<u64>,
    /// The programs the observed descriptors take.
    pub programs: BTreeSet<Routine>,
    /// PEs of the fused group the stage runs on (1..=4).
    pub fused_pes: u8,
    /// Address bytes of the image: 4 reads the low word of a guest address.
    pub pointer_bytes: u8,
    /// Guest address of a 32-byte aligned scratch span of
    /// [`WORKSPACE_BYTES`] the vector programs stage their packets in.
    pub workspace: u64,
    /// Guest address of a 256-byte aligned span of [`Self::staging_bytes`]
    /// the routines stage intermediate operands in (a matrix product's FP32
    /// sums before its bias).
    pub staging: u64,
    /// Bytes the observed rows stage at most.
    pub staging_bytes: u64,
}

/// The element count of a dense operand, nothing for a strided one.
fn dense(operand: &operator::Operand) -> Option<u64> {
    let mut step = 1_u64;
    for axis in (0..operand.rank).rev() {
        if operand.extents[axis] != 1 && operand.strides[axis] != step as i64 {
            return None;
        }
        step = step.checked_mul(operand.extents[axis])?;
    }
    Some(step)
}

/// One descriptor's form as text: the row, its attribute words, and each
/// present operand's encoding code, extents and strides.
pub fn form_label(words: &[u64]) -> Option<String> {
    let descriptor = operator::Descriptor::read(words)?;
    let row = Opcode::from_tag(descriptor.head.tag)?;
    let mut text = format!("{row:?}");
    for index in 0..usize::from(descriptor.head.attributes) {
        text += &format!(" a{index}={:#x}", descriptor.attribute(index));
    }
    for slot in 0..usize::from(descriptor.head.operands) {
        if let Some(operand) = descriptor.operand(slot) {
            text += &format!(
                " {slot}:{}{:?}{:?}",
                operand.encoding.code(),
                &operand.extents[..operand.rank],
                &operand.strides[..operand.rank]
            );
        }
    }
    Some(text)
}

impl Forms {
    /// The forms of the observed descriptors `calls` (each one row's words).
    /// The staging span follows the workspace.
    pub fn of(
        calls: &[Vec<u64>],
        fused_pes: u8,
        pointer_bytes: u8,
        workspace: u64,
    ) -> Self {
        let mut forms = Self {
            gemm_widths: BTreeSet::new(),
            programs: BTreeSet::new(),
            fused_pes,
            pointer_bytes,
            workspace,
            staging: (workspace + WORKSPACE_BYTES).next_multiple_of(256),
            staging_bytes: 0,
        };
        for words in calls {
            forms.observe(words);
        }
        forms
    }

    /// Adds the programs one descriptor's rules take.
    pub fn observe(&mut self, words: &[u64]) {
        use operator::Encoding;
        let Some(descriptor) = operator::Descriptor::read(words) else {
            return;
        };
        let code = |slot: usize| {
            descriptor
                .operand(slot)
                .map(|operand| operand.encoding.code())
        };
        let (f32, bf16) = (Encoding::F32.code(), Encoding::Bf16.code());
        let Some(row) = Opcode::from_tag(descriptor.head.tag) else {
            return;
        };
        // A scalar right operand (MapBinary Add, Sub, Mul with a constant
        // or one element; MapUnary Neg as the product with -1) runs as a
        // stream over a staged run of the scalar.
        let scalar_op = match row {
            Opcode::MapBinary
                if descriptor.operand(1).is_none_or(|right| {
                    right.extents[..right.rank]
                        .iter()
                        .all(|&extent| extent == 1)
                }) =>
            {
                Some(descriptor.attribute(0))
            }
            Opcode::MapUnary if descriptor.attribute(0) == 1 => Some(2),
            _ => None,
        };
        let out_slot = if row == Opcode::MapBinary { 2 } else { 1 };
        if let (Some(op), Some(left), Some(out), Some(y)) = (
            scalar_op,
            code(0),
            code(out_slot),
            descriptor.operand(out_slot),
        ) {
            let stream = match (op, left, out) {
                (0 | 1, l, o) if l == f32 && o == f32 => Some(Stream::AddF32),
                (0 | 1, l, o) if l == f32 && o == bf16 => {
                    Some(Stream::AddF32ToBf16)
                }
                (0 | 1, l, o) if l == bf16 && o == bf16 => {
                    Some(Stream::AddF32Bf16ToBf16)
                }
                (0 | 1, l, o) if l == bf16 && o == f32 => {
                    Some(Stream::AddF32Bf16ToF32)
                }
                (2, l, o) if l == f32 && o == f32 => Some(Stream::MulF32),
                (2, l, o) if l == f32 && o == bf16 => {
                    Some(Stream::MulF32ToBf16)
                }
                (2, l, o) if l == bf16 && o == bf16 => Some(Stream::MulBf16),
                _ => None,
            };
            if let Some(stream) = stream {
                self.programs.insert(Routine::Stream(stream));
                let count = y.extents[..y.rank].iter().product::<u64>();
                self.staging_bytes =
                    self.staging_bytes.max((count * 4).next_multiple_of(256));
            }
        }
        // Streams by op code and encodings: the routine runs them over the
        // dense operands of a row or of each of its runs.
        let (input, output) = if row == Opcode::MapBinary {
            (0, 2)
        } else {
            (0, 1)
        };
        if matches!(row, Opcode::MapBinary | Opcode::MapUnary | Opcode::Convert)
        {
            let mut op = if row == Opcode::Convert {
                0
            } else {
                descriptor.attribute(0)
            };
            if row == Opcode::MapUnary
                && op == 32
                && f64::from_bits(descriptor.attribute(1)) == 2.0
            {
                op = 37;
            }
            let right = if row == Opcode::MapBinary {
                code(1)
            } else {
                code(0)
            };
            if let (Some(left), Some(right), Some(out)) =
                (code(input), right, code(output))
                && let Some((stream, _)) =
                    stream_rule(row, op, left, right, out)
            {
                self.programs.insert(Routine::Stream(stream));
            }
        }
        match row {
            Opcode::Gemm => {
                if let Some(a) = descriptor.operand(0)
                    && a.rank >= 2
                {
                    self.gemm_widths.insert(a.extents[a.rank - 1]);
                    self.programs.insert(Routine::Matrix);
                    // FP32 factors narrow to BF16 in the staging span's end.
                    let mut need = 0;
                    for slot in [0, 1] {
                        if let Some(factor) = descriptor.operand(slot)
                            && factor.encoding.code() == f32
                            && let Some((_, last)) = factor.span()
                        {
                            need +=
                                ((last as u64 + 1) * 2).next_multiple_of(256);
                            self.programs
                                .insert(Routine::Stream(Stream::NarrowF32));
                        }
                    }
                    self.staging_bytes = self.staging_bytes.max(need);
                    // A bias: FP32 sums staged, then the bias stream into Y.
                    if let (Some(y), Some(bias)) =
                        (descriptor.operand(2), descriptor.operand(3))
                    {
                        let count = y.extents[..y.rank].iter().product::<u64>();
                        self.staging_bytes = self
                            .staging_bytes
                            .max((count * 4).next_multiple_of(256) + need);
                        let stream =
                            match (y.encoding.code(), bias.encoding.code()) {
                                (y, b) if y == bf16 && b == bf16 => {
                                    Some(Stream::AddF32Bf16ToBf16)
                                }
                                (y, b) if y == f32 && b == bf16 => {
                                    Some(Stream::AddF32Bf16ToF32)
                                }
                                (y, b) if y == bf16 && b == f32 => {
                                    Some(Stream::AddF32ToBf16)
                                }
                                (y, b) if y == f32 && b == f32 => {
                                    Some(Stream::AddF32)
                                }
                                _ => None,
                            };
                        self.programs.extend(stream.map(Routine::Stream));
                    }
                }
            }
            Opcode::MapBinary => {
                let (Some(arith), Some(left), Some(output)) =
                    (Arith::of(descriptor.attribute(0)), code(0), code(2))
                else {
                    return;
                };
                let count = descriptor.operand(2).and_then(dense);
                let right = descriptor.operand(1);
                let scalar = right.is_none_or(|right| {
                    dense(right) == Some(1) && count != Some(1)
                });
                let right = if scalar { None } else { code(1) };
                if let Some(format) = Format::of(left, right, output) {
                    self.programs
                        .insert(Routine::Binary(arith, format, scalar));
                }
            }
            // `Reduce` rows wait for the vector-unit reduction Mains: the
            // core-packed tree and argmax programs give wrong sums on the
            // card (`benchmarks/rngd-rows-20261006T182707`), so their rows
            // execute the call they carry.
            Opcode::MapUnary | Opcode::Convert => {
                let (Some(x), Some(y)) = (code(0), code(1)) else {
                    return;
                };
                let op = if row == Opcode::Convert {
                    0
                } else {
                    descriptor.attribute(0)
                };
                match op {
                    3 | 9 if x == f32 && y == f32 => {
                        self.programs.insert(Routine::Vector(op == 3));
                    }
                    1 => {
                        if let Some(format) = Format::of(x, None, y) {
                            self.programs.insert(Routine::Binary(
                                Arith::Mul,
                                format,
                                true,
                            ));
                        }
                    }
                    37 => {
                        if let Some(format) = Format::of(x, Some(x), y) {
                            self.programs.insert(Routine::Binary(
                                Arith::Mul,
                                format,
                                false,
                            ));
                        }
                    }
                    32 if f64::from_bits(descriptor.attribute(1)) == 2.0 => {
                        if let Some(format) = Format::of(x, Some(x), y) {
                            self.programs.insert(Routine::Binary(
                                Arith::Mul,
                                format,
                                false,
                            ));
                        }
                    }
                    13 => {
                        if let Some(format) = Format::of(x, Some(x), y) {
                            self.programs.insert(Routine::Binary(
                                Arith::SigmoidMul,
                                format,
                                false,
                            ));
                        }
                    }
                    12 => {
                        if let Some(format) = Format::of(x, None, y) {
                            self.programs.insert(Routine::Binary(
                                Arith::SigmoidMul,
                                format,
                                true,
                            ));
                        }
                    }
                    0 if x == f32 && y == bf16 => {
                        self.programs.insert(Routine::Binary(
                            Arith::Mul,
                            Format::F32ToBf16,
                            true,
                        ));
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
}

/// A body that answers every call with [`TRAPPED`]: the replacement of the
/// record an operator row carries where that record leaves the device.
pub fn trap() -> Vec<u8> {
    [0xd280_0000 | (TRAPPED as u32) << 5, 0xd65f_03c0_u32]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect()
}
