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
use polytime_core::ir::Image;

use crate::compiler::{
    native_matmul::schedule::{self, Place},
    native_stream::Stream,
};
use crate::consts::compiler::lower::rngd::rows::{
    AGAIN, AREA_HEADER, BARRIER, BATCH_CELLS, BATCH_COMMANDS, CHAIN_LOOKAHEAD,
    CHAIN_ROWS, COHERENT, EARLY_ROW_BYTES, EARLY_STEPS, ENGINE_PROGRAMS,
    ENTRY_FRAME, FIRST_STEPS, GATE, GROUP_BLOCK, GROUP_FAR, GROUP_GLOBAL,
    GROUP_LINEAR, GROUP_VALUE, GROUP_WORD, GROUP_ZERO, JUMP, LOAD_RUN,
    LOAD_TAG, MAIN_END, MAIN_SFR, MAIN_SHIFT, MARK, OPCODE_EXEC, OPCODE_LOAD,
    OPCODE_SET, OPCODE_WAIT, PANEL_STEPS, PASSED_ATTEND_KEYS, POLL_LIMIT,
    SEGMENTED_TEXT_LIMIT, SETTLED, SIGNATURE_REGISTERS, SKIP, STALL_RECORD,
    STALLED, TABLE_STEPS, UNPATCHED, WAIT_DMA, WINDOW_AT, WINDOW_BYTES,
    WINDOW_LIMIT,
};
pub(crate) use crate::consts::compiler::lower::rngd::rows::{
    BASE_ALIGN, EMPTY_DMA, HBM_WRITE_BACK_ALIAS, TEXT_BYTES, TRAPPED,
};

// ---------------------------------------------------------------------------
// Stage schedule: every row of a replayed stage compiles to unit commands
// ---------------------------------------------------------------------------

/// One data block of a schedule, by ordinal.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct BlockId(pub(crate) u32);

/// What a run-time address or value counts from.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Base {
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

/// An integer of the call's memory scaled into an address: `scale` times the
/// signed little-endian integer of `bytes` (4 or 8) at the guest address
/// invocation word `word` holds plus `offset`, or at linear-memory byte
/// `offset` where `word` is `None`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Index {
    pub(crate) word: Option<u32>,
    pub(crate) offset: i64,
    pub(crate) bytes: u8,
    pub(crate) scale: i64,
    /// A step of the stage writes the integer: the stage reads it once every
    /// step before the step it addresses for has retired, else at entry.
    pub(crate) late: bool,
    /// The linear-memory bytes `start..end` of the allocation the address
    /// moves in, for every integer the stage serves.
    pub(crate) bounds: Option<(i64, i64)>,
}

/// The range a row-written integer takes on every call the stage serves:
/// the integer at `at` (its base `Linear` or `Word`, no index) of `bytes`
/// bytes (1, 2, 4 or 8; one of 1 or 2 bytes reads sign-extended where
/// `signed`) lies in `low..=high` and equals none of `except`; any other
/// integer answers [`TRAPPED`] and the call runs its CPU body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Guard {
    pub(crate) at: Address,
    pub(crate) bytes: u8,
    pub(crate) signed: bool,
    pub(crate) low: i64,
    pub(crate) high: i64,
    pub(crate) except: Vec<i64>,
}

impl Guard {
    /// The integer's width word of its record: its bytes, with bit 8 set
    /// where one of 1 or 2 bytes reads sign-extended.
    fn width(&self) -> u64 {
        u64::from(self.bytes) | u64::from(self.signed && self.bytes < 4) << 8
    }
}

/// A run-time address or value: `base` plus `addend`, plus the scaled
/// integer of `index`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Address {
    pub(crate) base: Base,
    pub(crate) addend: i64,
    pub(crate) index: Option<Index>,
}

impl Address {
    /// The value `value` itself.
    pub(crate) const fn zero(value: u64) -> Self {
        Self {
            base: Base::Zero,
            addend: value as i64,
            index: None,
        }
    }

    /// Guest linear-memory byte `offset`.
    pub(crate) const fn linear(offset: u64) -> Self {
        Self {
            base: Base::Linear,
            addend: offset as i64,
            index: None,
        }
    }

    /// The guest byte invocation word `word` points at, plus `offset`.
    pub(crate) const fn word(word: u32, offset: i64) -> Self {
        Self {
            base: Base::Word(word),
            addend: offset,
            index: None,
        }
    }

    /// The PE-local address of `block`.
    pub(crate) const fn block(block: BlockId) -> Self {
        Self {
            base: Base::Block(block),
            addend: 0,
            index: None,
        }
    }

    /// `block` in the lead PE's global window.
    pub(crate) const fn global(block: BlockId) -> Self {
        Self {
            base: Base::Global(block),
            addend: 0,
            index: None,
        }
    }

    /// This address `bytes` further on.
    pub(crate) const fn offset(self, bytes: i64) -> Self {
        Self {
            addend: self.addend + bytes,
            ..self
        }
    }

    /// `block` as fused PE `pe`'s DMA engine reads it.
    pub(crate) const fn descriptor(block: BlockId, pe: usize) -> Self {
        if pe == 0 {
            Self::block(block)
        } else {
            Self::global(block)
        }
    }

    /// The power of two the run-time address is a multiple of: linear
    /// memory, ports, scratch and constants start on 256-byte boundaries,
    /// schedule blocks on 8-byte ones.
    pub(crate) fn align(&self) -> u64 {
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
pub(crate) struct View {
    pub(crate) at: Address,
    pub(crate) encoding: operator::Encoding,
    pub(crate) rank: usize,
    /// Outermost first.
    pub(crate) extents: [u64; operator::RANK],
    /// Signed, in elements; 0 broadcasts.
    pub(crate) strides: [i64; operator::RANK],
    /// What the row does with the operand.
    pub(crate) role: operator::Role,
}

impl View {
    /// Elements the view names.
    pub(crate) fn elements(&self) -> u64 {
        self.extents[..self.rank].iter().product()
    }

    /// Bytes of one element; nothing for block encodings.
    pub(crate) fn element_bytes(&self) -> Option<u64> {
        match self.encoding.block() {
            (1, bytes) => Some(bytes),
            _ => None,
        }
    }

    /// The element count of a dense row-major view.
    pub(crate) fn dense(&self) -> Option<u64> {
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
    pub(crate) fn span(&self) -> Option<(i64, u64)> {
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
    pub(crate) fn of(operand: &operator::Operand, at: Address) -> Self {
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
pub(crate) struct Form {
    pub(crate) row: Opcode,
    /// Descriptor slot order; an absent slot is `None`.
    pub(crate) operands: Vec<Option<View>>,
    pub(crate) attributes: Vec<u64>,
}

impl Form {
    pub(crate) fn operand(&self, slot: usize) -> Option<&View> {
        self.operands.get(slot).and_then(Option::as_ref)
    }

    pub(crate) fn attribute(&self, index: usize) -> u64 {
        self.attributes.get(index).copied().unwrap_or(0)
    }

    /// The form as text: the row, its attribute words, each present
    /// operand's encoding code, extents, strides and address.
    pub(crate) fn label(&self) -> String {
        let mut text = format!("{:?}", self.row);
        for (index, attribute) in self.attributes.iter().enumerate() {
            text += &format!(" a{index}={attribute:#x}");
        }
        for (slot, view) in self.operands.iter().enumerate() {
            if let Some(view) = view {
                text += &format!(
                    " {slot}:{}{:?}{:?}@{:?}{:+}{}",
                    view.encoding.code(),
                    &view.extents[..view.rank],
                    &view.strides[..view.rank],
                    view.at.base,
                    view.at.addend,
                    if view.at.index.is_some() {
                        "+index"
                    } else {
                        ""
                    }
                );
            }
        }
        text
    }
}

/// One operand cell of a command: the resolved address or value, OR `bits`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Cell {
    pub(crate) at: Address,
    pub(crate) bits: u64,
}

impl Cell {
    pub(crate) const fn immediate(value: u64) -> Self {
        Self {
            at: Address::zero(0),
            bits: value,
        }
    }

    pub(crate) const fn at(at: Address, bits: u64) -> Self {
        Self { at, bits }
    }
}

/// A tensor DMA descriptor whose bases resolve at entry: the 256-byte
/// layout of `isa::DirectDmaDescriptor` with its mode, selector, access
/// count and tail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Dma {
    /// +0x00: direct 0, source indirect 1, destination indirect 2.
    pub(crate) mode: u64,
    /// +0x08: selected axis (bits 0..2) and list-address form (bit 8).
    pub(crate) select: u16,
    /// +0x0c: indirect accesses.
    pub(crate) accesses: u32,
    pub(crate) source: Address,
    pub(crate) destination: Address,
    pub(crate) source_limits: [u16; 8],
    pub(crate) source_strides: [i32; 8],
    pub(crate) destination_limits: [u16; 8],
    pub(crate) destination_strides: [i32; 8],
    /// +0x80: list addresses or byte deltas.
    pub(crate) tail: [i32; 32],
}

impl Dma {
    /// A direct transfer.
    pub(crate) fn direct(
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
    pub(crate) fn runs(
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

/// The base fields of a direct descriptor moving `source` to `destination`.
/// A side whose address counts a run-time integer takes the supplied
/// expert gather's indirect form (mid_tokenwise_moe DMA_W 575, the KV
/// scatter DMA_W 1768): source indirect (mode 1), else destination indirect
/// (mode 2), on the axis past the loop axes (limit 1) with one access. The
/// answer holds the two base fields' addresses past the integer and the
/// field of the tail's first byte delta, the integer's scaled bytes.
pub(crate) fn indirect(
    descriptor: &mut [u8; 256],
    source: Address,
    destination: Address,
) -> (Address, Address, Option<Address>) {
    let half =
        |at: usize| u16::from_le_bytes([descriptor[at], descriptor[at + 1]]);
    let word = |at: usize| {
        u32::from_le_bytes([
            descriptor[at],
            descriptor[at + 1],
            descriptor[at + 2],
            descriptor[at + 3],
        ])
    };
    let axis = (1..8)
        .rev()
        .find(|&axis| {
            half(0x20 + 2 * axis) > 1
                || half(0x50 + 2 * axis) > 1
                || word(0x30 + 4 * axis) != 0
                || word(0x60 + 4 * axis) != 0
        })
        .map_or(1, |axis| axis + 1);
    let direct = descriptor[0..8] == [0; 8];
    let (mode, indexed) = match (source.index, destination.index) {
        _ if !direct || axis >= 8 => return (source, destination, None),
        (Some(index), _) => (1_u64, index),
        (None, Some(index)) => (2, index),
        (None, None) => return (source, destination, None),
    };
    let past = |at: Address, side: u64| {
        if side == mode {
            Address { index: None, ..at }
        } else {
            at
        }
    };
    descriptor[0..8].copy_from_slice(&mode.to_le_bytes());
    descriptor[8..10].copy_from_slice(&(axis as u16).to_le_bytes());
    descriptor[12..16].copy_from_slice(&1_u32.to_le_bytes());
    (
        past(source, 1),
        past(destination, 2),
        Some(Address {
            base: Base::Zero,
            addend: 0,
            index: Some(indexed),
        }),
    )
}

/// A unit program: `Ok(true)` when it compiled the row into the unit,
/// `Ok(false)` when the form lies outside its rules.
pub(crate) type Program = fn(&Form, &mut Unit) -> Result<bool, String>;

/// A unit program of a row and the later rows it takes into its pass:
/// `Ok(true)` when it compiled them all into the unit, `Ok(false)` when the
/// rows lie outside its rules.
type Pair = fn(&Form, &[Form], &mut Unit) -> Result<bool, String>;

/// Every program the engine asks, in order.
pub(crate) fn programs() -> Vec<(&'static str, Program)> {
    let mut programs: Vec<(&'static str, Program)> = Vec::new();
    programs.extend_from_slice(ENGINE_PROGRAMS);
    programs.extend_from_slice(super::dma::PROGRAMS);
    programs.extend_from_slice(super::dpe::TRANSPOSE_PROGRAMS);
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
        16..=18 => 0,
        _ => return None,
    })
}

/// What one row's program adds to its stage's schedule.
pub(crate) struct Unit {
    pes: u8,
    first_block: u32,
    blocks: Vec<Block>,
    commands: Vec<Command>,
    /// The stage's constant bytes, this row's appended past `pool_mark`.
    pool: Vec<u8>,
    scratch: u64,
    /// The pair table of the MXFP4 dequantization stands in the vector
    /// table registers (a TAB of it ran in the cluster's steps so far).
    tabled: bool,
    /// The fused MXFP4 product after this row's ([`early_product`]), whose
    /// spans and rows this row's product posts where it stages them.
    early: Option<Form>,
    /// The product before this row posted its spans and rows.
    posted: bool,
    /// Where the product before this row posted them.
    place: Option<Place>,
    /// This row's product posted the next product's spans and rows.
    staged: bool,
    /// Where this row's product posted them.
    staged_place: Option<Place>,
    /// This row's product took the spans and rows posted for it.
    consumed: bool,
    /// The step before this row posted the pair table on `G_TABLE_TAG`
    /// ([`first_product`]).
    held: bool,
    /// The step before this row posted its first K-group panel
    /// ([`panel_product`]).
    prefetched: bool,
    /// The BF16 product whose every panel this row's fused MXFP4 product
    /// posts into the far buffers ([`panel_product`] with `far`).
    far: Option<Form>,
    /// This row's fused MXFP4 product posted them.
    far_posted: bool,
    /// The fused MXFP4 product before this row posted every panel of this
    /// row's product into the far buffers.
    far_taken: bool,
    /// The kept K/V pass right past this row's walk of far panels, whose
    /// panels that walk posts into buffers A and B ([`pair_product`]).
    pair: Option<(Form, Form)>,
    /// This row's walk posted them.
    pair_posted: bool,
    /// The walk before this row posted the panels of this row's kept pass.
    pair_taken: bool,
    /// By the rows its pass takes (none, one, two): the BF16 product past
    /// this row's product, barriers and small rows, with its own pass's
    /// rows, whose first ring panel this row's ring posts behind its last
    /// weights ([`next_product`]).
    next: [Option<(Form, Vec<Form>)>; 3],
    /// This row's ring posted the first ring panel of `next[skip]`.
    next_posted: Option<usize>,
}

impl Unit {
    /// Fused PEs of the stage, 1..=4.
    pub(crate) fn pes(&self) -> u8 {
        self.pes
    }

    /// Whether the pair table stands in the vector table registers.
    pub(crate) fn tabled(&self) -> bool {
        self.tabled
    }

    /// The row's commands load the pair table into the table registers.
    pub(crate) fn table(&mut self) {
        self.tabled = true;
    }

    /// The fused MXFP4 product after this row's whose spans and rows this
    /// row's product posts where it stages them.
    pub(crate) fn early(&self) -> Option<&Form> {
        self.early.as_ref()
    }

    /// Whether the product before this row posted its spans and rows.
    pub(crate) fn posted(&self) -> bool {
        self.posted
    }

    /// Where the product before this row posted its spans and rows.
    pub(crate) fn place(&self) -> Option<Place> {
        self.place
    }

    /// This row's product posts the next product's spans and rows at
    /// `place`.
    pub(crate) fn stage(&mut self, place: Place) {
        self.staged = true;
        self.staged_place = Some(place);
    }

    /// This row's product takes the spans and rows posted for it.
    pub(crate) fn consume(&mut self) {
        self.consumed = true;
    }

    /// Whether the step before this row posted the pair table.
    pub(crate) fn held(&self) -> bool {
        self.held
    }

    /// Whether the step before this row posted its first K-group panel.
    pub(crate) fn prefetched(&self) -> bool {
        self.prefetched
    }

    /// The BF16 product whose every panel this row's fused MXFP4 product
    /// posts into the far buffers.
    pub(crate) fn far(&self) -> Option<&Form> {
        self.far.as_ref()
    }

    /// This row's fused MXFP4 product posts the far panels.
    pub(crate) fn far_post(&mut self) {
        self.far_posted = true;
    }

    /// Whether the fused MXFP4 product before this row posted every panel
    /// of this row's product into the far buffers.
    pub(crate) fn far_taken(&self) -> bool {
        self.far_taken
    }

    /// The kept K/V pass whose panels this row's walk posts into buffers A
    /// and B.
    pub(crate) fn pair(&self) -> Option<&(Form, Form)> {
        self.pair.as_ref()
    }

    /// This row's walk posts the kept pass's panels.
    pub(crate) fn pair_post(&mut self) {
        self.pair_posted = true;
    }

    /// Whether the walk before this row posted the panels of this row's
    /// kept pass.
    pub(crate) fn pair_taken(&self) -> bool {
        self.pair_taken
    }

    /// The BF16 product (with its pass's rows) past this row's product and
    /// the `skip` rows its pass takes, whose first ring panel this row's
    /// ring posts behind its last weights.
    pub(crate) fn next(&self, skip: usize) -> Option<&(Form, Vec<Form>)> {
        self.next.get(skip)?.as_ref()
    }

    /// This row's ring posts the first ring panel of `next(skip)`.
    pub(crate) fn next_post(&mut self, skip: usize) {
        self.next_posted = Some(skip);
    }

    fn push_block(&mut self, block: Block) -> BlockId {
        self.blocks.push(block);
        BlockId(self.first_block + self.blocks.len() as u32 - 1)
    }

    /// Read-only bytes in the PE-local text (Main and Sub images, page
    /// tables); equal bytes of the stage share one place.
    pub(crate) fn block(&mut self, bytes: &[u8], alignment: u64) -> BlockId {
        self.push_block(Block {
            bytes: bytes.to_vec(),
            alignment: alignment.max(8),
            fields: Vec::new(),
            own: false,
        })
    }

    /// PE-local bytes the row's commands write (index lists, staged words):
    /// a place of the block's own, holding `bytes` at load.
    pub(crate) fn local(&mut self, bytes: &[u8], alignment: u64) -> BlockId {
        self.push_block(Block {
            bytes: bytes.to_vec(),
            alignment: alignment.max(8),
            fields: Vec::new(),
            own: true,
        })
    }

    /// Bytes with u64 fields at `fields` (byte offsets) the entry writes
    /// with their resolved addresses.
    pub(crate) fn patched(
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

    /// A 256-byte aligned tensor DMA descriptor ([`indirect`]).
    pub(crate) fn dma(&mut self, descriptor: &Dma) -> BlockId {
        let mut bytes = descriptor.bytes();
        let (source, destination, delta) =
            indirect(&mut bytes, descriptor.source, descriptor.destination);
        let mut fields = vec![(0x10, source), (0x18, destination)];
        fields.extend(delta.map(|delta| (0x80, delta)));
        self.patched(&bytes, 256, &fields)
    }

    /// `bytes` of linear memory, 256-byte aligned, the row's own.
    pub(crate) fn scratch(&mut self, bytes: u64) -> Address {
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
    pub(crate) fn constant(&mut self, bytes: &[u8]) -> Address {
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
    pub(crate) fn command(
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
pub(crate) enum Step {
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
    /// The queue drains and the stage reads a row-written integer: the call
    /// keeps the traced path while it lies in the guard's range.
    Guard(Guard),
    /// The queue drains and the stage reads a row-written integer: the
    /// steps up to the [`Step::Land`] of `to` run where it lies in the
    /// guard's range, and the stage passes them for every other integer.
    Skip {
        guard: Guard,
        to: u32,
    },
    /// Where the [`Step::Skip`] and [`Step::Again`] steps of its identifier
    /// land.
    Land(u32),
    /// The queue drains and the stage reads a row-written integer: the
    /// stage moves back to the [`Step::Land`] of `to` where it lies in the
    /// guard's range and equals none of its excepted values, and goes on
    /// past this step for every other integer (the end of a loop pass).
    Again {
        guard: Guard,
        to: u32,
    },
}

/// The meeting words of a stage over several PE clusters of one chip: one
/// u64 per cluster at linear offset `at`, each the count of barriers its
/// cluster has passed. A cluster passes a barrier once every other
/// cluster's word reaches its own.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Sync {
    pub(crate) at: u64,
    pub(crate) cluster: u8,
    pub(crate) clusters: u8,
}

/// A compiled stage: its commands, blocks and constants, and per step the
/// program that took it.
#[derive(Clone, Debug)]
pub(crate) struct Compiled {
    pub(crate) pes: u8,
    blocks: Vec<Block>,
    commands: Vec<Command>,
    /// Per step: the program's name, the step's form and its first command.
    pub(crate) steps: Vec<(&'static str, String, usize)>,
    /// Constant bytes, 256-byte aligned pieces.
    pub(crate) constants: Vec<u8>,
    /// Scratch bytes of the widest row.
    pub(crate) scratch_bytes: u64,
    /// Per step: its first block.
    step_blocks: Vec<usize>,
    /// The guards of the stage, by the step they stand at.
    guards: Vec<(usize, Guard)>,
    /// The skips of the stage, by the step they stand at, each with its
    /// landing's identifier and whether it moves back where its integer
    /// lies inside its range ([`Step::Again`]).
    skips: Vec<(usize, Guard, u32, bool)>,
    /// The landings of the stage, by the step they stand at.
    lands: Vec<(usize, u32)>,
    /// Per step: the bytes it writes, by base (`low..high`).
    written: Vec<Vec<(Base, i64, i64)>>,
    /// The pair table stands in the vector table registers past the
    /// steps so far ([`Unit::tabled`]).
    tabled: bool,
    /// The step whose fused MXFP4 product takes the spans and rows a step
    /// before it posted ([`Unit::posted`]).
    posted: Option<usize>,
    /// Where that step posted them ([`Unit::place`]).
    place: Option<Place>,
    /// The step whose fused MXFP4 product takes the pair table a step
    /// before it posted ([`Unit::held`]).
    table: Option<usize>,
    /// The step whose BF16 product takes the first panel a step before it
    /// posted ([`Unit::prefetched`]).
    panel: Option<usize>,
    /// That panel is the first ring panel of the product's pass with the
    /// products right past it ([`pass_rows`]): the pass alone takes it.
    pass: bool,
    /// The step whose BF16 product takes the panels a fused MXFP4 product
    /// before it posted into the far buffers ([`Unit::far_taken`]).
    far: Option<usize>,
    /// The step whose kept pass takes the panels the walk before it posted
    /// into buffers A and B ([`Unit::pair_taken`]).
    pair: Option<usize>,
}

/// The step past the fused MXFP4 product at `index` whose spans and rows
/// that product posts behind its own dequantization, and its form: the
/// next `Gemm` within [`EARLY_STEPS`] steps past rows of elementwise
/// kinds alone, each of whose operands spans at most [`EARLY_ROW_BYTES`]
/// (their runs stay below the exponent and code areas), the integers its
/// addresses count written ahead of `index`, and a form whose fused
/// program takes the posted spans and rows.
fn early_product(
    steps: &[Step],
    index: usize,
    pes: u8,
) -> Option<(usize, Form)> {
    let Step::Row(form) = &steps[index] else {
        return None;
    };
    if form.row != Opcode::Gemm
        || form
            .operand(1)
            .is_none_or(|b| b.encoding != operator::Encoding::E2m1)
    {
        return None;
    }
    let at = (index + 1..steps.len().min(index + 1 + EARLY_STEPS)).find(
        |&at| matches!(&steps[at], Step::Row(row) if row.row == Opcode::Gemm),
    )?;
    let between = steps[index + 1..at].iter().all(|step| {
        matches!(step, Step::Row(row)
        if matches!(
            row.row,
            Opcode::Convert
                | Opcode::MapUnary
                | Opcode::MapBinary
                | Opcode::MapTernary
                | Opcode::Gated
                | Opcode::Select
        ) && row.operands.iter().flatten().all(|view| {
            view.span().is_some_and(|(_, bytes)| bytes <= EARLY_ROW_BYTES)
        }))
    });
    let Step::Row(next) = &steps[at] else {
        return None;
    };
    let integers = next
        .operands
        .iter()
        .flatten()
        .filter_map(|view| view.at.index)
        .map(|integer| {
            (
                integer.word.map_or(Base::Linear, Base::Word),
                integer.offset,
                integer.offset + i64::from(integer.bytes),
            )
        })
        .collect::<Vec<_>>();
    let settled = steps[index..at]
        .iter()
        .all(|step| !overlaps(&written(step), &integers));
    if !between || !settled {
        return None;
    }
    // The next product's fused program takes the posted spans and rows.
    let mut unit = Unit {
        pes,
        first_block: 0,
        blocks: Vec::new(),
        commands: Vec::new(),
        pool: Vec::new(),
        scratch: 0,
        tabled: true,
        early: None,
        posted: true,
        place: None,
        staged: false,
        staged_place: None,
        consumed: false,
        held: false,
        prefetched: false,
        far: None,
        far_posted: false,
        far_taken: false,
        pair: None,
        pair_posted: false,
        pair_taken: false,
        next: [None, None, None],
        next_posted: None,
    };
    (super::dpe::gemm_program(next, &mut unit) == Ok(true) && unit.consumed)
        .then(|| (at, next.clone()))
}

/// The step of the fused MXFP4 product whose exponent spans and code rows
/// the row at `index` posts behind its own commands, and its form: the next
/// row of a `Gemm` or `Attend` within [`FIRST_STEPS`] steps, a `Gemm` of an
/// E2M1 B, past rows of other kinds alone, each of whose operands spans at
/// most [`EARLY_ROW_BYTES`] (their runs and regions stay below the upper
/// area the posted spans and rows take), the row at `index` itself no such
/// product, the integers the product's addresses count written ahead of
/// `index`, and a form whose fused program takes the spans and rows posted
/// in the upper area: the supplied mid task posts its expert exponents and
/// codes (DMA_W 566, 575) ahead of its exponent Mains.
fn first_product(
    steps: &[Step],
    index: usize,
    pes: u8,
) -> Option<(usize, Form)> {
    let e2m1 = |form: &Form| {
        form.row == Opcode::Gemm
            && form
                .operand(1)
                .is_some_and(|b| b.encoding == operator::Encoding::E2m1)
    };
    let Step::Row(form) = &steps[index] else {
        return None;
    };
    if e2m1(form) {
        return None;
    }
    let at =
        (index + 1..steps.len().min(index + 1 + FIRST_STEPS)).find(|&at| {
            !matches!(&steps[at], Step::Row(row)
            if row.row != Opcode::Gemm && row.row != Opcode::Attend)
        })?;
    let Step::Row(next) = &steps[at] else {
        return None;
    };
    let between = steps[index + 1..at].iter().all(|step| {
        matches!(step, Step::Row(row)
        if row.operands.iter().flatten().all(|view| {
            view.span().is_some_and(|(_, bytes)| bytes <= EARLY_ROW_BYTES)
        }))
    });
    if !e2m1(next) || !between {
        return None;
    }
    let integers = next
        .operands
        .iter()
        .flatten()
        .filter_map(|view| view.at.index)
        .map(|integer| {
            (
                integer.word.map_or(Base::Linear, Base::Word),
                integer.offset,
                integer.offset + i64::from(integer.bytes),
            )
        })
        .collect::<Vec<_>>();
    let settled = steps[index..at]
        .iter()
        .all(|step| !overlaps(&written(step), &integers));
    let place = super::dpe::product_place(next, pes)?;
    if !settled {
        return None;
    }
    // The product's fused program takes the spans and rows posted there.
    let mut unit = Unit {
        pes,
        first_block: 0,
        blocks: Vec::new(),
        commands: Vec::new(),
        pool: Vec::new(),
        scratch: 0,
        tabled: false,
        early: None,
        posted: true,
        place: Some(place),
        staged: false,
        staged_place: None,
        consumed: false,
        held: false,
        prefetched: false,
        far: None,
        far_posted: false,
        far_taken: false,
        pair: None,
        pair_posted: false,
        pair_taken: false,
        next: [None, None, None],
        next_posted: None,
    };
    (super::dpe::gemm_program(next, &mut unit) == Ok(true) && unit.consumed)
        .then(|| (at, next.clone()))
}

/// Whether the `Attend` row `row` runs the kept path of one query over at
/// most [`PASSED_ATTEND_KEYS`] keys, whose slice SRAM areas leave the upper
/// weight buffer's slot (`RING_HIGH`) to a panel posted past it.
fn kept_attend(row: &Form) -> bool {
    let (Some(q), Some(k)) = (row.operand(0), row.operand(1)) else {
        return false;
    };
    q.rank >= 3
        && k.rank >= 3
        && q.extents[q.rank - 3] == 1
        && k.extents[k.rank - 3] <= PASSED_ATTEND_KEYS
}

/// The step of the BF16 `Gemm` whose first panel the row at `index` posts
/// behind its own commands into the upper weight buffer, and its form: the
/// next `Gemm` row within [`PANEL_STEPS`] steps (with `far`, the next row
/// of a `Gemm` or `Attend`), a `Gemm` of BF16 factors at fixed addresses
/// with B at unit stride along K, past barriers, `Attend` rows (their kept
/// rows sit past the upper buffer's slot, `KEPT`) and rows of other kinds
/// alone, each of whose operands spans at most [`EARLY_ROW_BYTES`] (their
/// runs and regions stay below the upper buffer), and a form whose K-group
/// walk takes the posted panel (`dpe::panel_post`); with `far`, every
/// panel from the far buffers.
fn panel_product(
    steps: &[Step],
    index: usize,
    pes: u8,
    far: bool,
) -> Option<(usize, Form)> {
    let Step::Row(_) = &steps[index] else {
        return None;
    };
    let at =
        (index + 1..steps.len().min(index + 1 + PANEL_STEPS)).find(|&at| {
            match &steps[at] {
                Step::Barrier => false,
                Step::Row(row) => {
                    row.row == Opcode::Gemm
                        || (row.row == Opcode::Attend
                            && (far || !kept_attend(row)))
                }
                _ => true,
            }
        })?;
    let Step::Row(next) = &steps[at] else {
        return None;
    };
    let between = steps[index + 1..at].iter().all(|step| match step {
        Step::Barrier => true,
        Step::Row(row) if row.row == Opcode::Attend => !far && kept_attend(row),
        Step::Row(row) => row.operands.iter().flatten().all(|view| {
            view.span()
                .is_some_and(|(_, bytes)| bytes <= EARLY_ROW_BYTES)
        }),
        _ => false,
    });
    let rank = next.operand(2).map_or(0, |y| y.rank);
    let factor = |slot: usize| {
        next.operand(slot).is_some_and(|view| {
            view.encoding == operator::Encoding::Bf16 && view.at.index.is_none()
        })
    };
    if next.row != Opcode::Gemm
        || !between
        || rank < 2
        || !factor(0)
        || !factor(1)
        || next.operand(1).is_none_or(|b| b.strides[rank - 2] != 1)
        || next.operands.iter().skip(4).flatten().next().is_some()
    {
        return None;
    }
    // The product's K-group walk takes the posted panel.
    let mut unit = Unit {
        pes,
        first_block: 0,
        blocks: Vec::new(),
        commands: Vec::new(),
        pool: Vec::new(),
        scratch: 0,
        tabled: false,
        early: None,
        posted: false,
        place: None,
        staged: false,
        staged_place: None,
        consumed: false,
        held: false,
        prefetched: !far,
        far: None,
        far_posted: false,
        far_taken: far,
        pair: None,
        pair_posted: false,
        pair_taken: false,
        next: [None, None, None],
        next_posted: None,
    };
    (super::dpe::gemm_program(next, &mut unit) == Ok(true) && unit.consumed)
        .then(|| (at, next.clone()))
}

/// The `Gemm` rows right past the BF16 product at `at` over its A whose
/// pass with it ([`super::dpe::paired_program`]) takes the first ring panel
/// a step before it posts, the most rows first.
fn pass_rows(steps: &[Step], at: usize, pes: u8) -> Option<Vec<Form>> {
    let Step::Row(first) = &steps[at] else {
        return None;
    };
    let rows = steps[at + 1..]
        .iter()
        .take(2)
        .map_while(|step| match step {
            Step::Row(next)
                if next.row == Opcode::Gemm
                    && next.operand(0) == first.operand(0) =>
            {
                Some(next.clone())
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    (1..=rows.len()).rev().find_map(|count| {
        let mut unit = Unit {
            pes,
            first_block: 0,
            blocks: Vec::new(),
            commands: Vec::new(),
            pool: Vec::new(),
            scratch: 0,
            tabled: false,
            early: None,
            posted: false,
            place: None,
            staged: false,
            staged_place: None,
            consumed: false,
            held: false,
            prefetched: true,
            far: None,
            far_posted: false,
            far_taken: false,
            pair: None,
            pair_posted: false,
            pair_taken: false,
            next: [None, None, None],
            next_posted: None,
        };
        (super::dpe::paired_program(first, &rows[..count], &mut unit)
            == Ok(true)
            && unit.consumed)
            .then(|| rows[..count].to_vec())
    })
}

/// The step of the BF16 product past the product at `index` and the `skip`
/// `Gemm` rows its pass takes, past barriers and small rows
/// ([`panel_product`]), its form and its own pass's rows ([`pass_rows`]).
fn next_product(
    steps: &[Step],
    index: usize,
    pes: u8,
    skip: usize,
) -> Option<(usize, Form, Vec<Form>)> {
    let last = index + skip;
    if steps.get(index + 1..=last)?.iter().any(
        |step| !matches!(step, Step::Row(form) if form.row == Opcode::Gemm),
    ) {
        return None;
    }
    let (at, product) = panel_product(steps, last, pes, false)?;
    let rows = pass_rows(steps, at, pes).unwrap_or_default();
    Some((at, product, rows))
}

/// The step of the `Gemm` right past the BF16 product at `index` whose kept
/// pass with the `Gemm` past it takes each part's panel from buffers A and B
/// (`dpe::paired_program` with [`Unit::pair_taken`]), and the two forms.
fn pair_product(
    steps: &[Step],
    index: usize,
    pes: u8,
) -> Option<(usize, Form, Form)> {
    let (Some(Step::Row(first)), Some(Step::Row(second))) =
        (steps.get(index + 1), steps.get(index + 2))
    else {
        return None;
    };
    let mut unit = Unit {
        pes,
        first_block: 0,
        blocks: Vec::new(),
        commands: Vec::new(),
        pool: Vec::new(),
        scratch: 0,
        tabled: false,
        early: None,
        posted: false,
        place: None,
        staged: false,
        staged_place: None,
        consumed: false,
        held: false,
        prefetched: false,
        far: None,
        far_posted: false,
        far_taken: false,
        pair: None,
        pair_posted: false,
        pair_taken: true,
        next: [None, None, None],
        next_posted: None,
    };
    (super::dpe::paired_program(first, std::slice::from_ref(second), &mut unit)
        == Ok(true)
        && unit.consumed)
        .then(|| (index + 1, first.clone(), second.clone()))
}

/// The step of the fused MXFP4 product whose pair table the BF16 `Gemm` at
/// `index` posts: the next row of a `Gemm` or `Attend` within
/// [`TABLE_STEPS`] steps, a `Gemm` of an E2M1 B, as the supplied mid task
/// posts its table right behind its router GEMV.
fn table_product(steps: &[Step], index: usize) -> Option<usize> {
    let e2m1 = |form: &Form| {
        form.row == Opcode::Gemm
            && form
                .operand(1)
                .is_some_and(|b| b.encoding == operator::Encoding::E2m1)
    };
    let Step::Row(form) = &steps[index] else {
        return None;
    };
    if form.row != Opcode::Gemm || e2m1(form) {
        return None;
    }
    let at =
        (index + 1..steps.len().min(index + 1 + TABLE_STEPS)).find(|&at| {
            !matches!(&steps[at], Step::Row(row)
            if row.row != Opcode::Gemm && row.row != Opcode::Attend)
        })?;
    matches!(&steps[at], Step::Row(row) if e2m1(row)).then_some(at)
}

/// Whether two lists of spans share a byte.
fn overlaps(held: &[(Base, i64, i64)], spans: &[(Base, i64, i64)]) -> bool {
    spans.iter().any(|&(base, first, end)| {
        held.iter()
            .any(|&(own, low, high)| own == base && first < high && low < end)
    })
}

/// The `row` row that alone reads the bytes step `index` writes: the first
/// later step touching those bytes, with every row between them apart from
/// both its input and its output, so its work moves into step `index`.
fn activation(
    steps: &[Step],
    reads: &[Vec<(Base, i64, i64)>],
    others: &Others,
    index: usize,
    row: Opcode,
) -> Option<usize> {
    let held = written(&steps[index]);
    let at = (index + 1..steps.len()).find(|&at| {
        overlaps(&held, &reads[at]) || overlaps(&held, &written(&steps[at]))
    })?;
    let Step::Row(unary) = &steps[at] else {
        return None;
    };
    let out = written(&steps[at]);
    let apart = steps[index + 1..at].iter().zip(&reads[index + 1..at]).all(
        |(step, spans)| {
            matches!(step, Step::Row(_))
                && !overlaps(&out, spans)
                && !overlaps(&out, &written(step))
        },
    );
    // The two steps share a barrier epoch, so no other cluster touches the
    // output's bytes between them.
    (unary.row == row && apart && !read_later(steps, reads, others, index, at))
        .then_some(at)
}

/// The steps of the other clusters of a stage, in order, by barrier epoch
/// (the barriers before the step): every cluster passes the same barriers
/// ([`super::clusters::split`]), and two clusters meet on a byte across a
/// barrier alone.
#[derive(Clone, Debug, Default)]
pub(crate) struct Others {
    /// (cluster, epoch, the bytes the step reads, the bytes it writes).
    steps: Vec<OtherStep>,
}

/// One step of another cluster: its cluster, its epoch, the bytes it reads
/// and the bytes it writes.
type OtherStep = (usize, usize, Vec<(Base, i64, i64)>, Vec<(Base, i64, i64)>);

impl Others {
    /// The steps of every cluster but `cluster` of `lists`.
    pub(crate) fn of(lists: &[Vec<Step>], cluster: usize) -> Self {
        let mut others = Self::default();
        for (other, steps) in lists
            .iter()
            .enumerate()
            .filter(|&(other, _)| other != cluster)
        {
            let mut epoch = 0;
            for step in steps {
                if matches!(step, Step::Barrier) {
                    epoch += 1;
                }
                others.steps.push((other, epoch, read(step), written(step)));
            }
        }
        others
    }

    /// The bytes the other clusters read in any epoch.
    fn read_spans(&self) -> Vec<(Base, i64, i64)> {
        self.steps
            .iter()
            .flat_map(|(_, _, reads, _)| reads.iter().copied())
            .collect()
    }

    /// The bytes the other clusters read in epoch `epoch` and later.
    fn read_spans_from(&self, epoch: usize) -> Vec<(Base, i64, i64)> {
        self.steps
            .iter()
            .filter(|&&(_, at, ..)| at >= epoch)
            .flat_map(|(_, _, reads, _)| reads.iter().copied())
            .collect()
    }

    /// The last epoch of the other clusters' steps.
    fn last(&self) -> usize {
        self.steps.iter().map(|&(_, at, ..)| at).max().unwrap_or(0)
    }

    /// Whether a step of another cluster in epoch `epoch` reads a byte of
    /// `held` its cluster's steps of that epoch before it left in place;
    /// `held` then leaves every byte those steps write.
    fn epoch(&self, epoch: usize, held: &mut Vec<(Base, i64, i64)>) -> bool {
        let clusters = self
            .steps
            .iter()
            .map(|&(cluster, ..)| cluster)
            .collect::<BTreeSet<_>>();
        for cluster in clusters {
            let mut local = held.clone();
            for (_, _, reads, writes) in self
                .steps
                .iter()
                .filter(|&&(own, at, ..)| own == cluster && at == epoch)
            {
                if overlaps(&local, reads) {
                    return true;
                }
                local = without(local, writes);
            }
        }
        for (_, _, _, writes) in
            self.steps.iter().filter(|&&(_, at, ..)| at == epoch)
        {
            *held = without(std::mem::take(held), writes);
        }
        false
    }
}

/// `held` past the bytes of `spans`.
fn without(
    held: Vec<(Base, i64, i64)>,
    spans: &[(Base, i64, i64)],
) -> Vec<(Base, i64, i64)> {
    let mut held = held;
    for &(base, first, end) in spans {
        held = held
            .into_iter()
            .flat_map(|(own, low, high)| {
                if own != base || end <= low || high <= first {
                    return vec![(own, low, high)];
                }
                [(own, low, first.min(high)), (own, end.max(low), high)]
                    .into_iter()
                    .filter(|&(_, from, to)| from < to)
                    .collect()
            })
            .collect();
    }
    held
}

/// Whether a step after `index` other than `reader`, a step of another
/// cluster or a loop pass reads bytes step `index` writes before a later
/// step rewrites them. Another cluster reads them past a barrier alone: at
/// each barrier past the step's own epoch the other clusters' steps of the
/// epoch it opens read the held bytes in their order, each cluster's
/// writes leaving its later reads, and every write of that epoch leaves
/// the held bytes of the epochs after it.
fn read_later(
    steps: &[Step],
    reads: &[Vec<(Base, i64, i64)>],
    others: &Others,
    index: usize,
    reader: usize,
) -> bool {
    let mut held = written(&steps[index]);
    if steps.iter().any(|step| matches!(step, Step::Again { .. }))
        || held
            .iter()
            .any(|&(base, low, _)| base != Base::Linear || low == i64::MIN)
    {
        return true;
    }
    let mut epoch = steps[..=index]
        .iter()
        .filter(|step| matches!(step, Step::Barrier))
        .count();
    for (at, step) in steps.iter().enumerate().skip(index + 1) {
        if matches!(step, Step::Barrier) {
            epoch += 1;
            if others.epoch(epoch, &mut held) {
                return true;
            }
        }
        if at != reader && overlaps(&held, &reads[at]) {
            return true;
        }
        held = without(held, &written(step));
        if held.is_empty() {
            return false;
        }
    }
    // The other clusters' epochs past the last barrier of these steps.
    while epoch < others.last() {
        epoch += 1;
        if others.epoch(epoch, &mut held) {
            return true;
        }
    }
    false
}

/// The bytes `step` writes, by base: an indexed span covers the allocation
/// its index moves in where the index bounds name it, an unknown span or an
/// unbounded index its whole base.
fn written(step: &Step) -> Vec<(Base, i64, i64)> {
    match step {
        Step::Row(form) => form
            .operands
            .iter()
            .flatten()
            .filter(|view| {
                matches!(
                    view.role,
                    operator::Role::Write | operator::Role::ReadWrite
                )
            })
            .map(|view| match (view.at.index, view.span()) {
                (None, Some((offset, bytes))) => (
                    view.at.base,
                    view.at.addend + offset,
                    view.at.addend + offset + bytes as i64,
                ),
                (
                    Some(Index {
                        bounds: Some((start, end)),
                        ..
                    }),
                    Some(_),
                ) => (view.at.base, start, end),
                _ => (view.at.base, i64::MIN, i64::MAX),
            })
            .collect(),
        Step::Store { at, bytes, .. } => {
            vec![(at.base, at.addend, at.addend + bytes.len() as i64)]
        }
        Step::Barrier
        | Step::Guard(_)
        | Step::Skip { .. }
        | Step::Land(_)
        | Step::Again { .. } => Vec::new(),
    }
}

/// The bytes `step` reads, by base: the operands it reads, the integers its
/// addresses count and its guard's integer; an indexed span covers the
/// allocation its index moves in where the index bounds name it, an unknown
/// span or an unbounded index its whole base.
pub(crate) fn read(step: &Step) -> Vec<(Base, i64, i64)> {
    let integer = |index: &Index| {
        (
            index.word.map_or(Base::Linear, Base::Word),
            index.offset,
            index.offset + i64::from(index.bytes),
        )
    };
    match step {
        Step::Row(form) => {
            let mut spans = Vec::new();
            for view in form.operands.iter().flatten() {
                if let Some(index) = &view.at.index {
                    spans.push(integer(index));
                }
                if matches!(
                    view.role,
                    operator::Role::Read | operator::Role::ReadWrite
                ) {
                    spans.push(match (view.at.index, view.span()) {
                        (None, Some((offset, bytes))) => (
                            view.at.base,
                            view.at.addend + offset,
                            view.at.addend + offset + bytes as i64,
                        ),
                        (
                            Some(Index {
                                bounds: Some((start, end)),
                                ..
                            }),
                            Some(_),
                        ) => (view.at.base, start, end),
                        _ => (view.at.base, i64::MIN, i64::MAX),
                    });
                }
            }
            spans
        }
        Step::Store { at, fields, .. } => at
            .index
            .iter()
            .chain(fields.iter().filter_map(|(_, held)| held.index.as_ref()))
            .map(integer)
            .collect(),
        Step::Guard(guard)
        | Step::Skip { guard, .. }
        | Step::Again { guard, .. } => vec![(
            guard.at.base,
            guard.at.addend,
            guard.at.addend + i64::from(guard.bytes),
        )],
        Step::Barrier | Step::Land(_) => Vec::new(),
    }
}

/// Whether every path into step `start` passes a drain after the last step
/// that writes any of `reads` (base, low, high): the steps before it in
/// order back to the last drain, and past each landing the path of every
/// forward skip to it that reads at once. `drains` holds the steps that
/// drain the queue ahead of their commands.
fn unwritten(
    start: usize,
    reads: &[(Base, i64, i64)],
    written: &[Vec<(Base, i64, i64)>],
    drains: &BTreeSet<usize>,
    landings: &std::collections::BTreeMap<usize, u32>,
    skips: &[(usize, Guard, u32, bool)],
    known: &mut std::collections::BTreeMap<usize, bool>,
) -> bool {
    if let Some(&held) = known.get(&start) {
        return held;
    }
    let mut answer = true;
    for step in (0..start).rev() {
        let writes = written.get(step).is_some_and(|spans| {
            spans.iter().any(|&(base, first, end)| {
                reads.iter().any(|&(held, low, high)| {
                    held == base && first < high && low < end
                })
            })
        });
        if writes {
            answer = false;
            break;
        }
        if drains.contains(&step) {
            break;
        }
        if let Some(&id) = landings.get(&step) {
            let jumps = skips
                .iter()
                .filter(|(from, _, to, back)| {
                    *to == id
                        && !*back
                        && *from < step
                        && !drains.contains(from)
                })
                .map(|(from, ..)| *from)
                .collect::<Vec<_>>();
            if jumps.into_iter().any(|from| {
                !unwritten(from, reads, written, drains, landings, skips, known)
            }) {
                answer = false;
                break;
            }
        }
    }
    known.insert(start, answer);
    answer
}

impl Compiled {
    /// The kind of step `step`: its program and the row it takes.
    pub(crate) fn kind(&self, step: usize) -> String {
        let (program, label, _) = &self.steps[step];
        let row = label.split_whitespace().next().unwrap_or_default();
        format!("{program} {row}")
    }

    /// The kinds of the steps, each once, in the order they first take a
    /// step: the profile pair of a program and its row by kind.
    pub(crate) fn kinds(&self) -> Vec<String> {
        let mut kinds = Vec::new();
        for step in 0..self.steps.len() {
            let kind = self.kind(step);
            if !kinds.contains(&kind) {
                kinds.push(kind);
            }
        }
        kinds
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
/// The steps in an order that keeps them correct and puts rows that extend
/// an elementwise chain ([`super::vector::chain_length`]) next to it: from
/// each chain, the row the next `CHAIN_LOOKAHEAD` rows hold that extends it
/// moves up to the chain where it touches none of the rows it passes, else
/// those rows move ahead of the chain where they touch none of its rows.
/// Guards, stores and barriers keep their places and bound every move.
fn chained_order(steps: &[Step]) -> Vec<Step> {
    let form = |step: &Step| match step {
        Step::Row(form) => Some(form.clone()),
        _ => None,
    };
    let mut steps = steps.to_vec();
    let mut start = 0;
    while start < steps.len() {
        let opens = form(&steps[start]).is_some_and(|form| {
            super::vector::chain_length(std::slice::from_ref(&form)) == 1
        });
        if !opens {
            start += 1;
            continue;
        }
        let mut end = start + 1;
        while end - start < CHAIN_ROWS && end < steps.len() {
            let chain = steps[start..end]
                .iter()
                .filter_map(form)
                .collect::<Vec<_>>();
            // The row that extends the chain, and whether it moves up (the
            // rows it passes stay) or the rows it passes move ahead.
            let mut found = None;
            let last = (end + CHAIN_LOOKAHEAD).min(steps.len());
            for candidate in end..last {
                let Some(row) = form(&steps[candidate]) else {
                    break;
                };
                let mut trial = chain.clone();
                trial.push(row);
                if super::vector::chain_length(&trial) != trial.len() {
                    continue;
                }
                let between = &steps[end..candidate];
                if between
                    .iter()
                    .all(|step| super::clusters::apart(step, &steps[candidate]))
                {
                    found = Some((candidate, true));
                    break;
                }
                if between.iter().all(|step| {
                    steps[start..end]
                        .iter()
                        .all(|held| super::clusters::apart(step, held))
                }) {
                    found = Some((candidate, false));
                    break;
                }
            }
            match found {
                Some((candidate, true)) => {
                    let moved = steps.remove(candidate);
                    steps.insert(end, moved);
                    end += 1;
                }
                Some((candidate, false)) => {
                    let ahead = steps.drain(end..candidate).collect::<Vec<_>>();
                    let count = ahead.len();
                    for (offset, step) in ahead.into_iter().enumerate() {
                        steps.insert(start + offset, step);
                    }
                    start += count;
                    end += count + 1;
                }
                None => break,
            }
        }
        start = end;
    }
    steps
}

/// What a command does to a Main context: loads its whole image, sets some
/// of its bytes, or runs it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum MainUse {
    Load,
    Set,
    Exec,
}

/// The Main context `command` loads, sets or runs, and how.
fn main_use(command: &Command) -> Option<(MainUse, u64)> {
    let context = |sfr: u64| {
        (MAIN_SFR..MAIN_END)
            .contains(&sfr)
            .then(|| (sfr - MAIN_SFR) >> MAIN_SHIFT)
    };
    match command.word >> 25 {
        OPCODE_LOAD => {
            let sfr = command.cells.first()?.bits >> 32 & 0xff_ffff;
            let kind = if sfr & ((1 << MAIN_SHIFT) - 1) == 0 {
                MainUse::Load
            } else {
                MainUse::Set
            };
            context(sfr).map(|main| (kind, main))
        }
        OPCODE_SET => {
            let cell = command.cells.get(1)?;
            (cell.at == Address::zero(0))
                .then(|| context(cell.bits & 0xffff_ffff))
                .flatten()
                .map(|main| (MainUse::Set, main))
        }
        OPCODE_EXEC if command.word >> 24 & 1 == 0 => {
            Some((MainUse::Exec, u64::from(command.word >> 16 & 0xff)))
        }
        _ => None,
    }
}

/// `commands` of a step past the steps before it, whose commands leave the
/// SRAM page table loaded where `paged` holds: a preamble
/// ([`schedule::preamble_of`]) leaves the commands where the table stands
/// loaded, as each supplied task loads the table once ahead of its passes;
/// `paged` follows the commands ([`schedule::keeps_pages`]).
fn paged_commands(
    blocks: &[Block],
    commands: Vec<Command>,
    paged: &mut bool,
) -> Vec<Command> {
    let bytes = |block: BlockId| {
        blocks
            .get(block.0 as usize)
            .map(|held| held.bytes.as_slice())
    };
    let mut kept = Vec::with_capacity(commands.len());
    let mut at = 0;
    while at < commands.len() {
        if let Some([first, load, last]) = commands.get(at..at + 3)
            && schedule::preamble_of(
                [
                    (first.word, &first.cells),
                    (load.word, &load.cells),
                    (last.word, &last.cells),
                ],
                bytes,
            )
        {
            if !*paged {
                kept.extend_from_slice(&commands[at..at + 3]);
            }
            *paged = true;
            at += 3;
            continue;
        }
        *paged &= schedule::keeps_pages(commands[at].word, &commands[at].cells);
        kept.push(commands[at].clone());
        at += 1;
    }
    kept
}

/// `command` on Main context `main` in place of the one it names.
fn retarget(command: &mut Command, main: u64) {
    let moved = |sfr: u64| {
        MAIN_SFR + (main << MAIN_SHIFT) + (sfr & ((1 << MAIN_SHIFT) - 1))
    };
    match command.word >> 25 {
        OPCODE_LOAD => {
            let cell = &mut command.cells[0];
            let sfr = moved(cell.bits >> 32 & 0xff_ffff);
            cell.bits = cell.bits & !(0xff_ffff << 32) | sfr << 32;
        }
        OPCODE_SET => {
            let cell = &mut command.cells[1];
            let sfr = moved(cell.bits & 0xffff_ffff);
            cell.bits = cell.bits & !0xffff_ffff | sfr;
        }
        _ => {
            command.word = command.word & !(0xff << 16) | (main as u32) << 16;
        }
    }
}

/// The Main contexts in turn, as the supplied tasks hold them (EXEC words
/// `0x2000xxxx` and `0x2001xxxx` alternate): each Main image a step loads
/// goes to the context the latest EXEC leaves, the image's SETSFR fields
/// and EXEC words follow it, and inside a step the WAIT after an EXEC moves
/// past the next image's LOADSFR and SETSFR to stand right before the next
/// EXEC, so that image loads while the EXEC runs. A step that names Main
/// context 1 itself keeps the order of its own images up to its last use of
/// context 1 and trades their two contexts when its first image would load
/// into the context the latest EXEC leaves; the images it loads after that
/// take their turns as above. A stage where a step sets or runs an image an
/// earlier step loaded keeps every context.
fn alternate(compiled: &mut Compiled) {
    let wait = crate::compiler::isa::TucCommand::wait(false, 0, 0).0;
    let firsts = compiled
        .steps
        .iter()
        .map(|&(_, _, first)| first)
        .collect::<Vec<_>>();
    let mut commands = compiled.commands.clone();
    // The context of the latest EXEC.
    let mut latest = 1;
    for (step, &start) in firsts.iter().enumerate() {
        let end = firsts.get(step + 1).copied().unwrap_or(commands.len());
        let uses = commands[start..end]
            .iter()
            .map(main_use)
            .collect::<Vec<_>>();
        // The step's own images: up to its last use of Main context 1, and
        // on to the step's end where a set or a run follows that use.
        let named = match uses
            .iter()
            .rposition(|held| held.is_some_and(|(_, main)| main != 0))
        {
            None => 0,
            Some(last) => match uses[last + 1..].iter().flatten().next() {
                None | Some((MainUse::Load, _)) => last + 1,
                Some(_) => uses.len(),
            },
        };
        let mut loaded = [false; 2];
        for &(kind, main) in uses[..named].iter().flatten() {
            match loaded.get_mut(main as usize) {
                Some(held) if kind == MainUse::Load => *held = true,
                Some(true) => {}
                _ => return,
            }
        }
        let trade = matches!(
            uses[..named].iter().flatten().next(),
            Some(&(_, main)) if main == latest
        );
        for (offset, held) in uses[..named].iter().enumerate() {
            let Some((kind, mut main)) = *held else {
                continue;
            };
            if trade {
                main = 1 - main;
                retarget(&mut commands[start + offset], main);
            }
            if kind == MainUse::Exec {
                latest = main;
            }
        }
        let (start, uses) = (start + named, &uses[named..]);
        let mut placed = None;
        for (offset, held) in uses.iter().enumerate() {
            let Some((kind, _)) = *held else {
                continue;
            };
            let main = match (kind, placed) {
                (MainUse::Load, _) => 1 - latest,
                (_, Some(main)) => main,
                (_, None) => return,
            };
            placed = Some(main);
            retarget(&mut commands[start + offset], main);
            if kind == MainUse::Exec {
                latest = main;
            }
        }
        for at in start..end {
            let Some((MainUse::Exec, running)) = main_use(&commands[at]) else {
                continue;
            };
            if commands.get(at + 1).is_none_or(|held| held.word != wait) {
                continue;
            }
            let mut next = at + 2;
            while next < end
                && matches!(
                    main_use(&commands[next]),
                    Some((MainUse::Load | MainUse::Set, main)) if main != running
                )
            {
                next += 1;
            }
            if next > at + 2
                && next < end
                && matches!(
                    main_use(&commands[next]),
                    Some((MainUse::Exec, main)) if main != running
                )
            {
                commands[at + 1..next].rotate_left(1);
            }
        }
    }
    compiled.commands = commands;
}

pub(crate) fn compile(
    steps: &[Step],
    pes: u8,
) -> Result<Compiled, (usize, String)> {
    compile_kept(steps, pes, &Others::default())
}

/// [`compile`] for the steps of one PE cluster: `others` holds the bytes the
/// steps of the other clusters read and write, by barrier epoch.
pub(crate) fn compile_kept(
    steps: &[Step],
    pes: u8,
    others: &Others,
) -> Result<Compiled, (usize, String)> {
    let ordered = chained_order(steps);
    let steps = ordered.as_slice();
    let reads = steps.iter().map(read).collect::<Vec<_>>();
    let kept = others.read_spans();
    let kept = kept.as_slice();
    let looped = steps.iter().any(|step| matches!(step, Step::Again { .. }));
    let programs = programs();
    let mut compiled = Compiled {
        pes,
        blocks: Vec::new(),
        commands: Vec::new(),
        steps: Vec::new(),
        constants: Vec::new(),
        scratch_bytes: 0,
        step_blocks: Vec::new(),
        guards: Vec::new(),
        skips: Vec::new(),
        lands: Vec::new(),
        written: Vec::new(),
        tabled: false,
        posted: None,
        place: None,
        table: None,
        panel: None,
        pass: false,
        far: None,
        pair: None,
    };
    // Every step compiles, so a stage some program leaves names each form it
    // leaves once, at its first step.
    let mut missing = Vec::<(usize, String)>::new();
    // Rows the vector chain of a step ahead of them took: each compiles to
    // an empty unit of its own.
    let mut chained = 0_usize;
    // Rows a `Gemm` ahead of them took into its pass, by the program name.
    let mut absorbed = Vec::<(usize, &str)>::new();
    // The SRAM page table stands loaded past the steps so far
    // ([`paged_commands`]).
    let mut paged = false;
    for (index, step) in steps.iter().enumerate() {
        let early = early_product(steps, index, pes);
        // The last fused MXFP4 product of its run ahead of a BF16 product
        // past barriers and small rows alone posts that product's every
        // panel into the far buffers.
        let far = match step {
            Step::Row(form)
                if early.is_none()
                    && compiled.far.is_none()
                    && compiled.panel.is_none()
                    && form.row == Opcode::Gemm
                    && form.operand(1).is_some_and(|b| {
                        b.encoding == operator::Encoding::E2m1
                    }) =>
            {
                panel_product(steps, index, pes, true)
            }
            _ => None,
        };
        // The BF16 product that takes far panels posts the panels of the
        // kept K/V pass right past it.
        let pair = (compiled.far == Some(index) && compiled.pair.is_none())
            .then(|| pair_product(steps, index, pes))
            .flatten();
        // A BF16 product's ring posts the first ring panel of the next BF16
        // product past it (past the rows its pass takes) behind its last
        // weights.
        let next = match step {
            Step::Row(form)
                if early.is_none()
                    && far.is_none()
                    && pair.is_none()
                    && compiled.far.is_none()
                    && form.row == Opcode::Gemm
                    && form.operand(1).is_some_and(|b| {
                        b.encoding == operator::Encoding::Bf16
                    }) =>
            {
                [0, 1, 2].map(|skip| next_product(steps, index, pes, skip))
            }
            _ => [None, None, None],
        };
        let fresh = |compiled: &mut Compiled| Unit {
            pes,
            first_block: compiled.blocks.len() as u32,
            blocks: Vec::new(),
            commands: Vec::new(),
            pool: std::mem::take(&mut compiled.constants),
            scratch: 0,
            tabled: compiled.tabled,
            early: early.as_ref().map(|(_, form)| form.clone()),
            posted: compiled.posted == Some(index),
            place: compiled.place.filter(|_| compiled.posted == Some(index)),
            staged: false,
            staged_place: None,
            consumed: false,
            held: compiled.table == Some(index),
            prefetched: compiled.panel == Some(index),
            far: far.as_ref().map(|(_, form)| form.clone()),
            far_posted: false,
            far_taken: compiled.far == Some(index),
            pair: pair
                .as_ref()
                .map(|(_, first, second)| (first.clone(), second.clone())),
            pair_posted: false,
            pair_taken: compiled.pair == Some(index),
            next: next
                .clone()
                .map(|held| held.map(|(_, form, rows)| (form, rows))),
            next_posted: None,
        };
        let first = compiled.commands.len();
        let mut taken = None;
        let mut failed = None;
        // A row that opens a chain of elementwise rows over one index space
        // takes the chain as one vector kernel.
        if chained > 0 {
            chained -= 1;
            taken = Some(("vector chain", fresh(&mut compiled)));
        } else if let Some(&(_, name)) =
            absorbed.iter().find(|&&(at, _)| at == index)
        {
            taken = Some((name, fresh(&mut compiled)));
        } else if let Step::Row(_) = step {
            // A chain ends ahead of a row a `Gemm` took.
            let bound = absorbed
                .iter()
                .map(|&(at, _)| at)
                .filter(|&at| at > index)
                .min()
                .map_or(CHAIN_ROWS, |at| CHAIN_ROWS.min(at - index));
            let forms = steps[index..]
                .iter()
                .map_while(|held| match held {
                    Step::Row(form) => Some(form.clone()),
                    _ => None,
                })
                .take(bound)
                .collect::<Vec<_>>();
            // The longest chain whose kernel the units hold.
            let mut length = super::vector::chain_length(&forms);
            while length >= 2 && taken.is_none() {
                // A chain row's output stays in slice SRAM where its bytes
                // lie in the stage's arena and no step outside the chain,
                // nor a step of another cluster, reads them. In a stage of
                // no loop pass the steps ahead of the chain ran before it,
                // and the other clusters' steps of earlier epochs met it
                // across a barrier: their arena bytes hold other
                // temporaries.
                let later = if looped {
                    kept.to_vec()
                } else {
                    let epoch = steps[..index]
                        .iter()
                        .filter(|held| matches!(held, Step::Barrier))
                        .count();
                    others.read_spans_from(epoch)
                };
                let outside = reads
                    .iter()
                    .enumerate()
                    .filter(|(at, _)| {
                        if looped {
                            !(index..index + length).contains(at)
                        } else {
                            *at >= index + length
                        }
                    })
                    .flat_map(|(_, spans)| spans)
                    .chain(later.iter())
                    .collect::<Vec<_>>();
                // The output views a row writes; a view a later row of the
                // chain writes again leaves with that row's output.
                let outputs = |form: &Form| {
                    form.operands
                        .iter()
                        .flatten()
                        .filter(|view| {
                            matches!(
                                view.role,
                                operator::Role::Write
                                    | operator::Role::ReadWrite
                            )
                        })
                        .map(|view| View {
                            role: operator::Role::Write,
                            ..*view
                        })
                        .collect::<Vec<_>>()
                };
                let live = forms[..length]
                    .iter()
                    .enumerate()
                    .map(|(at, form)| {
                        let views = outputs(form);
                        written(&Step::Row(form.clone()))
                            .into_iter()
                            .zip(&views)
                            .any(|((base, low, high), view)| {
                                let rewritten = view.at.index.is_none()
                                    && forms[at + 1..length].iter().any(
                                        |later| outputs(later).contains(view),
                                    );
                                !rewritten
                                    && (base != Base::Linear
                                        || low == i64::MIN
                                        || outside.iter().any(
                                            |&&(held, first, end)| {
                                                held == base
                                                    && first < high
                                                    && low < end
                                            },
                                        ))
                            })
                    })
                    .collect::<Vec<_>>();
                let mut unit = fresh(&mut compiled);
                let mark = unit.pool.len();
                if let Ok(true) = super::vector::chain_program(
                    &forms[..length],
                    &live,
                    &mut unit,
                ) {
                    taken = Some(("vector chain", unit));
                    chained = length - 1;
                } else {
                    unit.pool.truncate(mark);
                    compiled.constants = unit.pool;
                    length -= 1;
                }
            }
        }
        // A `Gemm` whose next row is a `Gemm` over the same A, apart from
        // its bytes, takes that row into its pass (`dpe::paired_program`).
        if taken.is_none()
            && let Step::Row(form) = step
            && form.row == Opcode::Gemm
        {
            // Each row of the run writes bytes no other row of it touches.
            let mut run = Vec::new();
            while run.len() < 2
                && let Some(Step::Row(next)) = steps.get(index + 1 + run.len())
                && next.row == Opcode::Gemm
                && next.operand(0) == form.operand(0)
            {
                let at = index + 1 + run.len();
                let apart = (index..at).all(|held| {
                    let (own, then) =
                        (written(&steps[held]), written(&steps[at]));
                    !overlaps(&own, &reads[at])
                        && !overlaps(&own, &then)
                        && !overlaps(&then, &reads[held])
                });
                if !apart || absorbed.iter().any(|&(held, _)| held == at) {
                    break;
                }
                run.push(next.clone());
            }
            for count in (1..=run.len()).rev() {
                let mut unit = fresh(&mut compiled);
                let mark = unit.pool.len();
                if let Ok(true) =
                    super::dpe::paired_program(form, &run[..count], &mut unit)
                {
                    taken = Some(("dpe gemm", unit));
                    absorbed.extend(
                        (index + 1..=index + count).map(|at| (at, "dpe gemm")),
                    );
                    break;
                }
                unit.pool.truncate(mark);
                compiled.constants = unit.pool;
            }
        }
        // A `Gemm` whose Y one later `MapUnary` or `MapBinary` row alone
        // reads before a later step rewrites those bytes, the rows between
        // them apart from both, takes that row into its pass: the SiLU of an
        // FP32 Y into its DPE pass (`dpe::activated_program`), the
        // elementwise row into the vector row of its sums
        // (`dpe::summed_program`), with each `Convert` that alone reads the
        // row before it as the step past it.
        let pairs: [(Opcode, Option<Opcode>, &str, Pair); 2] = [
            (
                Opcode::MapUnary,
                None,
                "dpe gemm activated",
                super::dpe::activated_program,
            ),
            (
                Opcode::MapBinary,
                Some(Opcode::Convert),
                "dpe gemm summed",
                super::dpe::summed_program,
            ),
        ];
        for (row, then, name, program) in pairs {
            if taken.is_none()
                && let Step::Row(form) = step
                && form.row == Opcode::Gemm
                && let Some(at) = activation(steps, &reads, others, index, row)
            {
                let mut ats = vec![at];
                while let Some(then) = then
                    && let Some(&last) = ats.last()
                    && ats.len() + 1 < CHAIN_ROWS
                    && let Some(next) =
                        activation(steps, &reads, others, last, then)
                    && next == last + 1
                {
                    ats.push(next);
                }
                let rows = ats
                    .iter()
                    .map_while(|&at| match &steps[at] {
                        Step::Row(form) => Some(form.clone()),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                // The most rows the program takes.
                for count in (1..=rows.len()).rev() {
                    let mut unit = fresh(&mut compiled);
                    let mark = unit.pool.len();
                    if let Ok(true) = program(form, &rows[..count], &mut unit) {
                        taken = Some((name, unit));
                        absorbed
                            .extend(ats[..count].iter().map(|&at| (at, name)));
                        break;
                    }
                    unit.pool.truncate(mark);
                    compiled.constants = unit.pool;
                }
            }
        }
        // The first ring panel of a pass stands for that pass alone.
        if taken.is_none() && compiled.pass && compiled.panel == Some(index) {
            return Err((
                index,
                String::from("posted ring panel off its pass"),
            ));
        }
        match step {
            _ if taken.is_some() => {}
            Step::Barrier => taken = Some(("barrier", fresh(&mut compiled))),
            Step::Guard(guard)
            | Step::Skip { guard, .. }
            | Step::Again { guard, .. } => {
                let at = guard.at;
                if at.index.is_some()
                    || !matches!(at.base, Base::Linear | Base::Word(_))
                    || !matches!(guard.bytes, 1 | 2 | 4 | 8)
                {
                    failed = Some(format!(
                        "a guard reads {at:?} of {} bytes",
                        guard.bytes
                    ));
                } else if let Step::Skip { to, .. } | Step::Again { to, .. } =
                    step
                {
                    let back = matches!(step, Step::Again { .. });
                    // Steps past a skip or a repeat run in either order.
                    compiled.tabled = false;
                    compiled.skips.push((
                        compiled.steps.len(),
                        guard.clone(),
                        *to,
                        back,
                    ));
                    taken = Some((
                        if back { "again" } else { "skip" },
                        fresh(&mut compiled),
                    ));
                } else {
                    compiled.guards.push((compiled.steps.len(), guard.clone()));
                    taken = Some(("guard", fresh(&mut compiled)));
                }
            }
            Step::Land(id) => {
                compiled.tabled = false;
                compiled.lands.push((compiled.steps.len(), *id));
                taken = Some(("land", fresh(&mut compiled)));
            }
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
                Step::Guard(_) | Step::Skip { .. } | Step::Again { .. } => {
                    String::from("the guard takes no program")
                }
                Step::Land(_) => String::from("the landing takes no program"),
            });
            if !missing.iter().any(|(_, held)| *held == reason) {
                missing.push((index, reason));
            }
            continue;
        };
        // This row's product took the pair table a row ahead of it posted.
        let mut unit = unit;
        if compiled.table == Some(index) {
            compiled.table = None;
        }
        // A BF16 `Gemm` ahead of a layer's first fused MXFP4 product posts
        // that product's pair table behind its own commands.
        if compiled.table.is_none()
            && name == "dpe gemm"
            && let Some(at) = table_product(steps, index)
            && super::dpe::table_post(&mut unit).is_ok()
        {
            compiled.table = Some(at);
        }
        // The first row past the writer of the integers a layer's first
        // fused MXFP4 product counts posts that product's pair table, then
        // its spans and rows, behind its own commands.
        if compiled.posted.is_none()
            && let Some((at, product)) = first_product(steps, index, pes)
        {
            if compiled.table.is_none()
                && super::dpe::table_post(&mut unit).is_ok()
            {
                compiled.table = Some(at);
            }
            if let Ok(place) = super::dpe::product_post(&product, &mut unit) {
                compiled.posted = Some(at);
                compiled.place = Some(place);
            }
        }
        // This row's fused MXFP4 product posted the next BF16 product's
        // every panel into the far buffers.
        if unit.far_posted
            && let Some((at, _)) = &far
        {
            compiled.far = Some(*at);
        }
        // This row's walk posted the kept K/V pass's panels.
        if unit.pair_posted
            && let Some((at, ..)) = &pair
        {
            compiled.pair = Some(*at);
        }
        // This row's ring posted the next product's first ring panel.
        let rode = unit.next_posted.and_then(|skip| {
            next[skip]
                .as_ref()
                .map(|(at, _, rows)| (*at, !rows.is_empty()))
        });
        // The row nearest a BF16 product past barriers and small rows alone
        // (barriers alone between its chained rows and the product) posts
        // that product's first panel right before its own first DMA WAIT,
        // past its input transfers, so the panel lands while the row
        // computes. An `Attend` row posts none: its commands post rows into
        // slice SRAM through its whole run, and a panel ahead of them in
        // its engines' order holds them back.
        if compiled.posted.is_none()
            && compiled.panel.is_none()
            && compiled.far.is_none()
            && rode.is_none()
            && !unit.staged
            && !matches!(step, Step::Row(form) if form.row == Opcode::Attend)
            && let Some((at, product)) = panel_product(steps, index, pes, false)
            && steps.get(index + 1 + chained..at).is_some_and(|between| {
                between.iter().all(|step| matches!(step, Step::Barrier))
            })
        {
            // A product whose pass with the products right past it rings
            // over their panels takes the pass's first ring panel.
            let mark = unit.pool.len();
            let own = unit.commands.len();
            let pass = pass_rows(steps, at, pes).filter(|rows| {
                super::dpe::pass_post(&product, rows, &mut unit).is_ok()
            });
            if pass.is_some() {
                compiled.panel = Some(at);
                compiled.pass = true;
            } else {
                unit.pool.truncate(mark);
                if super::dpe::panel_post(&product, &mut unit).is_ok() {
                    compiled.panel = Some(at);
                    compiled.pass = false;
                } else {
                    unit.pool.truncate(mark);
                }
            }
            if compiled.panel == Some(at) {
                let posted = unit.commands.split_off(own);
                let wait = unit
                    .commands
                    .iter()
                    .position(|command| {
                        command.word >> 25 == OPCODE_WAIT
                            && command.word >> 16 & 0xff == WAIT_DMA
                    })
                    .unwrap_or(own);
                unit.commands.splice(wait..wait, posted);
            }
        }
        compiled.step_blocks.push(compiled.blocks.len());
        compiled.written.push(written(step));
        compiled.blocks.extend(unit.blocks);
        // Steps past a guard, a skip, a landing or a repeat run past other
        // steps than the ones before them: the page table loads anew.
        if !matches!(step, Step::Row(_) | Step::Store { .. } | Step::Barrier) {
            paged = false;
        }
        let commands =
            paged_commands(&compiled.blocks, unit.commands, &mut paged);
        compiled.commands.extend(commands);
        compiled.constants = unit.pool;
        compiled.scratch_bytes = compiled.scratch_bytes.max(unit.scratch);
        // The pair table stands in the vector table registers through the
        // steps between the products of one layer (fused MXFP4 products,
        // vector chains, dma rows); any other program leaves the registers
        // unknown, so the next product loads the table, as the supplied mid
        // task loads it once a layer.
        compiled.tabled = unit.tabled
            && matches!(
                name,
                "dpe gemm" | "dpe gemm summed" | "vector chain" | "dma"
            );
        // Spans and rows posted for a product that took none of them stand
        // in flight with no reader: the stage takes no schedule.
        if compiled.posted == Some(index) && !unit.consumed {
            return Err((
                index,
                String::from("posted MXFP4 spans and rows with no product"),
            ));
        }
        if unit.staged {
            compiled.place = unit.staged_place;
        }
        compiled.posted = match (&early, unit.staged) {
            (Some((at, _)), true) => Some(*at),
            _ if compiled.posted == Some(index) => None,
            _ => compiled.posted,
        };
        // A first panel posted for a product that took none of it stands in
        // flight with no reader: the stage takes no schedule.
        if compiled.panel == Some(index) {
            if !unit.consumed {
                return Err((
                    index,
                    String::from("posted K-group panel with no product"),
                ));
            }
            compiled.panel = None;
            compiled.pass = false;
        }
        if let Some((at, pass)) = rode {
            compiled.panel = Some(at);
            compiled.pass = pass;
        }
        // Far panels posted for a product that took none of them stand in
        // flight with no reader: the stage takes no schedule.
        if compiled.far == Some(index) {
            if !unit.consumed {
                return Err((
                    index,
                    String::from("far K-group panels with no product"),
                ));
            }
            compiled.far = None;
        }
        // Paired panels posted for a pass that took none of them stand in
        // flight with no reader: the stage takes no schedule.
        if compiled.pair == Some(index) {
            if !unit.consumed {
                return Err((
                    index,
                    String::from("paired K-group panels with no pass"),
                ));
            }
            compiled.pair = None;
        }
        let label = match step {
            Step::Row(form) => form.label(),
            Step::Store { bytes, .. } => format!("Store {} bytes", bytes.len()),
            Step::Barrier => String::from("Barrier"),
            Step::Guard(guard) => format!(
                "Guard {}..={} of {} bytes",
                guard.low, guard.high, guard.bytes
            ),
            Step::Skip { guard, to } => format!(
                "Skip to {to} outside {}..={} of {} bytes",
                guard.low, guard.high, guard.bytes
            ),
            Step::Land(id) => format!("Land {id}"),
            Step::Again { guard, to } => format!(
                "Again to {to} inside {}..={} of {} bytes",
                guard.low, guard.high, guard.bytes
            ),
        };
        compiled.steps.push((name, label, first));
    }
    match missing.split_first() {
        None => {
            alternate(&mut compiled);
            Ok(compiled)
        }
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
pub(crate) struct Layout {
    /// Invocation words below the guest register file.
    pub(crate) words: usize,
    /// First linear-memory byte of the scratch span.
    pub(crate) offset: u64,
    /// `{count, ticks}` pairs at this PE address and their count: step `s`
    /// of `n` drains the queue at its end and adds its ticks to pair
    /// `1 + s * pairs / n`, or with `by_kind` to the pair of its program
    /// ([`Compiled::kinds`]).
    pub(crate) profile: Option<(u64, usize)>,
    pub(crate) by_kind: bool,
}

/// The text of a compiled stage.
#[derive(Clone, Debug)]
pub(crate) struct StageText {
    pub(crate) text: Vec<u8>,
    /// Linear-memory offset of the constants and their bytes.
    pub(crate) table: (u64, Vec<u8>),
    /// First linear-memory byte past the scratch span and the constants.
    pub(crate) end: u64,
    pub(crate) native_stack_bytes: usize,
    /// Batches, commands, operand cells and patched fields.
    pub(crate) counts: (usize, usize, usize, usize),
    /// Text load alignment.
    pub(crate) alignment: usize,
}

/// Where a field's bytes live: the text's data, a segmented text's area, or
/// the segment window at its PE address.
#[derive(Copy, Clone, Debug)]
enum Target {
    Text(u64),
    Area(u64),
    Pe(u64),
}

impl Target {
    fn offset(self, bytes: u64) -> Self {
        match self {
            Self::Text(at) => Self::Text(at + bytes),
            Self::Area(at) => Self::Area(at + bytes),
            Self::Pe(at) => Self::Pe(at + bytes),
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
    #[cfg(all(feature = "linux", target_os = "linux"))]
    pub(crate) fn lower(&self, layout: &Layout) -> Result<StageText, String> {
        self.lower_synced(layout, None)
    }

    /// [`Self::lower`] for one cluster of a stage over several: its
    /// barriers meet the other clusters at `sync`'s words.
    pub(crate) fn lower_synced(
        &self,
        layout: &Layout,
        sync: Option<Sync>,
    ) -> Result<StageText, String> {
        let whole = self.lower_in(layout, None, sync)?;
        if whole.text.len() <= TEXT_BYTES {
            return Ok(whole);
        }
        let window = self.window(WINDOW_BYTES)?;
        let segments = self.segments(window)?;
        let text = self.lower_in(layout, Some((window, segments)), sync)?;
        if text.text.len() > SEGMENTED_TEXT_LIMIT {
            return Err(format!(
                "the segmented text spans {} bytes, past \
                 {SEGMENTED_TEXT_LIMIT}",
                text.text.len()
            ));
        }
        Ok(text)
    }

    /// The window of a segmented text: `least` bytes, or the widest step's
    /// blocks.
    fn window(&self, least: u64) -> Result<u64, String> {
        let (mut widest, mut at) = (0_u64, 0);
        for step in 0..self.step_blocks.len() {
            let span = window_layout(&self.blocks, self.block_range(step)).1;
            if span > widest {
                (widest, at) = (span, step);
            }
        }
        let window = least.max(widest).next_multiple_of(LOAD_RUN);
        if window > WINDOW_LIMIT {
            let (name, label, _) = &self.steps[at];
            return Err(format!(
                "step {at} ({name}: {label}) blocks span {widest} bytes, past \
                 the window's {WINDOW_LIMIT}"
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
        // The blocks at their PE address in the segment window.
        let mut in_window = vec![false; self.blocks.len()];
        let mut commands = Vec::<Command>::new();
        let mut firsts = Vec::<usize>::with_capacity(self.steps.len());
        // Synthetic blocks past the stage's: the window, then each load.
        let mut loads = Vec::<(u64, Dma)>::new();
        // The steps that open a segment: their blocks load after a gate
        // before them patches the area. Each step's segment.
        let mut opening = vec![false; self.steps.len()];
        let mut segment_of = vec![0_usize; self.steps.len()];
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
            Some((_, segments)) => {
                // The window lies at its own PE address: the text holds the
                // segment loads' descriptors, and a copy of the text carries
                // none of the window's bytes.
                let window_at = WINDOW_AT;
                data.resize(segments.len() * 256, 0);
                let window_id = BlockId(self.blocks.len() as u32);
                places.push(window_at);
                homes.push(Target::Pe(window_at));
                in_window.push(true);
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
                        in_window[index] = true;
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
                    in_window.push(false);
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
                    for step in &self.steps[first..end] {
                        firsts.push(step.2 - start + at + 2);
                    }
                    if let Some(open) = opening.get_mut(first) {
                        *open = true;
                    }
                    for held in &mut segment_of[first..end] {
                        *held = segment;
                    }
                    commands.extend(self.commands[start..stop].iter().cloned());
                }
            }
        }
        // Fields: (place, address, step) the entry writes, or the gate before
        // the step for an address that counts a late integer; addresses of
        // the Zero base resolve here.
        let mut fields = Vec::<(Target, Address, Option<usize>)>::new();
        let settle = |address: Address| -> Address {
            match address.base {
                // A block in the segment window holds its PE address.
                Base::Block(block)
                    if in_window.get(block.0 as usize).copied()
                        == Some(true) =>
                {
                    Address {
                        base: Base::Zero,
                        addend: address.addend
                            + places[block.0 as usize] as i64,
                        ..address
                    }
                }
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
        let place_field =
            |data: &mut Vec<u8>,
             area: &mut Vec<u8>,
             at: Target,
             address: Address,
             bits: u64,
             step: Option<usize>,
             fields: &mut Vec<(Target, Address, Option<usize>)>|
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
                                addend: address
                                    .addend
                                    .wrapping_add(bits as i64),
                                ..address
                            },
                            step,
                        ));
                        bits
                    }
                };
                let (bytes, offset) = match at {
                    Target::Text(offset) => (data, offset),
                    Target::Area(offset) => (area, offset),
                    // A late field in the loaded window: the segment's area
                    // image holds its bits, and its gate patches it there.
                    Target::Pe(_) => {
                        return match (address.base, address.index) {
                            (Base::Zero, None) => Err(String::from(
                                "a window field without a late integer",
                            )),
                            _ => Ok(()),
                        };
                    }
                };
                bytes[offset as usize..offset as usize + 8]
                    .copy_from_slice(&value.to_le_bytes());
                Ok(())
            };
        // The landings by step: a late field read past a landing takes its
        // gate there where its own gate stands before it, so a skip that
        // passes that gate leaves the field resolved.
        let landing = self
            .lands
            .iter()
            .map(|&(step, _)| step)
            .collect::<std::collections::BTreeSet<_>>();
        let step_of = |command: usize| -> Option<usize> {
            firsts
                .partition_point(|&first| first <= command)
                .checked_sub(1)
        };
        // The span of steps whose gate serves a late field of step
        // `consumer`: from the step after the last step before it that
        // writes the integer (or the last landing between them, which every
        // path into the consumer passes) through the consumer itself.
        let late_span = |consumer: usize, index: Index| -> (usize, usize) {
            let base = index.word.map_or(Base::Linear, Base::Word);
            let (low, high) =
                (index.offset, index.offset + i64::from(index.bytes));
            let first = (0..consumer)
                .rev()
                .find(|&step| {
                    self.written.get(step).is_some_and(|spans| {
                        spans.iter().any(|&(held, first, end)| {
                            held == base && first < high && low < end
                        })
                    })
                })
                .map_or(consumer, |producer| producer + 1);
            let first = landing
                .range(first..consumer)
                .next_back()
                .copied()
                .unwrap_or(first);
            // Another cluster's write of the integer meets this cluster at a
            // barrier ahead of the consumer: the gate reads past the last
            // one.
            let first = match sync {
                Some(_) => (first..consumer)
                    .rev()
                    .find(|&step| self.steps[step].0 == "barrier")
                    .map_or(first, |barrier| barrier + 1),
                None => first,
            };
            (first, consumer)
        };
        // The gates of the late fields: the guards' gates, then the fewest
        // steps more that give every field's span a gate. The spans in the
        // order of their last steps each take their last step where every
        // gate so far stands outside them, so integers that rows write one
        // after another share one gate ahead of their first reader, and a
        // guard's gate inside a span serves its fields.
        let mut spans = Vec::<(usize, usize)>::new();
        for (index, block) in self.blocks.iter().enumerate() {
            let step = self
                .step_blocks
                .partition_point(|&first| first <= index)
                .checked_sub(1);
            for &(_, address) in &block.fields {
                if let (Some(held), Some(consumer)) = (address.index, step)
                    && held.late
                {
                    spans.push(late_span(consumer, held));
                }
            }
        }
        for (command, held) in commands.iter().enumerate() {
            for cell in &held.cells {
                if let (Some(index), Some(step)) =
                    (cell.at.index, step_of(command))
                    && index.late
                {
                    spans.push(late_span(step, index));
                }
            }
        }
        spans.sort_unstable_by_key(|&(first, last)| (last, first));
        let mut late_gates = self
            .guards
            .iter()
            .map(|&(step, _)| step)
            .collect::<BTreeSet<_>>();
        for (first, last) in spans {
            if late_gates.range(first..=last).next().is_none() {
                late_gates.insert(last);
            }
        }
        // The step whose gate resolves a late field of step `consumer`.
        let late_gate = |consumer: usize, index: Index| -> usize {
            let (first, last) = late_span(consumer, index);
            late_gates
                .range(first..=last)
                .next()
                .copied()
                .unwrap_or(last)
        };
        // The segment the window holds when the gate before `step` runs.
        let loaded = |step: usize| -> usize {
            let segment = segment_of.get(step).copied().unwrap_or(0);
            if opening.get(step).copied().unwrap_or(false) {
                segment.saturating_sub(1)
            } else {
                segment
            }
        };
        for (index, block) in self.blocks.iter().enumerate() {
            let step = self
                .step_blocks
                .partition_point(|&first| first <= index)
                .checked_sub(1);
            for &(offset, address) in &block.fields {
                // A field's own bytes hold the bits ORed into it.
                let start = offset as usize;
                let bits = u64::from_le_bytes(
                    block.bytes[start..start + 8]
                        .try_into()
                        .map_err(|_| "field")?,
                );
                // A late field patches the loaded window where its segment
                // is loaded at its gate, else its segment's area image
                // before that segment loads.
                let (at, owner) = match (address.index, step) {
                    (Some(held), Some(consumer)) if held.late => {
                        let gate = late_gate(consumer, held);
                        let consumed =
                            segment_of.get(consumer).copied().unwrap_or(0);
                        let at = match homes[index] {
                            Target::Area(_) if loaded(gate) == consumed => {
                                Target::Pe(places[index] + u64::from(offset))
                            }
                            home => home.offset(u64::from(offset)),
                        };
                        (at, Some(gate))
                    }
                    _ => (homes[index].offset(u64::from(offset)), step),
                };
                place_field(
                    &mut data,
                    &mut area,
                    at,
                    address,
                    bits,
                    owner,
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
                None,
                &mut fields,
            )?;
            place_field(
                &mut data,
                &mut area,
                Target::Text(at + 0x18),
                load.destination,
                0,
                None,
                &mut fields,
            )?;
        }
        // Gates: before step `s` (before its segment's load where `s` opens
        // one) the queue drains, the guards of `s` read their integers and
        // the late fields of `s` take theirs.
        let gate_at = |step: usize| -> usize {
            let first = firsts.get(step).copied().unwrap_or(commands.len());
            if opening.get(step).copied().unwrap_or(false) {
                first.saturating_sub(2)
            } else {
                first
            }
        };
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
        let mut table_fields = Vec::<(u64, Address, u64, usize)>::new();
        // The barriers, skips and landings at one position part its
        // records: those of the steps before a barrier or a skip resolve
        // ahead of it, those of a landing and the steps after it past it. A
        // gate's key: its position and its part.
        let mut separators =
            std::collections::BTreeMap::<usize, Vec<usize>>::new();
        for step in self
            .skips
            .iter()
            .map(|(step, _, _, _)| *step)
            .chain(landing.iter().copied())
        {
            separators.entry(gate_at(step)).or_default().push(step);
        }
        for (step, &first) in firsts.iter().enumerate() {
            if self.steps[step].0 == "barrier" {
                separators.entry(first).or_default().push(step);
            }
        }
        for held in separators.values_mut() {
            held.sort_unstable();
        }
        let key_of = |step: usize| -> (usize, usize) {
            let position = gate_at(step);
            let before = separators.get(&position).map_or(0, |held| {
                held.iter().filter(|&&separator| separator < step).count()
            });
            (position, before + usize::from(landing.contains(&step)))
        };
        // Gate keys: every step with a guard or a late field.
        let mut gate_keys = std::collections::BTreeSet::<(usize, usize)>::new();
        for &(step, _) in &self.guards {
            gate_keys.insert(key_of(step));
        }
        for &(_, address, step) in &fields {
            if let (Some(step), Some(index)) = (step, address.index)
                && index.late
            {
                gate_keys.insert(key_of(step));
            }
        }
        for (command, held) in commands.iter().enumerate() {
            for cell in &held.cells {
                if let (Some(index), Some(step)) =
                    (cell.at.index, step_of(command))
                    && index.late
                {
                    gate_keys.insert(key_of(late_gate(step, index)));
                }
            }
        }
        // Positions with a header of their own: a batch ends there.
        let headed = gate_keys
            .iter()
            .map(|&(position, _)| position)
            .chain(separators.keys().copied())
            .collect::<std::collections::BTreeSet<_>>();
        // Each gate header names its records in the data, each skip header
        // its record, each landing the table offset past it: placed below.
        let mut gate_headers = Vec::<((usize, usize), u64)>::new();
        let mut skip_headers = Vec::<(usize, u64)>::new();
        let mut land_targets = std::collections::BTreeMap::<u32, u64>::new();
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
        // The headers at one position in step order: per part its gate and
        // the barrier, skip or landing that closes the part.
        let landed = |step: usize| {
            self.lands
                .iter()
                .find(|&&(held, _)| held == step)
                .map(|&(_, id)| id)
        };
        let barrier_header =
            |table: &mut Vec<u8>,
             gate_headers: &mut Vec<((usize, usize), u64)>,
             skip_headers: &mut Vec<(usize, u64)>,
             land_targets: &mut std::collections::BTreeMap<u32, u64>,
             at: usize| {
                let parted = separators.get(&at).map_or(&[][..], Vec::as_slice);
                for part in 0..=parted.len() {
                    if gate_keys.contains(&(at, part)) {
                        gate_headers.push(((at, part), table.len() as u64));
                        table.extend_from_slice(&GATE.to_le_bytes());
                    }
                    let Some(&separator) = parted.get(part) else {
                        continue;
                    };
                    if self.steps[separator].0 == "barrier" {
                        table.extend_from_slice(&BARRIER.to_le_bytes());
                        continue;
                    }
                    match landed(separator) {
                        Some(id) => {
                            land_targets.insert(id, table.len() as u64);
                        }
                        None => {
                            skip_headers.push((separator, table.len() as u64));
                            table.extend_from_slice(&0_u64.to_le_bytes());
                        }
                    }
                }
            };
        let (mut batches, mut cell_count) = (0_usize, 0_usize);
        let mut index = 0;
        let mut half = 0_u64;
        while index < commands.len() {
            barrier_header(
                &mut table,
                &mut gate_headers,
                &mut skip_headers,
                &mut land_targets,
                index,
            );
            // One batch: commands while both bounds hold, up to a mark, a
            // barrier, a gate, a skip or a landing.
            let mut end = index;
            let mut cells = 0;
            while end < commands.len()
                && end - index < BATCH_COMMANDS
                && cells + commands[end].cells.len() <= BATCH_CELLS
            {
                cells += commands[end].cells.len();
                end += 1;
                if marks.contains_key(&end)
                    || barriers.contains_key(&end)
                    || headed.contains(&end)
                {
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
            for (ordinal, command) in commands[index..end].iter().enumerate() {
                let mut word = command.word;
                for (slot, value) in command.cells.iter().enumerate() {
                    table_fields.push((
                        table.len() as u64,
                        value.at,
                        value.bits,
                        index + ordinal,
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
                let pair = if layout.by_kind {
                    let kinds = self.kinds();
                    let kind = self.kind(step);
                    kinds
                        .iter()
                        .position(|held| *held == kind)
                        .unwrap_or(0)
                        .min(pairs - 1)
                } else {
                    step * pairs / self.steps.len().max(1)
                };
                table.extend_from_slice(
                    &(MARK | (pair as u64) << 32).to_le_bytes(),
                );
            }
            cell_count += cells;
            batches += 1;
            half ^= 1;
            index = end;
        }
        barrier_header(
            &mut table,
            &mut gate_headers,
            &mut skip_headers,
            &mut land_targets,
            commands.len(),
        );
        table.extend_from_slice(&0_u64.to_le_bytes());
        // A skip that lands in another segment of a segmented text passes
        // through its landing's trampoline past the table's end: one batch
        // of the landing segment's load and its wait, then a jump to the
        // landing.
        let mut trampolines = std::collections::BTreeMap::<u32, u64>::new();
        if segmented.is_some() {
            for &(skip_step, _, to, _) in &self.skips {
                let Some(&(land_step, _)) =
                    self.lands.iter().find(|&&(_, id)| id == to)
                else {
                    continue;
                };
                let segment = segment_of.get(land_step).copied().unwrap_or(0);
                if segment_of.get(skip_step).copied().unwrap_or(0) == segment
                    || trampolines.contains_key(&to)
                {
                    continue;
                }
                let Some(&target) = land_targets.get(&to) else {
                    continue;
                };
                trampolines.insert(to, table.len() as u64);
                let descriptor =
                    BlockId(self.blocks.len() as u32 + 1 + segment as u32);
                let cells = [
                    Cell::at(Address::block(descriptor), LOAD_TAG << 40),
                    Cell::immediate(EMPTY_DMA),
                    Cell::immediate(EMPTY_DMA),
                    Cell::immediate(EMPTY_DMA),
                ];
                let header = 2_u64 | (cells.len() as u64) << 8 | half << 16;
                table.extend_from_slice(&header.to_le_bytes());
                let mut word =
                    crate::compiler::isa::TucCommand::dma_w([0, 1, 2, 3])?.0;
                for (slot, value) in cells.iter().enumerate() {
                    table_fields.push((
                        table.len() as u64,
                        value.at,
                        value.bits,
                        commands.len(),
                    ));
                    table.extend_from_slice(&[0; 8]);
                    let shift = 19 - 6 * slot as u32;
                    word = (word & !(63 << shift))
                        | ((half as u32 * 32 + slot as u32) << shift);
                }
                table.extend_from_slice(&word.to_le_bytes());
                table.extend_from_slice(
                    &crate::compiler::isa::TucCommand::wait(
                        false,
                        1,
                        LOAD_TAG as u16,
                    )
                    .0
                    .to_le_bytes(),
                );
                table.resize(table.len().next_multiple_of(8), 0);
                half ^= 1;
                table.extend_from_slice(
                    &(JUMP | (table_at as u64 + target) << 32).to_le_bytes(),
                );
            }
        }
        if in_area {
            area.extend_from_slice(&table);
        } else {
            data.extend_from_slice(&table);
        }
        for (offset, at, bits, command) in table_fields {
            let target = if in_area {
                Target::Area(table_at as u64 + offset)
            } else {
                Target::Text(table_at as u64 + offset)
            };
            let owner = match (at.index, step_of(command)) {
                (Some(index), Some(step)) if index.late => {
                    Some(late_gate(step, index))
                }
                (_, step) => step,
            };
            place_field(
                &mut data,
                &mut area,
                target,
                at,
                bits,
                owner,
                &mut fields,
            )?;
        }
        // Relocation groups: per base a header (kind | word << 8, count,
        // last base), then (field, addend) pairs; indexed fields last, each
        // whole. Fields in the area take the area's own groups there.
        let mut groups = [
            std::collections::BTreeMap::<(u64, u64), Vec<(u64, i64)>>::new(),
            std::collections::BTreeMap::new(),
        ];
        let mut indexed = [Vec::new(), Vec::new()];
        // Late fields by gate key and side.
        let mut late = std::collections::BTreeMap::<
            (usize, usize),
            [Vec<(u64, (u64, u64), i64, Index)>; 2],
        >::new();
        for &(target, address, step) in &fields {
            let key = match address.base {
                Base::Linear => (GROUP_LINEAR, 0),
                Base::Word(word) => (GROUP_WORD, u64::from(word)),
                Base::Value(word) => (GROUP_VALUE, u64::from(word)),
                Base::Block(_) => (GROUP_BLOCK, 0),
                Base::Global(block)
                    if in_window.get(block.0 as usize).copied()
                        == Some(true) =>
                {
                    (GROUP_FAR, 0)
                }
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
                Target::Text(at) | Target::Pe(at) => (0, at),
                Target::Area(at) => (1, at),
            };
            match (address.index, step) {
                (Some(index), Some(step)) if index.late => {
                    late.entry(key_of(step)).or_default()[side]
                        .push((at, key, addend, index));
                }
                (Some(index), _) if index.late => {
                    return Err(String::from(
                        "a late index outside every step",
                    ));
                }
                (Some(index), _) => {
                    indexed[side].push((at, key, addend, index))
                }
                (None, _) => {
                    groups[side].entry(key).or_default().push((at, addend))
                }
            }
        }
        // The place of an integer as the group kind word `base_value`
        // reads: linear memory, or an invocation word's guest address.
        // A byte delta of an indirect descriptor's tail ([`indirect`]): a
        // field of the Zero base.
        let deltas = indexed
            .iter()
            .flatten()
            .chain(late.values().flat_map(|sides| sides.iter().flatten()))
            .any(|&(_, key, ..)| key == (GROUP_ZERO, 0));
        let integer = |word: Option<u32>| match word {
            Some(word) => GROUP_WORD | u64::from(word) << 8,
            None => GROUP_LINEAR,
        };
        // One indexed field: (at, kind | word << 8, addend, the integer's
        // kind word, its offset, its bytes, the scale).
        let record =
            |at: u64, (kind, word): (u64, u64), addend: i64, index: Index| {
                [
                    at,
                    kind | word << 8,
                    addend as u64,
                    integer(index.word),
                    index.offset as u64,
                    u64::from(index.bytes),
                    index.scale as u64,
                ]
            };
        let mut relocations_at = [0_u64; 2];
        let mut indexed_at = [0_u64; 2];
        // Per side, the invocation words its groups read and the place of
        // their signature past the groups: X20, X26, X27, then those words,
        // as the last walk met them.
        let mut signature_at = [0_u64; 2];
        let mut signed = [Vec::<u64>::new(), Vec::new()];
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
            let mut words = groups[side]
                .keys()
                .filter(|&&(kind, _)| kind == GROUP_WORD || kind == GROUP_VALUE)
                .map(|&(_, word)| word)
                .collect::<Vec<_>>();
            words.sort_unstable();
            words.dedup();
            if !groups[side].is_empty() {
                signature_at[side] = bytes.len() as u64;
                for _ in 0..SIGNATURE_REGISTERS + words.len() {
                    bytes.extend_from_slice(&UNPATCHED.to_le_bytes());
                }
            }
            signed[side] = words;
        }
        // The indexed fields stay in the text: the entry reads them on
        // every call.
        for side in 0..2 {
            indexed_at[side] = data.len() as u64;
            for &(at, key, addend, index) in &indexed[side] {
                for value in record(at, key, addend, index) {
                    data.extend_from_slice(&value.to_le_bytes());
                }
            }
            data.extend_from_slice(&[0_u8; 16]);
        }
        // Settled reads: a gate or a forward skip whose integers no step
        // since the last drain before it writes, on every path into it,
        // reads at once. Each gate reads its guards' and its late fields'
        // integers from its first step on; a pass end always drains, so a
        // pass starts with every command of the pass before it retired. A
        // gate of a segmented text that patches late fields drains, so no
        // segment load still writes the window it patches.
        let span_of = |base: Base, offset: i64, bytes: u8| {
            (base, offset, offset + i64::from(bytes))
        };
        let mut gate_reads = std::collections::BTreeMap::<
            (usize, usize),
            (usize, Vec<(Base, i64, i64)>),
        >::new();
        let mut gate_read =
            |key: (usize, usize), step: usize, read: (Base, i64, i64)| {
                let held = gate_reads.entry(key).or_insert((step, Vec::new()));
                held.0 = held.0.min(step);
                held.1.push(read);
            };
        for (step, guard) in &self.guards {
            gate_read(
                key_of(*step),
                *step,
                span_of(guard.at.base, guard.at.addend, guard.bytes),
            );
        }
        let mut patching = BTreeSet::<(usize, usize)>::new();
        for &(_, address, step) in &fields {
            if let (Some(index), Some(step)) = (address.index, step)
                && index.late
            {
                gate_read(
                    key_of(step),
                    step,
                    span_of(
                        index.word.map_or(Base::Linear, Base::Word),
                        index.offset,
                        index.bytes,
                    ),
                );
                if in_area {
                    patching.insert(key_of(step));
                }
            }
        }
        let landings = self
            .lands
            .iter()
            .map(|&(step, id)| (step, id))
            .collect::<std::collections::BTreeMap<_, _>>();
        // Readers and barriers in step order; at one step a gate stands
        // ahead of the skip that closes its part.
        let mut readers = gate_reads
            .iter()
            .map(|(&key, &(step, _))| (step, 0_u8, key))
            .chain(self.skips.iter().map(|&(step, ..)| (step, 1, (0, 0))))
            .chain(
                self.steps
                    .iter()
                    .enumerate()
                    .filter(|(_, step)| step.0 == "barrier")
                    .map(|(step, _)| (step, 2, (0, 0))),
            )
            .collect::<Vec<_>>();
        readers.sort_unstable();
        let mut drains = BTreeSet::<usize>::new();
        let mut settled_gates = BTreeSet::<(usize, usize)>::new();
        let mut settled_skips = BTreeSet::<usize>::new();
        for (step, kind, key) in readers {
            let reads = match kind {
                0 if patching.contains(&key) => None,
                0 => gate_reads.get(&key).map(|held| held.1.clone()),
                1 => self
                    .skips
                    .iter()
                    .find(|(held, _, _, back)| *held == step && !*back)
                    .map(|(_, guard, _, _)| {
                        vec![span_of(
                            guard.at.base,
                            guard.at.addend,
                            guard.bytes,
                        )]
                    }),
                _ => None,
            };
            let settled = reads.is_some_and(|reads| {
                unwritten(
                    step,
                    &reads,
                    &self.written,
                    &drains,
                    &landings,
                    &self.skips,
                    &mut std::collections::BTreeMap::new(),
                )
            });
            match (kind, settled) {
                (0, true) => {
                    settled_gates.insert(key);
                }
                (1, true) => {
                    settled_skips.insert(step);
                }
                _ => {
                    drains.insert(step);
                }
            }
        }
        // Each gate's records in the text: its guards (the integer's kind
        // word, offset and bytes, the range, the excepted count and values),
        // a zero word, then its late fields per side, each list ending in a
        // zero kind word.
        let guards_at = |position: (usize, usize)| {
            self.guards
                .iter()
                .filter(move |(step, _)| key_of(*step) == position)
                .map(|(_, guard)| guard)
        };
        // The records of a segmented text take its area, beside its table.
        for &(position, header) in &gate_headers {
            let store = if in_area { &mut area } else { &mut data };
            let records = store.len().next_multiple_of(8);
            store.resize(records, 0);
            for guard in guards_at(position) {
                let word = match guard.at.base {
                    Base::Word(word) => Some(word),
                    _ => None,
                };
                let guard_record = [
                    integer(word),
                    guard.at.addend as u64,
                    guard.width(),
                    guard.low as u64,
                    guard.high as u64,
                    guard.except.len() as u64,
                ];
                for value in guard_record
                    .into_iter()
                    .chain(guard.except.iter().map(|&value| value as u64))
                {
                    store.extend_from_slice(&value.to_le_bytes());
                }
            }
            store.extend_from_slice(&0_u64.to_le_bytes());
            let fields = late.remove(&position).unwrap_or_default();
            for side in fields {
                for (at, key, addend, index) in side {
                    for value in record(at, key, addend, index) {
                        store.extend_from_slice(&value.to_le_bytes());
                    }
                }
                store.extend_from_slice(&[0_u8; 16]);
            }
            let settled = if settled_gates.contains(&position) {
                SETTLED
            } else {
                0
            };
            let word = GATE | settled | (records as u64) << 32;
            let at = table_at + header as usize;
            store[at..at + 8].copy_from_slice(&word.to_le_bytes());
        }
        // Each skip's record beside the gates': the integer's kind word, offset
        // and bytes, its range, the landing's table offset past the table's
        // base register, the excepted count and values.
        for &(step, header) in &skip_headers {
            let (_, guard, to, back) = self
                .skips
                .iter()
                .find(|(held, _, _, _)| *held == step)
                .ok_or("a skip header of no skip")?;
            let store = if in_area { &mut area } else { &mut data };
            let target = trampolines
                .get(to)
                .or_else(|| land_targets.get(to))
                .ok_or_else(|| {
                    format!("skip {step} lands at {to}, a landing the stage holds none of")
                })?;
            let records = store.len().next_multiple_of(8);
            store.resize(records, 0);
            let word = match guard.at.base {
                Base::Word(word) => Some(word),
                _ => None,
            };
            let record = [
                integer(word),
                guard.at.addend as u64,
                guard.width(),
                guard.low as u64,
                guard.high as u64,
                table_at as u64 + target,
                guard.except.len() as u64,
            ];
            for value in record
                .into_iter()
                .chain(guard.except.iter().map(|&value| value as u64))
            {
                store.extend_from_slice(&value.to_le_bytes());
            }
            let kind = if *back { AGAIN } else { SKIP };
            let settled = if settled_skips.contains(&step) {
                SETTLED
            } else {
                0
            };
            let word = kind | settled | (records as u64) << 32;
            let at = table_at + header as usize;
            store[at..at + 8].copy_from_slice(&word.to_le_bytes());
        }
        let has_skip = self.skips.iter().any(|skip| !skip.3);
        let has_again = self.skips.iter().any(|skip| skip.3);
        let area_bytes = area.len().next_multiple_of(256) as u64;
        area.resize(area_bytes as usize, 0);

        let mut a = RngdAssembler::new();
        let (stalled, done, trapped) = (a.label(), a.label(), a.label());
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
        // it was patched with keeps its fields. X29: the fields' base. A
        // side whose signature equals X20, X26, X27 and the words its groups
        // read keeps every group: the last walk patched them against those.
        for side in 0..2 {
            if groups[side].is_empty() {
                continue;
            }
            let base = if side == 0 { 26 } else { 28 };
            let (group, base_ready, entries, next_group, groups_done) =
                (a.label(), a.label(), a.label(), a.label(), a.label());
            let (walk, held) = (a.label(), a.label());
            let registers = [20_u8, 26, 27];
            let slot = |index: usize| (SIGNATURE_REGISTERS + index) as u32 * 8;
            let signs = slot(signed[side].len()) / 8 <= 4095
                && signed[side].iter().all(|&word| word * 8 <= 32760);
            if signs {
                a.mov_imm64(9, signature_at[side])?;
                a.add_reg64(9, base, 9)?;
                for (index, register) in registers.into_iter().enumerate() {
                    a.load(Width::Dword, 10, 9, index as u32 * 8)?;
                    a.cmp_reg64(10, register)?;
                    a.b_cond(Condition::Ne, walk)?;
                }
                for (index, &word) in signed[side].iter().enumerate() {
                    a.load(Width::Dword, 10, 9, slot(index))?;
                    a.load(Width::Dword, 11, 25, word as u32 * 8)?;
                    a.cmp_reg64(10, 11)?;
                    a.b_cond(Condition::Ne, walk)?;
                }
                a.b(held)?;
            }
            a.bind(walk)?;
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
            // The walk's signature, each of its lines cleaned.
            if signs {
                a.mov_imm64(9, signature_at[side])?;
                a.add_reg64(9, base, 9)?;
                for (index, register) in registers.into_iter().enumerate() {
                    a.store(Width::Dword, register, 9, index as u32 * 8)?;
                }
                for (index, &word) in signed[side].iter().enumerate() {
                    a.load(Width::Dword, 11, 25, word as u32 * 8)?;
                    a.store(Width::Dword, 11, 9, slot(index))?;
                }
                let bytes = u64::from(slot(signed[side].len()));
                for offset in (0..bytes).step_by(64).chain([bytes - 8]) {
                    a.mov_imm64(10, offset)?;
                    a.add_reg64(10, 9, 10)?;
                    a.dc_cvac(10)?;
                }
            }
            a.bind(held)?;
        }
        // Indexed fields: base + addend + scale · the integer at entry.
        for side in 0..2 {
            if indexed[side].is_empty() {
                continue;
            }
            a.mov_reg64(29, if side == 0 { 26 } else { 28 })?;
            a.mov_imm64(9, indexed_at[side])?;
            a.add_reg64(21, 26, 9)?;
            self.resolve_fields(&mut a, deltas.then_some(trapped), side == 1)?;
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
        let gate = a.label();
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
        if !gate_headers.is_empty() {
            a.mov_imm64(14, GATE)?;
            a.and_reg64(14, 13, 14)?;
            a.cmp_imm64(14, 0)?;
            a.b_cond(Condition::Ne, gate)?;
        }
        let skip = a.label();
        if has_skip {
            a.mov_imm64(14, SKIP)?;
            a.and_reg64(14, 13, 14)?;
            a.cmp_imm64(14, 0)?;
            a.b_cond(Condition::Ne, skip)?;
        }
        let again = a.label();
        if has_again {
            a.mov_imm64(14, AGAIN)?;
            a.and_reg64(14, 13, 14)?;
            a.cmp_imm64(14, 0)?;
            a.b_cond(Condition::Ne, again)?;
        }
        let jump = a.label();
        if !trampolines.is_empty() {
            a.mov_imm64(14, JUMP)?;
            a.and_reg64(14, 13, 14)?;
            a.cmp_imm64(14, 0)?;
            a.b_cond(Condition::Ne, jump)?;
        }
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
        // A gate: drain, then read the guards' integers (one outside its
        // range answers TRAPPED and the call runs its CPU body) and resolve
        // the late fields of the steps after it. X1..X4 keep X9..X12.
        if !gate_headers.is_empty() {
            a.bind(gate)?;
            let (poll, drained) = (a.label(), a.label());
            // A settled gate reads at once.
            a.mov_imm64(14, SETTLED)?;
            a.and_reg64(14, 13, 14)?;
            a.cmp_imm64(14, 0)?;
            a.b_cond(Condition::Ne, drained)?;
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
            for (keep, register) in [(1, 9), (2, 10), (3, 11), (4, 12)] {
                a.mov_reg64(keep, register)?;
            }
            a.lsr_imm64(13, 13, 32)?;
            a.add_reg64(21, if in_area { 28 } else { 26 }, 13)?;
            // Guards: (kind word, offset, bytes, low, high, excepted count,
            // excepted values), a zero word after the last.
            let (guard, guarded, base_ready, excepts) =
                (a.label(), a.label(), a.label(), a.label());
            a.bind(guard)?;
            a.load(Width::Dword, 12, 21, 0)?;
            a.cmp_imm64(12, 0)?;
            a.b_cond(Condition::Eq, guarded)?;
            self.base_value(&mut a, 12, 12, base_ready)?;
            a.bind(base_ready)?;
            a.load(Width::Dword, 14, 21, 8)?;
            a.add_reg64(12, 12, 14)?;
            a.load(Width::Dword, 13, 21, 16)?;
            Self::read_integer(&mut a)?;
            a.load(Width::Dword, 14, 21, 24)?;
            a.cmp_reg64(12, 14)?;
            a.b_cond(Condition::Lt, trapped)?;
            a.load(Width::Dword, 14, 21, 32)?;
            a.cmp_reg64(12, 14)?;
            a.b_cond(Condition::Gt, trapped)?;
            a.load(Width::Dword, 15, 21, 40)?;
            a.add_imm64(21, 21, 48)?;
            a.bind(excepts)?;
            a.cmp_imm64(15, 0)?;
            a.b_cond(Condition::Eq, guard)?;
            a.emit_word(0xf840_86ae); // ldr x14, [x21], #8
            a.cmp_reg64(12, 14)?;
            a.b_cond(Condition::Eq, trapped)?;
            a.sub_imm64(15, 15, 1)?;
            a.b(excepts)?;
            a.bind(guarded)?;
            a.add_imm64(21, 21, 8)?;
            // Late fields of the text (of a segmented text: in the window, at
            // their PE addresses), then of the area.
            if in_area {
                a.mov_imm64(29, 0)?;
            } else {
                a.mov_reg64(29, 26)?;
            }
            self.resolve_fields(&mut a, deltas.then_some(trapped), false)?;
            a.add_imm64(21, 21, 16)?;
            if in_area {
                a.mov_reg64(29, 28)?;
                self.resolve_fields(&mut a, deltas.then_some(trapped), false)?;
            }
            a.dsb_sy();
            for (keep, register) in [(1, 9), (2, 10), (3, 11)] {
                a.mov_reg64(register, keep)?;
            }
            a.mov_imm64(12, 0)?;
            a.b(next)?;
        }
        // A skip or a pass end: drain, then read its integer. A skip moves
        // the table cursor to its landing where the integer lies outside
        // its range or equals an excepted value; a pass end moves it back
        // to its landing where the integer lies inside its range and equals
        // none of them.
        for (entry, back) in [(skip, false), (again, true)] {
            if !(if back { has_again } else { has_skip }) {
                continue;
            }
            a.bind(entry)?;
            let (poll, drained) = (a.label(), a.label());
            // A settled skip reads at once.
            a.mov_imm64(14, SETTLED)?;
            a.and_reg64(14, 13, 14)?;
            a.cmp_imm64(14, 0)?;
            a.b_cond(Condition::Ne, drained)?;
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
            // X21: the record (kind word, offset, bytes, low, high, target,
            // excepted count, excepted values); X12: the integer; X16: the
            // landing.
            a.lsr_imm64(13, 13, 32)?;
            a.add_reg64(21, if in_area { 28 } else { 26 }, 13)?;
            let (base_ready, excepts) = (a.label(), a.label());
            let (outside, inside, moved, kept) =
                (a.label(), a.label(), a.label(), a.label());
            a.load(Width::Dword, 12, 21, 0)?;
            self.base_value(&mut a, 12, 12, base_ready)?;
            a.bind(base_ready)?;
            a.load(Width::Dword, 14, 21, 8)?;
            a.add_reg64(12, 12, 14)?;
            a.load(Width::Dword, 13, 21, 16)?;
            Self::read_integer(&mut a)?;
            a.load(Width::Dword, 16, 21, 40)?;
            a.load(Width::Dword, 14, 21, 24)?;
            a.cmp_reg64(12, 14)?;
            a.b_cond(Condition::Lt, outside)?;
            a.load(Width::Dword, 14, 21, 32)?;
            a.cmp_reg64(12, 14)?;
            a.b_cond(Condition::Gt, outside)?;
            a.load(Width::Dword, 15, 21, 48)?;
            a.add_imm64(21, 21, 56)?;
            a.bind(excepts)?;
            a.cmp_imm64(15, 0)?;
            a.b_cond(Condition::Eq, inside)?;
            a.emit_word(0xf840_86ae); // ldr x14, [x21], #8
            a.cmp_reg64(12, 14)?;
            a.b_cond(Condition::Eq, outside)?;
            a.sub_imm64(15, 15, 1)?;
            a.b(excepts)?;
            a.bind(outside)?;
            a.b(if back { kept } else { moved })?;
            a.bind(inside)?;
            a.b(if back { moved } else { kept })?;
            a.bind(moved)?;
            a.add_reg64(10, if in_area { 28 } else { 26 }, 16)?;
            a.bind(kept)?;
            a.mov_imm64(12, 0)?;
            a.b(next)?;
        }
        // A jump: the table cursor moves to the header's offset once the
        // trampoline's load has retired, so the batch at the landing takes
        // either cell half.
        if !trampolines.is_empty() {
            a.bind(jump)?;
            a.lsr_imm64(13, 13, 32)?;
            a.add_reg64(10, if in_area { 28 } else { 26 }, 13)?;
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
        // A guard outside its range, or a tail delta past an i32: the call
        // runs its CPU body.
        if !gate_headers.is_empty() || deltas {
            a.bind(trapped)?;
            a.dsb_sy();
            a.mov_imm64(0, TRAPPED)?;
            a.b(done)?;
        }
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
        while !a.word_count().is_multiple_of(64) {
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

    /// Resolve the indexed fields at X21 into the bytes at X29: each record
    /// (at, kind word, addend, the integer's kind word, its offset, its
    /// bytes, the scale) writes base + addend + scale · the integer into its
    /// line fresh from memory and cleans the line; a zero kind word ends the
    /// list, X21 on it. A record whose integer has the address and the bytes
    /// of the record before it takes that record's integer (X15, X16, X17:
    /// address, bytes, value). A byte delta of an indirect descriptor's
    /// tail (a record of the Zero base, [`indirect`]) holds an i32: a wider
    /// one branches to `trapped`. With `steady`, the bytes at X29 hold their
    /// last resolved values (the area in linear memory, which only this
    /// entry writes after its load): a field that holds its value already
    /// keeps its line. Uses X9..X17.
    fn resolve_fields(
        &self,
        a: &mut crate::compiler::isa::RngdAssembler,
        trapped: Option<crate::compiler::isa::Label>,
        steady: bool,
    ) -> Result<(), String> {
        use crate::compiler::isa::{Condition, Width};
        let (field, base_ready, integer_ready, wide, read, fields_done) = (
            a.label(),
            a.label(),
            a.label(),
            a.label(),
            a.label(),
            a.label(),
        );
        let (fresh, held) = (a.label(), a.label());
        a.mov_imm64(15, u64::MAX)?;
        a.mov_imm64(16, 0)?;
        a.bind(field)?;
        a.load(Width::Dword, 9, 21, 8)?;
        a.cmp_imm64(9, 0)?;
        a.b_cond(Condition::Eq, fields_done)?;
        a.load(Width::Dword, 11, 21, 0)?;
        self.base_value(a, 9, 10, base_ready)?;
        a.bind(base_ready)?;
        a.load(Width::Dword, 12, 21, 16)?;
        a.add_reg64(10, 10, 12)?;
        // X12: the integer's device address.
        a.load(Width::Dword, 12, 21, 24)?;
        self.base_value(a, 12, 12, integer_ready)?;
        a.bind(integer_ready)?;
        a.load(Width::Dword, 14, 21, 32)?;
        a.add_reg64(12, 12, 14)?;
        a.load(Width::Dword, 13, 21, 40)?;
        a.cmp_reg64(12, 15)?;
        a.b_cond(Condition::Ne, fresh)?;
        a.cmp_reg64(13, 16)?;
        a.b_cond(Condition::Ne, fresh)?;
        a.mov_reg64(12, 17)?;
        a.b(held)?;
        a.bind(fresh)?;
        a.mov_reg64(15, 12)?;
        a.mov_reg64(16, 13)?;
        a.cmp_imm64(13, 8)?;
        a.b_cond(Condition::Eq, wide)?;
        a.emit_word(0xb980_018c); // ldrsw x12, [x12]
        a.b(read)?;
        a.bind(wide)?;
        a.load(Width::Dword, 12, 12, 0)?;
        a.bind(read)?;
        a.mov_reg64(17, 12)?;
        a.bind(held)?;
        a.load(Width::Dword, 14, 21, 48)?;
        a.mul_reg64(12, 12, 14)?;
        a.add_reg64(10, 10, 12)?;
        if let Some(trapped) = trapped {
            let fits = a.label();
            a.cmp_imm64(9, GROUP_ZERO as u16)?;
            a.b_cond(Condition::Ne, fits)?;
            a.emit_word(0x9340_7d4e); // sxtw x14, w10
            a.cmp_reg64(14, 10)?;
            a.b_cond(Condition::Ne, trapped)?;
            a.bind(fits)?;
        }
        a.add_reg64(11, 11, 29)?;
        let kept = a.label();
        if steady {
            a.load(Width::Dword, 14, 11, 0)?;
            a.cmp_reg64(14, 10)?;
            a.b_cond(Condition::Eq, kept)?;
        }
        // A segment load replaces the window's bytes beneath the PE caches:
        // the field's line leaves them before the store merges the field
        // into the loaded bytes.
        a.dc_civac(11)?;
        a.store(Width::Dword, 10, 11, 0)?;
        a.dc_cvac(11)?;
        a.bind(kept)?;
        a.add_imm64(21, 21, 56)?;
        a.b(field)?;
        a.bind(fields_done)?;
        Ok(())
    }

    /// X12 = the integer at device address X12 of the width word X13 (a
    /// guard record's bytes, bit 8 set for a sign-extended one of 1 or 2
    /// bytes): 8 bytes as they stand, 4 bytes sign-extended, 1 and 2 bytes
    /// zero- or sign-extended.
    fn read_integer(
        a: &mut crate::compiler::isa::RngdAssembler,
    ) -> Result<(), String> {
        use crate::compiler::isa::{Condition, Width};
        let (wide, word, half, byte, signed_half, read) = (
            a.label(),
            a.label(),
            a.label(),
            a.label(),
            a.label(),
            a.label(),
        );
        for (width, label) in [
            (8, wide),
            (4, word),
            (2, half),
            (1, byte),
            (0x102, signed_half),
        ] {
            a.cmp_imm64(13, width)?;
            a.b_cond(Condition::Eq, label)?;
        }
        a.emit_word(0x3980_018c); // ldrsb x12, [x12]
        a.b(read)?;
        a.bind(signed_half)?;
        a.emit_word(0x7980_018c); // ldrsh x12, [x12]
        a.b(read)?;
        a.bind(byte)?;
        a.emit_word(0x3940_018c); // ldrb w12, [x12]
        a.b(read)?;
        a.bind(half)?;
        a.emit_word(0x7940_018c); // ldrh w12, [x12]
        a.b(read)?;
        a.bind(word)?;
        a.emit_word(0xb980_018c); // ldrsw x12, [x12]
        a.b(read)?;
        a.bind(wide)?;
        a.load(Width::Dword, 12, 12, 0)?;
        a.bind(read)?;
        Ok(())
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
            GROUP_FAR,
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
                GROUP_FAR => a.mov_reg64(out, 27)?,
                _ => a.add_reg64(out, 26, 27)?,
            }
            a.b(ready)?;
        }
        Ok(())
    }
}

/// One operator row kind of a closure and the record its rows carry.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Entry {
    pub(crate) row: Opcode,
    pub(crate) record: u32,
}

/// The operator rows of `records` by kind: every row kind and record pair
/// the rows of those records carry, read from the rows themselves.
pub(crate) fn entries(
    image: &Image,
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
#[cfg(all(feature = "linux", target_os = "linux"))]
pub(crate) fn kinds(entries: &[Entry]) -> Vec<Opcode> {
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
pub(crate) enum Format {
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
    /// [`crate::compiler::native_stream`]: one elementwise stream over dense arrays
    /// on the vector units of the fused PEs.
    Stream(Stream),
}

impl Routine {
    /// The program's name in a stage record.
    pub(crate) fn name(self) -> String {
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
            Self::Stream(stream) => format!("stream-{stream:?}").to_lowercase(),
        }
    }
}

/// What the observed calls of a closure fix for its programs.
#[derive(Clone, Debug)]
pub(crate) struct Forms {
    /// Reduction lengths K of the `Gemm` calls: each compiles its own
    /// stationary, K-group or streamed block.
    pub(crate) gemm_widths: BTreeSet<u64>,
    /// The programs the observed descriptors take.
    pub(crate) programs: BTreeSet<Routine>,
    /// Bytes the observed rows stage at most.
    pub(crate) staging_bytes: u64,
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
pub(crate) fn form_label(words: &[u64]) -> Option<String> {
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
    pub(crate) fn of(calls: &[Vec<u64>]) -> Self {
        let mut forms = Self {
            gemm_widths: BTreeSet::new(),
            programs: BTreeSet::new(),
            staging_bytes: 0,
        };
        for words in calls {
            forms.observe(words);
        }
        forms
    }

    /// Adds the programs one descriptor's rules take.
    pub(crate) fn observe(&mut self, words: &[u64]) {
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
            // card (`benchmarks/rngd-rows-*`), so their rows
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
pub(crate) fn trap() -> Vec<u8> {
    [0xd280_0000 | (TRAPPED as u32) << 5, 0xd65f_03c0_u32]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect()
}
