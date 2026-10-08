//! Data movement rows as tensor DMA command schedules.
//!
//! A row that moves elements and computes none compiles here into tensor DMA
//! commands of its stage ([`PROGRAMS`], over [`super::rows::Unit`]): 256-byte
//! descriptors in PE-local blocks whose address fields the stage entry
//! resolves, and per phase `DMA_W` commands (operand slot p: fused PE p's
//! engine, one tag per step) followed by a `WAIT` on every tag. Extents,
//! strides and fragments resolve at compile time from the row's form; the
//! index values a take reads at run time reach its descriptors by transfers
//! of their own.
//!
//! | Row | Schedule |
//! |---|---|
//! | `Convert`, one encoding | one walk over Y with X's strides: copies, slices, concatenation parts, permutes, broadcasts (stride 0), reversed axes (inline deltas), element transposes (element fragments) |
//! | `Fill`, constant | the element's pattern, a stage constant, read by every fragment |
//! | `Fill`, sequence | the reference's answer as a stage constant, copied over Y |
//! | `Gather` take (fault policy), `Scatter` take (assign) | the index bytes staged, shifted into delta tails, scaled through the scale table, then one indirect transfer per 32 indices and outer point |
//!
//! # Index deltas
//!
//! An indirect descriptor's tail holds 32 byte deltas inline: element `i` of
//! the selected axis reaches `base + i·stride + tail[i]` (TUC_DMA.md). A
//! take's index `v` becomes the delta `v·R` (`R` the take axis's byte stride)
//! by transfers alone:
//!
//! 1. stage: the index tensor into a PE-local block;
//! 2. shift: three bytes per index into bytes 1..3 of a lookup descriptor's
//!    tail entry, whose byte 0 holds 0 from load: the delta `v·256` (indices
//!    below 2^23);
//! 3. scale: each lookup descriptor reads `v·R` from the scale table, a stage
//!    constant whose row `v` (256 bytes apart) holds it, into the tails of the
//!    take's descriptors;
//! 4. take: those descriptors move the rows.
//!
//! [`Delta::Held`] takes deltas a runtime word or another unit already holds
//! and runs the copy into the tails and the take alone; [`Delta::Entry`]
//! takes one index the call's memory holds at entry (a KV-cache position),
//! which the stage entry scales into the table address, and the take is
//! direct transfers alone.
//!
//! # Walks and engines
//!
//! Each loop axis carries one extent and a byte stride per side; axis 0 of
//! a descriptor is the fragment, the bytes both sides hold contiguous. The
//! walk merges axes that continue densely on both sides, so a dense copy is
//! one run of 8 KiB fragments (108 GB/s on one engine, 364 GB/s on four) and
//! a permute keeps its innermost common run as the fragment. Transfers of
//! 16 KiB and more split over the fused engines along their longest axis.
//! Fragments below 32 bytes write exactly their bytes at 50-310 ns each, so
//! an element transpose costs one such fragment per element ([`Plan::seconds`]
//! weighs it). Rules read encodings, ranks, extents and strides alone.

use polyasm_format::{
    executable::Opcode,
    operator::{self, Encoding, Role},
};

use super::rows::{self, BlockId, Cell, EMPTY_DMA, Form, View};
use crate::compiler::isa::TucCommand;
pub use crate::consts::compiler::lower::rngd::dma::{
    DESCRIPTOR_BYTES, ELEMENT_FRAGMENTS, ELEMENT_PROGRAMS, ENGINES,
    GROUP_STEPS, MAX_FRAGMENT, PROGRAMS, TAIL,
};
use crate::consts::compiler::lower::rngd::dma::{
    ENGINE_BYTES, ENGINE_SECONDS, LIMIT, LOOP_AXES, MAX_INDEX, MAX_INDICES,
    MAX_OUTER, MAX_TRANSFERS, PATTERN_BYTES, SCALE_PITCH,
};

/// What a schedule writes into its stage: the slice of [`rows::Unit`] the
/// programs use (the probe of `benchmarks/rngd-dma-forms-*` lays the same
/// calls out on its own).
pub trait Sink {
    /// Fused PEs of the stage, 1..=4.
    fn pes(&self) -> u8;
    /// Linear-memory bytes the load writes.
    fn constant(&mut self, bytes: &[u8]) -> rows::Address;
    /// PE-local bytes with u64 fields the stage entry resolves; the
    /// commands write the rest of the block.
    fn patched(
        &mut self,
        bytes: &[u8],
        alignment: u64,
        fields: &[(u32, rows::Address)],
    ) -> BlockId;
    /// PE-local bytes the commands write.
    fn local(&mut self, bytes: &[u8], alignment: u64) -> BlockId;
    fn command(
        &mut self,
        command: TucCommand,
        cells: &[Cell],
    ) -> Result<(), String>;
}

impl Sink for rows::Unit {
    fn pes(&self) -> u8 {
        rows::Unit::pes(self)
    }

    fn constant(&mut self, bytes: &[u8]) -> rows::Address {
        rows::Unit::constant(self, bytes)
    }

    fn patched(
        &mut self,
        bytes: &[u8],
        alignment: u64,
        fields: &[(u32, rows::Address)],
    ) -> BlockId {
        rows::Unit::patched(self, bytes, alignment, fields)
    }

    fn local(&mut self, bytes: &[u8], alignment: u64) -> BlockId {
        rows::Unit::local(self, bytes, alignment)
    }

    fn command(
        &mut self,
        command: TucCommand,
        cells: &[Cell],
    ) -> Result<(), String> {
        rows::Unit::command(self, command, cells)
    }
}

pub(crate) fn program(form: &Form, unit: &mut rows::Unit) -> Result<bool, String> {
    let Some(plan) = plan(form, unit.pes(), Delta::Indices) else {
        return Ok(false);
    };
    let narrow: u64 = plan
        .transfers
        .iter()
        .filter(|transfer| transfer.fragment < 32)
        .map(Transfer::fragments)
        .sum();
    if form.row == Opcode::Convert && narrow > ELEMENT_FRAGMENTS {
        return Ok(false);
    }
    plan.emit(unit)?;
    Ok(true)
}

pub(crate) fn elements(form: &Form, unit: &mut rows::Unit) -> Result<bool, String> {
    if form.row != Opcode::Convert {
        return Ok(false);
    }
    let Some(plan) = plan(form, unit.pes(), Delta::Indices) else {
        return Ok(false);
    };
    plan.emit(unit)?;
    Ok(true)
}

/// Where a take's byte deltas come from.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Delta {
    /// Scaled from the index operand by transfers.
    Indices,
    /// One dense i32 `v·R` per index at this address (a runtime word the
    /// host writes per call, or another unit's answer).
    Held(rows::Address),
    /// The one index sits in the call's memory at entry, at an invocation
    /// word: the stage entry reads it and scales it into the take's table
    /// address ([`rows::Index`]), and the take is direct transfers alone.
    Entry,
}

/// Compiles `form` into `sink`: `Ok(false)` when the form lies outside these
/// rules.
pub fn emit<S: Sink>(
    form: &Form,
    sink: &mut S,
    delta: Delta,
) -> Result<bool, String> {
    let Some(plan) = plan(form, sink.pes(), delta) else {
        return Ok(false);
    };
    plan.emit(sink)?;
    Ok(true)
}

/// What a descriptor address field counts from.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Base {
    /// A stage address: an operand, linear memory, an invocation word.
    Row(rows::Address),
    /// One constant of the plan, by ordinal.
    Constant(usize),
    /// One PE-local block of the plan, by ordinal: the lead PE's own engine
    /// reaches it locally, the other engines through the lead window.
    Local(usize),
    /// The descriptor block of one group of the plan, by ordinal.
    Group(usize),
}

/// One address a descriptor field holds: a base and a byte offset.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Place {
    pub base: Base,
    pub offset: i64,
}

impl Place {
    pub const fn row(at: rows::Address) -> Self {
        Self {
            base: Base::Row(at),
            offset: 0,
        }
    }

    pub const fn at(self, bytes: i64) -> Self {
        Self {
            base: self.base,
            offset: self.offset + bytes,
        }
    }
}

/// The indirect side of a transfer and its selected descriptor axis.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Indirect {
    Direct,
    /// Source addresses of the selected axis take the tail's deltas.
    Source {
        axis: u8,
    },
    /// Destination addresses of the selected axis take the tail's deltas.
    Destination {
        axis: u8,
    },
}

/// One loop axis: its limit and the byte stride on each side.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Axis {
    pub limit: u16,
    pub source: u32,
    pub destination: u32,
}

/// One tensor DMA descriptor of a plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transfer {
    pub indirect: Indirect,
    pub source: Place,
    pub destination: Place,
    /// Axis 0: the bytes each side holds contiguous.
    pub fragment: u32,
    /// Loop axes 1.., innermost first.
    pub axes: Vec<Axis>,
    /// Inline deltas of an indirect transfer at load (at most 32); the
    /// transfers before it may rewrite them.
    pub deltas: Vec<i32>,
    /// The fused PE whose engine runs the transfer: its `DMA_W` slot.
    pub engine: u8,
    /// The descriptor group holding it, and its place there; else a block
    /// of its own.
    pub home: Option<(usize, usize)>,
}

impl Transfer {
    fn direct(
        source: Place,
        destination: Place,
        fragment: u64,
        axes: Vec<Axis>,
    ) -> Self {
        Self {
            indirect: Indirect::Direct,
            source,
            destination,
            fragment: fragment as u32,
            axes,
            deltas: Vec::new(),
            engine: 0,
            home: None,
        }
    }

    /// Fragments the transfer moves.
    pub fn fragments(&self) -> u64 {
        self.axes.iter().map(|axis| u64::from(axis.limit)).product()
    }

    /// Bytes the transfer moves.
    pub fn bytes(&self) -> u64 {
        self.fragments() * u64::from(self.fragment)
    }

    /// The engine time of the transfer's fragments, from the costs measured
    /// on the card: 102 GB/s for fragments of 1 KiB and more, 5.5 ns per
    /// fragment from 32 bytes, and per fragment below 32 bytes 30 ns into a
    /// PE-local block, 170 ns into HBM.
    pub fn seconds(&self) -> f64 {
        let fragment = u64::from(self.fragment);
        let each = if fragment >= 1024 {
            fragment as f64 / 102.0e9
        } else if fragment >= 32 {
            (fragment as f64 / 102.0e9).max(5.5e-9)
        } else if matches!(
            self.destination.base,
            Base::Local(_) | Base::Group(_)
        ) {
            30.0e-9
        } else {
            170.0e-9
        };
        each * self.fragments() as f64
    }

    /// The descriptor's bytes; its address fields stay 0 for the entry.
    fn image(&self) -> Result<[u8; DESCRIPTOR_BYTES], String> {
        if self.axes.len() > LOOP_AXES {
            return Err(format!(
                "{} loop axes exceed {LOOP_AXES}",
                self.axes.len()
            ));
        }
        if self.deltas.len() as u64 > TAIL {
            return Err(format!("{} inline deltas", self.deltas.len()));
        }
        let mut bytes = [0_u8; DESCRIPTOR_BYTES];
        let (mode, select) = match self.indirect {
            Indirect::Direct => (0_u64, 0_u16),
            Indirect::Source { axis } => (1, u16::from(axis)),
            Indirect::Destination { axis } => (2, u16::from(axis)),
        };
        bytes[0..8].copy_from_slice(&mode.to_le_bytes());
        if mode != 0 {
            bytes[8..10].copy_from_slice(&select.to_le_bytes());
            bytes[12..16].copy_from_slice(&1_u32.to_le_bytes());
        }
        let mut limits = [1_u16; 8];
        let (mut source, mut destination) = ([0_u32; 8], [0_u32; 8]);
        source[0] = self.fragment;
        destination[0] = self.fragment;
        for (k, axis) in self.axes.iter().enumerate() {
            limits[k + 1] = axis.limit;
            source[k + 1] = axis.source;
            destination[k + 1] = axis.destination;
        }
        for axis in 0..8 {
            bytes[32 + 2 * axis..34 + 2 * axis]
                .copy_from_slice(&limits[axis].to_le_bytes());
            bytes[48 + 4 * axis..52 + 4 * axis]
                .copy_from_slice(&source[axis].to_le_bytes());
            bytes[80 + 2 * axis..82 + 2 * axis]
                .copy_from_slice(&limits[axis].to_le_bytes());
            bytes[96 + 4 * axis..100 + 4 * axis]
                .copy_from_slice(&destination[axis].to_le_bytes());
        }
        for (k, delta) in self.deltas.iter().enumerate() {
            bytes[128 + 4 * k..132 + 4 * k]
                .copy_from_slice(&delta.to_le_bytes());
        }
        Ok(bytes)
    }

    /// The transfer as up to `parts` transfers over parts of its longest
    /// loop axis (inline deltas of a selected axis follow their points), or
    /// over whole 32-byte units of its fragment when it holds one fragment.
    fn split(&self, parts: u64) -> Vec<Transfer> {
        let selected = match self.indirect {
            Indirect::Direct => None,
            Indirect::Source { axis } | Indirect::Destination { axis } => {
                Some(usize::from(axis) - 1)
            }
        };
        let longest = (0..self.axes.len()).max_by_key(|&k| self.axes[k].limit);
        let Some(at) = longest.filter(|&k| self.axes[k].limit >= 2) else {
            let fragment = u64::from(self.fragment);
            let unit = (fragment / parts).next_multiple_of(32);
            if !self.axes.is_empty()
                || self.indirect != Indirect::Direct
                || fragment < 64
                || unit >= fragment
            {
                return vec![self.clone()];
            }
            return (0..fragment)
                .step_by(unit as usize)
                .map(|start| {
                    let mut piece = self.clone();
                    piece.fragment = (fragment - start).min(unit) as u32;
                    piece.source = self.source.at(start as i64);
                    piece.destination = self.destination.at(start as i64);
                    piece
                })
                .collect();
        };
        let axis = self.axes[at];
        let limit = u64::from(axis.limit);
        let parts = parts.min(limit);
        let mut pieces = Vec::new();
        let mut start = 0_u64;
        for part in 0..parts {
            let size = (limit - start).div_ceil(parts - part);
            let mut piece = self.clone();
            piece.axes[at].limit = size as u16;
            piece.source =
                self.source.at((start * u64::from(axis.source)) as i64);
            piece.destination = self
                .destination
                .at((start * u64::from(axis.destination)) as i64);
            if selected == Some(at) {
                piece.deltas = self.deltas
                    [start as usize..(start + size) as usize]
                    .to_vec();
            }
            pieces.push(piece);
            start += size;
        }
        pieces
    }
}

/// One row's schedule: phases in order (the transfers of one phase run at
/// once, the phase's WAITs retire them all before the next), its constants,
/// its PE-local blocks (bytes), and its descriptor groups (transfers whose
/// descriptors sit contiguous in one block, so a transfer writes their
/// tails at one stride).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub transfers: Vec<Transfer>,
    pub phases: Vec<Vec<usize>>,
    pub constants: Vec<Vec<u8>>,
    pub locals: Vec<u64>,
    pub groups: Vec<Vec<usize>>,
}

impl Plan {
    /// Appends one phase of transfers; answers their ordinals.
    fn phase(&mut self, transfers: Vec<Transfer>) -> Vec<usize> {
        if transfers.is_empty() {
            return Vec::new();
        }
        let first = self.transfers.len();
        let ordinals: Vec<usize> = (first..first + transfers.len()).collect();
        self.phases.push(ordinals.clone());
        self.transfers.extend(transfers);
        ordinals
    }

    fn constant(&mut self, bytes: Vec<u8>) -> Place {
        self.constants.push(bytes);
        Place {
            base: Base::Constant(self.constants.len() - 1),
            offset: 0,
        }
    }

    fn local(&mut self, bytes: u64) -> Place {
        self.locals.push(bytes);
        Place {
            base: Base::Local(self.locals.len() - 1),
            offset: 0,
        }
    }

    /// A descriptor group for `count` transfers to come, in order.
    fn group(&mut self, count: usize) -> usize {
        self.groups.push(Vec::with_capacity(count));
        self.groups.len() - 1
    }

    /// Fragments every transfer moves.
    pub fn fragments(&self) -> u64 {
        self.transfers.iter().map(Transfer::fragments).sum()
    }

    /// Bytes every transfer moves.
    pub fn bytes(&self) -> u64 {
        self.transfers.iter().map(Transfer::bytes).sum()
    }

    /// The plan's time, estimated from the costs measured on the card
    /// (`benchmarks/rngd-dma-forms-*`): about 1 us per phase (publish,
    /// transfer start, WAIT, poll) and per phase the busiest engine's
    /// fragments ([`Transfer::seconds`]). A caller weighs element walks
    /// (transposes) against other units by it.
    pub fn seconds(&self) -> f64 {
        self.phases
            .iter()
            .map(|phase| {
                let mut busy = [0.0_f64; 4];
                for &index in phase {
                    let transfer = &self.transfers[index];
                    busy[usize::from(transfer.engine.min(3))] +=
                        transfer.seconds();
                }
                1.0e-6 + busy.iter().copied().fold(0.0, f64::max)
            })
            .sum()
    }

    /// Writes the plan into `sink`: constants, PE-local blocks, descriptor
    /// groups in order (a group's fields name only earlier groups), the
    /// descriptors of their own, then per phase steps of one `DMA_W` (slot
    /// p: engine p's next transfer, tag the step's place in its group) and
    /// a `WAIT` per tag after each group of [`GROUP_STEPS`] steps.
    pub fn emit<S: Sink>(&self, sink: &mut S) -> Result<(), String> {
        let constants: Vec<rows::Address> = self
            .constants
            .iter()
            .map(|bytes| sink.constant(bytes))
            .collect();
        let locals: Vec<BlockId> = self
            .locals
            .iter()
            .map(|&bytes| {
                sink.local(&vec![0_u8; bytes.next_multiple_of(8) as usize], 256)
            })
            .collect();
        let mut groups: Vec<BlockId> = Vec::new();
        let resolve = |place: Place,
                       engine: u8,
                       groups: &[BlockId]|
         -> Result<rows::Address, String> {
            let block = |id: BlockId| {
                if engine == 0 {
                    rows::Address::block(id)
                } else {
                    rows::Address::global(id)
                }
            };
            Ok(match place.base {
                Base::Row(at) => at,
                Base::Constant(k) => constants[k],
                Base::Local(k) => block(locals[k]),
                Base::Group(g) => {
                    block(*groups.get(g).ok_or("a group names a later group")?)
                }
            }
            .offset(place.offset))
        };
        for members in &self.groups {
            let mut bytes =
                Vec::with_capacity(members.len() * DESCRIPTOR_BYTES);
            let mut fields = Vec::new();
            for (k, &index) in members.iter().enumerate() {
                let transfer = &self.transfers[index];
                bytes.extend_from_slice(&transfer.image()?);
                let at = (k * DESCRIPTOR_BYTES) as u32;
                fields.push((
                    at + 0x10,
                    resolve(transfer.source, transfer.engine, &groups)?,
                ));
                fields.push((
                    at + 0x18,
                    resolve(transfer.destination, transfer.engine, &groups)?,
                ));
            }
            groups.push(sink.patched(&bytes, 256, &fields));
        }
        let mut descriptors: Vec<Option<(BlockId, i64)>> =
            vec![None; self.transfers.len()];
        for (index, transfer) in self.transfers.iter().enumerate() {
            descriptors[index] = Some(match transfer.home {
                Some((group, k)) => {
                    (groups[group], (k * DESCRIPTOR_BYTES) as i64)
                }
                None => (
                    sink.patched(
                        &transfer.image()?,
                        256,
                        &[
                            (
                                0x10,
                                resolve(
                                    transfer.source,
                                    transfer.engine,
                                    &groups,
                                )?,
                            ),
                            (
                                0x18,
                                resolve(
                                    transfer.destination,
                                    transfer.engine,
                                    &groups,
                                )?,
                            ),
                        ],
                    ),
                    0,
                ),
            });
        }
        for phase in &self.phases {
            let mut queues: [Vec<usize>; 4] = Default::default();
            for &index in phase {
                let engine = usize::from(self.transfers[index].engine);
                if engine >= usize::from(ENGINES) {
                    return Err(format!(
                        "engine {engine} past the DMA_W slots"
                    ));
                }
                queues[engine].push(index);
            }
            let steps = queues.iter().map(Vec::len).max().unwrap_or(0);
            for first in (0..steps).step_by(GROUP_STEPS) {
                let group = (steps - first).min(GROUP_STEPS);
                for tag in 0..group {
                    let mut cells = [Cell::immediate(EMPTY_DMA); 4];
                    for (slot, queue) in queues.iter().enumerate() {
                        let Some(&index) = queue.get(first + tag) else {
                            continue;
                        };
                        let (block, offset) =
                            descriptors[index].ok_or("descriptor")?;
                        cells[slot] = Cell::at(
                            rows::Address::descriptor(block, slot)
                                .offset(offset),
                            (tag as u64) << 40,
                        );
                    }
                    sink.command(TucCommand::dma_w([0, 1, 2, 3])?, &cells)?;
                }
                for tag in 0..group {
                    sink.command(TucCommand::wait(false, 1, tag as u16), &[])?;
                }
            }
        }
        Ok(())
    }
}

/// The byte width of one element of a byte-aligned encoding.
fn element(encoding: Encoding) -> Option<u64> {
    match encoding.block() {
        (1, bytes) => Some(bytes),
        _ => None,
    }
}

/// One walk axis: extent and signed byte strides on each side.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Walk {
    extent: u64,
    source: i64,
    destination: i64,
}

/// A walk laid out for descriptors: start offsets, the fragment, the loop
/// axes innermost first, and the axes each transfer of its own takes.
struct Laid {
    source: i64,
    destination: i64,
    fragment: u64,
    loops: Vec<(u64, i64, i64)>,
    split: Vec<(u64, i64, i64)>,
}

/// Lays out one element walk, `axes` outermost first and `width` the
/// element bytes, fragments of at most `widest` bytes, `loops_past` loop
/// axes kept free past the walk's own. Axes of extent one leave; an axis
/// both sides walk backwards turns forward from its last element; an axis
/// whose destination stride is 0 leaves when its source stride is 0 too
/// (identical writes); an axis the two sides walk in opposite directions
/// splits into transfers. Axes that continue densely on both sides merge,
/// and the innermost common run is the fragment: whole when it fits, else
/// its widest divisor of at least 256 bytes, else a body of whole widest
/// fragments and a tail of its own. Empty for a walk of zero elements.
fn lay(
    walk_axes: &[Walk],
    width: u64,
    widest: u64,
    loops_past: usize,
) -> Option<Vec<Laid>> {
    let (mut source, mut destination) = (0_i64, 0_i64);
    let mut kept: Vec<Walk> = Vec::new();
    let mut split: Vec<(u64, i64, i64)> = Vec::new();
    for &axis in walk_axes {
        if axis.extent == 0 {
            return Some(Vec::new());
        }
        if axis.extent == 1 {
            continue;
        }
        let reach = |stride: i64| stride * (axis.extent as i64 - 1);
        if axis.destination == 0 {
            if axis.source == 0 {
                continue;
            }
            return None;
        }
        if axis.destination < 0 && axis.source <= 0 {
            source += reach(axis.source);
            destination += reach(axis.destination);
            kept.push(Walk {
                extent: axis.extent,
                source: -axis.source,
                destination: -axis.destination,
            });
        } else if axis.destination < 0 || axis.source < 0 {
            split.push((axis.extent, axis.source, axis.destination));
        } else {
            kept.push(axis);
        }
    }
    // Innermost: the smallest destination stride; then merge dense neighbours.
    kept.sort_by_key(|axis| std::cmp::Reverse(axis.destination));
    let mut merged: Vec<Walk> = Vec::new();
    for axis in kept {
        if let Some(outer) = merged.last_mut() {
            if outer.source == axis.source * axis.extent as i64
                && outer.destination == axis.destination * axis.extent as i64
            {
                *outer = Walk {
                    extent: outer.extent * axis.extent,
                    source: axis.source,
                    destination: axis.destination,
                };
                continue;
            }
        }
        merged.push(axis);
    }
    let (run, outer) = match merged.last() {
        Some(inner)
            if inner.source == width as i64
                && inner.destination == width as i64 =>
        {
            (inner.extent * width, merged[..merged.len() - 1].to_vec())
        }
        _ => (width, merged.clone()),
    };
    // The run's parts: (start, fragment, fragments).
    let parts: Vec<(u64, u64, u64)> = if run <= widest {
        vec![(0, run, 1)]
    } else {
        match (1..=widest / width)
            .rev()
            .map(|k| k * width)
            .find(|f| run % f == 0 && *f >= 256.min(widest))
        {
            Some(fragment) => vec![(0, fragment, run / fragment)],
            None => {
                let body = run / widest;
                vec![(0, widest, body), (body * widest, run - body * widest, 1)]
            }
        }
    };
    let mut laid = Vec::new();
    for (start, fragment, fragments) in parts {
        let mut loops: Vec<(u64, i64, i64)> = Vec::new();
        if fragments > 1 {
            loops.push((fragments, fragment as i64, fragment as i64));
        }
        for axis in outer.iter().rev() {
            loops.push((axis.extent, axis.source, axis.destination));
        }
        // Extents past the limit split into two axes where they factor.
        let mut fitted: Vec<(u64, i64, i64)> = Vec::new();
        for (extent, s, d) in loops {
            if extent <= LIMIT {
                fitted.push((extent, s, d));
                continue;
            }
            let inner = (2..=LIMIT)
                .rev()
                .find(|f| extent % f == 0 && extent / f <= LIMIT)?;
            fitted.push((inner, s, d));
            fitted.push((extent / inner, s * inner as i64, d * inner as i64));
        }
        let mut own = split.clone();
        while fitted.len() > LOOP_AXES - loops_past {
            own.push(fitted.pop().unwrap());
        }
        if fitted.iter().any(|&(_, s, d)| {
            s < 0 || d < 0 || s > u32::MAX as i64 || d > u32::MAX as i64
        }) {
            return None;
        }
        laid.push(Laid {
            source: source + start as i64,
            destination: destination + start as i64,
            fragment,
            loops: fitted,
            split: own,
        });
    }
    Some(laid)
}

/// Each point of `split` as its source and destination byte offsets.
fn points(split: &[(u64, i64, i64)], cap: u64) -> Option<Vec<(i64, i64)>> {
    let count: u64 = split.iter().map(|axis| axis.0).product();
    if count > cap {
        return None;
    }
    Some(
        (0..count)
            .map(|ordinal| {
                let (mut at, mut s, mut d) = (ordinal, 0_i64, 0_i64);
                for &(extent, source_stride, destination_stride) in
                    split.iter().rev()
                {
                    let index = (at % extent) as i64;
                    at /= extent;
                    s += index * source_stride;
                    d += index * destination_stride;
                }
                (s, d)
            })
            .collect(),
    )
}

fn axes(loops: &[(u64, i64, i64)]) -> Vec<Axis> {
    loops
        .iter()
        .map(|&(extent, s, d)| Axis {
            limit: extent as u16,
            source: s as u32,
            destination: d as u32,
        })
        .collect()
}

/// The direct transfers of one element walk from `source` to
/// `destination`, fragments of at most `widest` bytes.
fn walk_within(
    source: Place,
    destination: Place,
    walk_axes: &[Walk],
    width: u64,
    widest: u64,
) -> Option<Vec<Transfer>> {
    let mut transfers = Vec::new();
    for mut laid in lay(walk_axes, width, widest, 0)? {
        // One axis the sides walk in opposite directions becomes the
        // outermost axis with inline deltas on its backward side, counted
        // from that side's lowest point (the engine adds them unsigned):
        // whole up to 32 points, else its widest divisor up to 32, the
        // remaining factor split into transfers.
        let mut indirect = Indirect::Direct;
        let mut deltas = Vec::new();
        let mut loops = axes(&laid.loops);
        if loops.len() < LOOP_AXES {
            if let Some(at) =
                laid.split.iter().position(|&(_, s, d)| (s < 0) != (d < 0))
            {
                let (whole, s, d) = laid.split.remove(at);
                let extent = (1..=whole.min(TAIL))
                    .rev()
                    .find(|b| whole % b == 0)
                    .unwrap_or(1);
                if whole > extent {
                    laid.split.insert(
                        at,
                        (whole / extent, s * extent as i64, d * extent as i64),
                    );
                }
                let axis = loops.len() as u8 + 1;
                let last = extent as i64 - 1;
                if s < 0 {
                    indirect = Indirect::Source { axis };
                    deltas =
                        (0..=last).map(|i| ((last - i) * -s) as i32).collect();
                    laid.source += last * s;
                    loops.push(Axis {
                        limit: extent as u16,
                        source: 0,
                        destination: d as u32,
                    });
                } else {
                    indirect = Indirect::Destination { axis };
                    deltas =
                        (0..=last).map(|i| ((last - i) * -d) as i32).collect();
                    laid.destination += last * d;
                    loops.push(Axis {
                        limit: extent as u16,
                        source: s as u32,
                        destination: 0,
                    });
                }
            }
        }
        for (s, d) in points(&laid.split, MAX_TRANSFERS as u64)? {
            transfers.push(Transfer {
                indirect,
                source: source.at(laid.source + s),
                destination: destination.at(laid.destination + d),
                fragment: laid.fragment as u32,
                axes: loops.clone(),
                deltas: deltas.clone(),
                engine: 0,
                home: None,
            });
        }
    }
    (transfers.len() <= MAX_TRANSFERS).then_some(transfers)
}

/// The direct transfers of one element walk from `source` to `destination`.
fn walk(
    source: Place,
    destination: Place,
    walk_axes: &[Walk],
    width: u64,
) -> Option<Vec<Transfer>> {
    walk_within(source, destination, walk_axes, width, MAX_FRAGMENT)
}

/// A dense copy of `bytes` bytes.
fn copy(
    source: Place,
    destination: Place,
    bytes: u64,
) -> Option<Vec<Transfer>> {
    walk(
        source,
        destination,
        &[Walk {
            extent: bytes,
            source: 1,
            destination: 1,
        }],
        1,
    )
}

/// `transfers` over `engines` fused engines: each transfer of at least
/// [`ENGINE_BYTES`] or [`ENGINE_SECONDS`] outside a descriptor group
/// splits into one part per engine, and the parts go to the least busy
/// engine in turn.
fn spread(transfers: Vec<Transfer>, engines: u8) -> Vec<Transfer> {
    let engines = engines.clamp(1, ENGINES);
    let mut pieces = Vec::new();
    for transfer in transfers {
        let wide = transfer.bytes() >= ENGINE_BYTES
            || transfer.seconds() >= ENGINE_SECONDS;
        if engines > 1 && wide && transfer.home.is_none() {
            pieces.extend(transfer.split(u64::from(engines)));
        } else {
            pieces.push(transfer);
        }
    }
    let mut busy = vec![0.0_f64; usize::from(engines)];
    for piece in &mut pieces {
        let engine = (0..busy.len())
            .min_by(|&a, &b| busy[a].total_cmp(&busy[b]))
            .unwrap_or(0);
        piece.engine = engine as u8;
        busy[engine] += piece.seconds() + 1.0e-8;
    }
    pieces
}

/// Whether two views may share bytes: one base (the same linear memory or
/// invocation word) and spans that meet.
fn meet(x: &View, y: &View) -> bool {
    let (Some((xl, xb)), Some((yl, yb))) = (x.span(), y.span()) else {
        return true;
    };
    if x.at.base != y.at.base || x.at.index.is_some() || y.at.index.is_some() {
        return x.at.base == y.at.base;
    }
    let (xs, ys) = (x.at.addend + xl, y.at.addend + yl);
    xs < ys + yb as i64 && ys < xs + xb as i64
}

/// The walk of Y's axes with X's strides where X broadcasts onto Y (the
/// rule of `Convert`: X's axes align with Y's last axes, extent one pins).
fn broadcast_walk(x: &View, y: &View, width: u64) -> Option<Vec<Walk>> {
    if x.rank > y.rank {
        return None;
    }
    let lead = y.rank - x.rank;
    (0..y.rank)
        .map(|axis| {
            let source = if axis < lead {
                0
            } else {
                let at = axis - lead;
                match x.extents[at] {
                    1 => 0,
                    extent if extent == y.extents[axis] => x.strides[at],
                    _ => return None,
                }
            };
            Some(Walk {
                extent: y.extents[axis],
                source: source * width as i64,
                destination: y.strides[axis] * width as i64,
            })
        })
        .collect()
}

/// The plan of `Convert` within one encoding.
fn convert(form: &Form, engines: u8) -> Option<Plan> {
    let (x, y) = (form.operand(0)?, form.operand(1)?);
    if form.operand(2).is_some() || form.operand(3).is_some() {
        return None;
    }
    if x.encoding != y.encoding {
        return None;
    }
    let width = element(x.encoding)?;
    let walk_axes = broadcast_walk(x, y, width)?;
    if meet(x, y) {
        // One view onto itself moves nothing.
        return (x.at == y.at
            && x.rank == y.rank
            && x.extents == y.extents
            && x.strides == y.strides)
            .then(Plan::default);
    }
    let mut plan = Plan::default();
    plan.phase(spread(
        walk(Place::row(x.at), Place::row(y.at), &walk_axes, width)?,
        engines,
    ));
    Some(plan)
}

/// The reference's answer over a dense host copy of `count` elements of
/// Y's encoding: the bytes `Fill` writes in Y's walk order.
fn reference_fill(
    y: &View,
    attributes: [u64; 3],
    count: u64,
) -> Option<Vec<u8>> {
    use wasm_direct_core::math::kernel;
    let width = element(y.encoding)?;
    let mut bytes = vec![0_u8; usize::try_from(count * width).ok()?];
    let record = kernel::Operand::dense(
        0,
        y.encoding.code(),
        &[count],
        kernel::role::WRITE,
    );
    let head = operator::Head {
        tag: Opcode::Fill.tag(),
        operands: 1,
        attributes: 3,
    };
    let mut words = vec![head.word()];
    words.extend_from_slice(&record.words());
    words.extend_from_slice(&attributes);
    let mut bases = [core::ptr::null_mut::<u8>(); operator::OPERANDS];
    bases[0] = bytes.as_mut_ptr();
    // SAFETY: the base holds `count` elements of Y's encoding.
    let status = unsafe { kernel::execute(&words, &bases) };
    (status == 0).then_some(bytes)
}

/// The plan of `Fill`.
fn fill(form: &Form, engines: u8) -> Option<Plan> {
    let y = form.operand(0)?;
    if !matches!(y.role, Role::Write | Role::ReadWrite) {
        return None;
    }
    let width = element(y.encoding)?;
    let attributes = [form.attribute(0), form.attribute(1), form.attribute(2)];
    let count = y.elements();
    let mut plan = Plan::default();
    if count == 0 {
        return Some(plan);
    }
    let walk_axes: Vec<Walk> = (0..y.rank)
        .map(|axis| Walk {
            extent: y.extents[axis],
            source: y.strides[axis] * width as i64,
            destination: y.strides[axis] * width as i64,
        })
        .collect();
    match attributes[0] {
        0 => {
            // The pattern holds whole elements: Y's walk with fragments of
            // at most the pattern, every fragment read from its start.
            let pattern = plan.constant(reference_fill(
                y,
                attributes,
                PATTERN_BYTES / width,
            )?);
            let mut transfers = walk_within(
                pattern,
                Place::row(y.at),
                &walk_axes,
                width,
                PATTERN_BYTES,
            )?;
            for transfer in &mut transfers {
                transfer.source = pattern;
                for axis in &mut transfer.axes {
                    axis.source = 0;
                }
            }
            plan.phase(spread(transfers, engines));
        }
        1 => {
            // The constant holds Y's elements in walk order, dense.
            let values = plan.constant(reference_fill(y, attributes, count)?);
            let mut dense = vec![0_i64; y.rank];
            let mut step = width as i64;
            for axis in (0..y.rank).rev() {
                dense[axis] = step;
                step *= y.extents[axis] as i64;
            }
            let walk_axes: Vec<Walk> = (0..y.rank)
                .map(|axis| Walk {
                    extent: y.extents[axis],
                    source: dense[axis],
                    destination: y.strides[axis] * width as i64,
                })
                .collect();
            plan.phase(spread(
                walk(values, Place::row(y.at), &walk_axes, width)?,
                engines,
            ));
        }
        _ => return None,
    }
    Some(plan)
}

/// One take (`Gather` or `Scatter` along one axis) read for its plan.
struct Take {
    /// The index operand: address, element bytes, count.
    index: (rows::Address, u64, u64),
    /// The take axis's byte stride and extent in the table.
    stride: u64,
    extent: u64,
    /// The data side's byte stride along the flattened index axes.
    step: i64,
    /// Outer points (the table axes before the take axis), as table and
    /// data byte offsets.
    outer: Vec<(i64, i64)>,
    /// The fragment and the inner loops (the table axes after the take
    /// axis), table side first: `(extent, table, data)`.
    fragment: u64,
    inner: Vec<(u64, i64, i64)>,
    table: rows::Address,
    data: rows::Address,
}

/// Reads a take: the table (slot 0), the index operand (slot 1, I32 or
/// I64, dense) and the data operand (slot 2: Y of `Gather`, the source of
/// `Scatter`) of the table's encoding, shaped [before, index, after].
fn take_form(form: &Form) -> Option<Take> {
    let (table, index, data) =
        (form.operand(0)?, form.operand(1)?, form.operand(2)?);
    if form.attribute(2) != 0 || table.encoding != data.encoding {
        return None;
    }
    let width = element(table.encoding)?;
    let index_width = match index.encoding {
        Encoding::I32 => 4,
        Encoding::I64 => 8,
        _ => return None,
    };
    let axis = usize::try_from(form.attribute(0)).ok()?;
    if axis >= table.rank || data.rank != table.rank + index.rank - 1 {
        return None;
    }
    let count = index.dense()?;
    if count == 0 || count > MAX_INDICES {
        return None;
    }
    for k in 0..axis {
        if data.extents[k] != table.extents[k] {
            return None;
        }
    }
    for k in 0..index.rank {
        if data.extents[axis + k] != index.extents[k] {
            return None;
        }
    }
    for k in axis + 1..table.rank {
        if data.extents[k + index.rank - 1] != table.extents[k] {
            return None;
        }
    }
    // The data side's index axes flatten to one stride.
    let (mut flat, mut expected) = (None, None);
    for k in (axis..axis + index.rank).rev() {
        if data.extents[k] == 1 {
            continue;
        }
        match expected {
            None => flat = Some(data.strides[k]),
            Some(stride) if stride == data.strides[k] => {}
            Some(_) => return None,
        }
        expected = Some(data.strides[k] * data.extents[k] as i64);
    }
    let step = flat.unwrap_or(0) * width as i64;
    let stride = table.strides[axis].checked_mul(width as i64)?;
    if stride <= 0
        || step < 0
        || table.extents[axis] > MAX_INDEX
        || u64::try_from(stride)
            .ok()?
            .checked_mul(table.extents[axis])?
            > i32::MAX as u64
    {
        return None;
    }
    let before: Vec<(u64, i64, i64)> = (0..axis)
        .filter(|&k| table.extents[k] > 1)
        .map(|k| {
            (
                table.extents[k],
                table.strides[k] * width as i64,
                data.strides[k] * width as i64,
            )
        })
        .collect();
    if before.iter().any(|&(_, t, d)| t < 0 || d < 0) {
        return None;
    }
    let outer = points(&before, MAX_OUTER)?;
    let after: Vec<Walk> = (axis + 1..table.rank)
        .map(|k| Walk {
            extent: table.extents[k],
            source: table.strides[k] * width as i64,
            destination: data.strides[k + index.rank - 1] * width as i64,
        })
        .collect();
    let laid = lay(&after, width, MAX_FRAGMENT, 1)?;
    let [laid] = laid.as_slice() else { return None };
    if !laid.split.is_empty() || (laid.source, laid.destination) != (0, 0) {
        return None;
    }
    Some(Take {
        index: (index.at, index_width, count),
        stride: stride as u64,
        extent: table.extents[axis],
        step,
        outer,
        fragment: laid.fragment,
        inner: laid.loops.clone(),
        table: table.at,
        data: data.at,
    })
}

/// The plan of a take: per group of 32 indices and outer point, one
/// indirect transfer whose tail the earlier phases write, spread over the
/// engines in turn.
fn take(form: &Form, engines: u8, delta: Delta) -> Option<Plan> {
    let scatter = match form.row {
        Opcode::Gather if form.attribute(1) == 2 => false,
        Opcode::Scatter if form.attribute(1) == 0 => true,
        _ => return None,
    };
    let take = take_form(form)?;
    let (index, width, count) = take.index;
    if delta == Delta::Entry {
        let rows::Base::Word(word) = index.base else {
            return None;
        };
        if count != 1 || index.index.is_some() || take.table.index.is_some() {
            return None;
        }
        let scaled = rows::Index {
            word,
            offset: index.addend,
            bytes: width as u8,
            scale: take.stride as i64,
        };
        let mut moves = Vec::new();
        for &(table_offset, data_offset) in &take.outer {
            let table = rows::Address {
                index: Some(scaled),
                ..take.table.offset(table_offset)
            };
            let data = Place::row(take.data).at(data_offset);
            let loops = axes(&take.inner);
            moves.push(if scatter {
                let mut loops = loops;
                for axis in &mut loops {
                    std::mem::swap(&mut axis.source, &mut axis.destination);
                }
                Transfer::direct(data, Place::row(table), take.fragment, loops)
            } else {
                Transfer::direct(Place::row(table), data, take.fragment, loops)
            });
        }
        let mut plan = Plan::default();
        plan.phase(spread(moves, engines));
        return Some(plan);
    }
    let indices = count.div_ceil(TAIL) as usize;
    let outer = take.outer.len();
    let engines = engines.clamp(1, ENGINES);
    let mut plan = Plan::default();
    // The take's descriptors: index group g, outer point o at g·outer + o.
    let finals = plan.group(indices * outer);
    let selected = take.inner.len() as u8 + 1;
    let mut takes = Vec::new();
    for g in 0..indices {
        let n = (count - g as u64 * TAIL).min(TAIL);
        for (o, &(table_offset, data_offset)) in take.outer.iter().enumerate() {
            let table = Place::row(take.table).at(table_offset);
            let data = Place::row(take.data)
                .at(data_offset + (g as u64 * TAIL) as i64 * take.step);
            let mut loops = axes(&take.inner);
            let (indirect, source, destination) = if scatter {
                for axis in &mut loops {
                    std::mem::swap(&mut axis.source, &mut axis.destination);
                }
                loops.push(Axis {
                    limit: n as u16,
                    source: take.step as u32,
                    destination: 0,
                });
                (Indirect::Destination { axis: selected }, data, table)
            } else {
                loops.push(Axis {
                    limit: n as u16,
                    source: 0,
                    destination: take.step as u32,
                });
                (Indirect::Source { axis: selected }, table, data)
            };
            takes.push(Transfer {
                indirect,
                source,
                destination,
                fragment: take.fragment as u32,
                axes: loops,
                deltas: vec![0; n as usize],
                engine: ((g * outer + o) % usize::from(engines)) as u8,
                home: Some((finals, g * outer + o)),
            });
        }
    }
    let tails = |g: usize| Place {
        base: Base::Group(finals),
        offset: (g * outer * DESCRIPTOR_BYTES + 0x80) as i64,
    };
    match delta {
        Delta::Entry => return None,
        Delta::Held(deltas) => {
            // Each group's deltas into its outer points' tails.
            let mut moves = Vec::new();
            for g in 0..indices {
                let n = (count - g as u64 * TAIL).min(TAIL);
                moves.push(Transfer::direct(
                    Place::row(deltas).at((g as u64 * TAIL * 4) as i64),
                    tails(g),
                    4,
                    vec![
                        Axis {
                            limit: outer as u16,
                            source: 0,
                            destination: DESCRIPTOR_BYTES as u32,
                        },
                        Axis {
                            limit: n as u16,
                            source: 4,
                            destination: 4,
                        },
                    ],
                ));
            }
            plan.phase(spread(moves, engines));
        }
        Delta::Indices => {
            // The scale table: row v (SCALE_PITCH apart) holds v·R as i32.
            let mut table = vec![0_u8; (take.extent * SCALE_PITCH) as usize];
            for v in 0..take.extent {
                let at = (v * SCALE_PITCH) as usize;
                table[at..at + 4]
                    .copy_from_slice(&((v * take.stride) as i32).to_le_bytes());
            }
            let scale = plan.constant(table);
            let staged = plan.local(indices as u64 * TAIL * width);
            let lookups = plan.group(indices);
            plan.phase(spread(
                copy(Place::row(index), staged, count * width)?,
                engines,
            ));
            // [b0, b1, b2] of each index into bytes 1..3 of its lookup tail
            // entry.
            plan.phase(spread(
                vec![Transfer::direct(
                    staged,
                    Place {
                        base: Base::Group(lookups),
                        offset: 0x81,
                    },
                    3,
                    vec![
                        Axis {
                            limit: TAIL as u16,
                            source: width as u32,
                            destination: 4,
                        },
                        Axis {
                            limit: indices as u16,
                            source: (TAIL * width) as u32,
                            destination: DESCRIPTOR_BYTES as u32,
                        },
                    ],
                )],
                engines,
            ));
            let mut scaled = Vec::new();
            for g in 0..indices {
                let n = (count - g as u64 * TAIL).min(TAIL);
                scaled.push(Transfer {
                    indirect: Indirect::Source { axis: 2 },
                    source: scale,
                    destination: tails(g),
                    fragment: 4,
                    axes: vec![
                        Axis {
                            limit: outer as u16,
                            source: 0,
                            destination: DESCRIPTOR_BYTES as u32,
                        },
                        Axis {
                            limit: n as u16,
                            source: 0,
                            destination: 4,
                        },
                    ],
                    deltas: vec![0; n as usize],
                    engine: (g % usize::from(engines)) as u8,
                    home: Some((lookups, g)),
                });
            }
            let ordinals = plan.phase(scaled);
            plan.groups[lookups] = ordinals;
        }
    }
    let ordinals = plan.phase(takes);
    plan.groups[finals] = ordinals;
    // The groups' descriptors: the lookups' fields name the finals, so the
    // finals come first.
    Some(plan)
}

/// The plan of one row whose answer moves elements alone, over `engines`
/// fused engines, and nothing for every other row and every form outside
/// these rules.
pub fn plan(form: &Form, engines: u8, delta: Delta) -> Option<Plan> {
    match form.row {
        Opcode::Convert => convert(form, engines),
        Opcode::Fill => fill(form, engines),
        Opcode::Gather | Opcode::Scatter => take(form, engines, delta),
        _ => None,
    }
}

/// The form of one descriptor, each operand at its guest address in linear
/// memory, or at the address `places` names for its slot.
pub fn form(words: &[u64], places: &[Option<rows::Address>]) -> Option<Form> {
    let descriptor = operator::Descriptor::read(words)?;
    let row = Opcode::from_tag(descriptor.head.tag)?;
    let operands = descriptor
        .operands
        .iter()
        .enumerate()
        .take(usize::from(descriptor.head.operands))
        .map(|(slot, operand)| {
            operand.as_ref().map(|operand| {
                View::of(
                    operand,
                    places
                        .get(slot)
                        .copied()
                        .flatten()
                        .unwrap_or(rows::Address::linear(operand.address)),
                )
            })
        })
        .collect();
    let attributes = descriptor.attributes
        [..usize::from(descriptor.head.attributes)]
        .to_vec();
    Some(Form {
        row,
        operands,
        attributes,
    })
}
