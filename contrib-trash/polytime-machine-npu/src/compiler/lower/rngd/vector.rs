//! Elementwise operator rows on the vector units of the fused PEs.
//!
//! Every `MapUnary`, `MapBinary`, `MapTernary`, `Select`, `Gated` and
//! encoding-changing `Convert` row compiles into the stage engine's unit
//! commands ([`program`], chained by `rows::programs`):
//!
//! - the operands walk in the output's element order: axes of extent one drop,
//!   the axes sort by the output's strides, adjacent axes every operand
//!   continues densely merge, and an axis every operand walks backwards flips;
//! - the walk splits into equal per-slice blocks over the slices of the fused
//!   PEs; one DMA_W tensor descriptor per operand and PE moves the operand
//!   between HBM and the slices' SRAM (a stride of zero replicates a broadcast
//!   operand, strided operands take their own axes), and one moves the result
//!   back; narrow four-byte fragments load even and odd elements into words of
//!   their own and one OR pass merges them; a BF16 operand whose elements lie
//!   two apart in linear memory loads the 32-bit words that hold them whole
//!   into FP32 lanes, and one Logic pass keeps each element's half (a left
//!   shift by 16, or the mask `0xffff0000`) as its exact FP32 value; an operand
//!   constant over a block (one flit of copies the Main fetch repeats), other
//!   narrow fragments and sources off whole words gather into the row's HBM
//!   scratch first, a slice's chunk at a time;
//! - Main images (LOADSFR from the stage text's blocks) run the operation on
//!   the vector arithmetic unit by TUC EXEC: one Main per pass over the slices'
//!   runs, fusing the chain of unit operations the route carries, with a second
//!   operand from the register file (alternating runs of two operands, or the
//!   ring of the stream's own flits), from a scalar word, or chosen per lane by
//!   the Branch compare's tag;
//! - an operand of one element enters a scalar word: a constant attribute in
//!   the image, a run-time value by a DMA from the operand into the Main
//!   block's scalar word before its LOADSFR.
//!
//! Loop bounds, slice counts, flit counts and strides resolve at compile
//! time in the descriptors and Main images; the operand addresses resolve at
//! the stage's entry into the descriptors' base fields.

use polyasm_format::{
    executable::Opcode,
    operator::{self, Encoding, Role},
};

use super::rows::{
    Address, Base, BlockId, Cell, Dma, Form, Unit as Schedule, View,
};
use crate::compiler::{
    device::sram_page_table,
    isa::{DirectDmaDescriptor, TucCommand},
    native_stream::{
        Lane, LaneMain, Operand, Unit, UnitOp, choose_mode, compare_word,
        lane_main, ring_mode, runs_mode, scalar_mode, when_mode,
    },
};
pub(crate) use crate::consts::compiler::lower::rngd::vector::PROGRAMS;
use crate::consts::compiler::lower::rngd::vector::{
    BLOCK_MAX, BOTH_HALVES, BRANCH_SFR, CHUNK, EMPTY_SLOT, EXEC_VECTOR, FLIT,
    FRAGMENT_MAX, JOINED_ELEMENTS, LOAD_MAIN, LOAD_PAGES, MAX_PES, NONE,
    OPERAND_FIRST, PIECES_MAX, ROUNDING_MAGIC, SLICE_BYTES, SLICE_STRIDE,
    SLICE_WINDOW, SLICES, SPLIT_TRIES, STREAM_FIRST, TAN_PI_8, VELTKAMP_HIGH,
    WHOLE, WORD_PAIR,
};

/// Lane of an operand encoding.
fn lane(encoding: Encoding) -> Option<Lane> {
    Some(match encoding {
        Encoding::F32 => Lane::F32,
        Encoding::Bf16 => Lane::Bf16,
        Encoding::F16 => Lane::F16,
        Encoding::I32 => Lane::I32,
        Encoding::I16 => Lane::I16,
        Encoding::I8 | Encoding::Bool8 => Lane::I8,
        Encoding::F8E4m3 => Lane::F8E4m3,
        Encoding::F8E5m2 => Lane::F8E5m2,
        _ => return None,
    })
}

const fn f32_bits(value: f32) -> u32 {
    value.to_bits()
}

// ---------------------------------------------------------------------------
// The walk.
// ---------------------------------------------------------------------------

/// One operand of a form.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Port {
    slot: usize,
    encoding: Encoding,
    output: bool,
    /// The byte place of the port's address in its 32-bit word, where linear
    /// memory holds the port at a fixed offset ([`place`]).
    place: Option<u8>,
}

/// The ports walked in the output's element order: merged axes outermost
/// first, each port's element strides along them and the element offset of
/// the walk's origin from the port's address.
#[derive(Clone, Debug)]
struct Walk {
    ports: Vec<Port>,
    extents: Vec<u64>,
    strides: Vec<Vec<i64>>,
    origins: Vec<i64>,
}

impl Walk {
    fn elements(&self) -> u64 {
        self.extents.iter().product()
    }

    /// Whether port `index` names one element for the whole walk.
    fn uniform(&self, index: usize) -> bool {
        self.strides[index].iter().all(|&stride| stride == 0)
    }
}

/// One operand of a row as the planner reads it.
#[derive(Copy, Clone, Debug)]
struct Spec {
    encoding: Encoding,
    rank: usize,
    extents: [u64; operator::RANK],
    strides: [i64; operator::RANK],
    role: Role,
    /// The encoding word names its code alone: no scale, zero point or
    /// rounding toward zero.
    plain: bool,
    /// The byte place of the operand's address in its 32-bit word
    /// ([`place`]).
    place: Option<u8>,
}

/// The byte place of `view`'s address in its 32-bit word: the addend's
/// where linear memory holds the view at a fixed offset (its base sits on
/// a word boundary), else `None`.
fn place(view: &View) -> Option<u8> {
    (view.at.base == Base::Linear && view.at.index.is_none())
        .then(|| view.at.addend.rem_euclid(4) as u8)
}

/// A row as the planner reads it: from descriptor words or a stage form.
#[derive(Clone, Debug)]
struct Shape {
    row: Opcode,
    operands: Vec<Option<Spec>>,
    attributes: Vec<u64>,
}

impl Shape {
    fn of_form(form: &Form) -> Self {
        let operands = form
            .operands
            .iter()
            .map(|view| {
                view.map(|view| Spec {
                    encoding: view.encoding,
                    rank: view.rank,
                    extents: view.extents,
                    strides: view.strides,
                    role: view.role,
                    plain: true,
                    place: place(&view),
                })
            })
            .collect();
        Self {
            row: form.row,
            operands,
            attributes: form.attributes.clone(),
        }
    }

    fn operand(&self, slot: usize) -> Option<&Spec> {
        self.operands.get(slot).and_then(Option::as_ref)
    }

    fn attribute(&self, index: usize) -> u64 {
        self.attributes.get(index).copied().unwrap_or(0)
    }
}

/// The walk of `ports` (inputs first, the output last) over the output's
/// index space, broadcasting inputs right-aligned as the reference does.
fn walk(shape: &Shape, ports: &[Port]) -> Option<Walk> {
    let output = ports.last()?;
    let y = shape.operand(output.slot)?;
    let rank = y.rank;
    let mut axes: Vec<(u64, Vec<i64>)> = Vec::new();
    for axis in 0..rank {
        let extent = y.extents[axis];
        if extent == 0 {
            return None;
        }
        if extent == 1 {
            continue;
        }
        let mut strides = Vec::with_capacity(ports.len());
        for port in ports {
            let operand = shape.operand(port.slot)?;
            if port.output {
                strides.push(operand.strides[axis]);
                continue;
            }
            let shift = rank.checked_sub(operand.rank)?;
            if axis < shift {
                strides.push(0);
                continue;
            }
            let own = axis - shift;
            strides.push(match operand.extents[own] {
                1 => 0,
                extent_x if extent_x == extent => operand.strides[own],
                _ => return None,
            });
        }
        axes.push((extent, strides));
    }
    // Inputs that hold more axes than the output name one element along them.
    for port in ports.iter().filter(|port| !port.output) {
        let operand = shape.operand(port.slot)?;
        if operand.rank > rank {
            return None;
        }
    }
    let count = ports.len();
    let mut origins = vec![0_i64; count];
    // Flip axes every port walks backwards; mixed signs decline.
    for (extent, strides) in &mut axes {
        let backwards = strides.iter().any(|&stride| stride < 0);
        if !backwards {
            continue;
        }
        if strides.iter().any(|&stride| stride > 0) {
            return None;
        }
        for (index, stride) in strides.iter_mut().enumerate() {
            origins[index] += *stride * (*extent as i64 - 1);
            *stride = -*stride;
        }
    }
    let out = count - 1;
    // The output's memory order, outermost first; its strides name distinct
    // elements.
    axes.sort_by(|left, right| right.1[out].cmp(&left.1[out]));
    if axes.iter().any(|(_, strides)| strides[out] == 0) {
        return None;
    }
    // Merge adjacent axes every port continues densely.
    let mut merged: Vec<(u64, Vec<i64>)> = Vec::new();
    for (extent, strides) in axes.into_iter().rev() {
        if let Some((inner_extent, inner)) = merged.last_mut()
            && strides.iter().zip(inner.iter()).all(
                |(&outer, &inner_stride)| {
                    outer == inner_stride * *inner_extent as i64
                },
            )
        {
            *inner_extent *= extent;
            continue;
        }
        merged.push((extent, strides));
    }
    merged.reverse();
    if merged.is_empty() {
        merged.push((1, vec![0; count]));
    }
    let extents = merged.iter().map(|(extent, _)| *extent).collect();
    let strides = (0..count)
        .map(|index| merged.iter().map(|(_, strides)| strides[index]).collect())
        .collect();
    Some(Walk {
        ports: ports.to_vec(),
        extents,
        strides,
        origins,
    })
}

/// The per-slice block of a walk: axis `axis` splits into `part` elements a
/// slice; the axes inside it go whole; the slice axes are the axes outside
/// and `extent / part`; PEs take ranges of the outermost slice axis.
#[derive(Copy, Clone, Debug)]
struct Split {
    axis: usize,
    part: u64,
    /// Elements of one slice's block.
    block: u64,
    /// PEs the walk takes and the outermost slice axis's range of each.
    pes: usize,
    share: u64,
}

impl Split {
    /// Whether port `index` holds one value over every slice's block.
    fn constant(&self, walk: &Walk, index: usize) -> bool {
        let strides = &walk.strides[index];
        strides[self.axis + 1..].iter().all(|&stride| stride == 0)
            && (self.part == 1 || strides[self.axis] == 0)
    }

    /// The slice axes, outermost first.
    fn slice_axes(&self, walk: &Walk) -> Vec<u64> {
        let mut axes = walk.extents[..self.axis].to_vec();
        axes.push(walk.extents[self.axis] / self.part);
        axes
    }
}

/// The splits of `walk` over `pes` PEs, cheapest first: every slice takes
/// the same block; the cost is the widest PE's staging time (bytes and
/// fragments) beside one slice's pass over its block.
fn splits(walk: &Walk, pes: usize) -> Vec<Split> {
    let total = walk.elements();
    let floor = total.min(256);
    let mut found: Vec<(u64, Split)> = Vec::new();
    for axis in (0..walk.extents.len()).rev() {
        let inner: u64 = walk.extents[axis + 1..].iter().product();
        if inner > BLOCK_MAX {
            break;
        }
        let extent = walk.extents[axis];
        for part in (1..=extent).filter(|part| extent.is_multiple_of(*part)) {
            let block = part * inner;
            if block > BLOCK_MAX {
                break;
            }
            if block < floor && part != extent {
                continue;
            }
            let mut slice_axes = walk.extents[..axis].to_vec();
            slice_axes.push(extent / part);
            let outer = slice_axes[0];
            let rest: u64 = slice_axes[1..].iter().product();
            if rest > SLICES {
                continue;
            }
            let used = (pes as u64).min(outer);
            let share = outer.div_ceil(used);
            if share * rest > SLICES {
                continue;
            }
            let used = outer.div_ceil(share) as usize;
            let slices = share * rest;
            // Nanoseconds: 25 elements a nanosecond of one PE's DMA, 30 a
            // fragment of each slice, one flit of 8 elements a nanosecond.
            let cost = slices * block / 25 + 30 * slices + block / 8;
            found.push((
                cost,
                Split {
                    axis,
                    part,
                    block,
                    pes: used,
                    share,
                },
            ));
        }
    }
    found.sort_by_key(|&(cost, _)| cost);
    found.into_iter().map(|(_, split)| split).collect()
}

// ---------------------------------------------------------------------------
// Transfers.
// ---------------------------------------------------------------------------

/// One end of a transfer: an operand's bytes from its address, slice
/// SRAM, or a field of one of the plan's Main images.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum End {
    Port { slot: usize, offset: i64 },
    Sram(u64),
    Main { step: usize, offset: u32 },
    Scratch(u64),
}

/// How a transfer moves an input: straight between HBM and the slices'
/// SRAM, or through the row's HBM scratch at `offset` — gathered there a
/// slice's chunk after another (narrow fragments write exactly their bytes
/// in HBM), then one chunk a slice into SRAM, whose DMA writes take whole
/// 8-byte words. A chunk is a slice's block, or for an element repeated
/// over the block one word of its copies, which the SRAM side repeats over
/// the fetch's flit.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Staging {
    Direct,
    Gather(u64),
    Spread(u64),
}

/// One DMA descriptor of a plan, for fused PE `pe`; its bases are the ends.
#[derive(Clone, Debug)]
struct Transfer {
    descriptor: DirectDmaDescriptor,
    source: End,
    destination: End,
    pe: usize,
}

/// The descriptor of port `index` for PE `pe`: HBM in the walk's order,
/// SRAM `at` dense in every slice; `staging` routes a repeated element
/// through scratch.
fn transfer(
    walk: &Walk,
    split: &Split,
    index: usize,
    pe: usize,
    (run, half, parity): Load,
    staging: Staging,
) -> Option<Transfer> {
    let at = run.at;
    let port = walk.ports[index];
    // An I64 operand moves as two runs of 32-bit halves: element strides of
    // eight bytes, four bytes each, the high half four bytes on; a joined
    // run ([`Kernel::join`]) moves its elements whole.
    // A BF16 operand of word pairs ([`pairs`]) moves the 32-bit word that
    // holds each element: element strides of two bytes, four bytes each,
    // from the word's first byte.
    let (step, bytes) = match half {
        Some(BOTH_HALVES) => (8_i64, 8_u64),
        Some(_) => (8_i64, 4_u64),
        None => {
            let bytes = u64::from(lane(port.encoding)?.bytes());
            (bytes as i64, bytes.max(u64::from(run.lane.bytes())))
        }
    };
    let before = match pairs(walk, index) {
        Some(true) if bytes > step as u64 => 2,
        _ => 0,
    };
    let strides = &walk.strides[index];
    // (count, source-side stride, destination-side stride) innermost first:
    // HBM and SRAM, HBM and scratch (pattern), scratch and SRAM (spread).
    let mut axes: Vec<(u64, i64, i64)> = Vec::new();
    let mut fragment = bytes as i64;
    let chunk = if run.repeat {
        WORD_PAIR as u64
    } else {
        split.block * bytes
    };
    let span = chunk.next_multiple_of(FLIT);
    match staging {
        // The word over the fetch's flit of eight lanes.
        Staging::Spread(_) if run.repeat => {
            fragment = WORD_PAIR;
            axes.push((bytes, 0, WORD_PAIR));
        }
        Staging::Spread(_) => fragment = chunk as i64,
        _ if run.repeat => {
            axes.push((WORD_PAIR as u64 / bytes, 0, bytes as i64))
        }
        _ => {
            let mut dense = bytes as i64;
            for axis in (split.axis + 1..walk.extents.len()).rev() {
                axes.push((walk.extents[axis], strides[axis] * step, dense));
                dense *= walk.extents[axis] as i64;
            }
            axes.push((split.part, strides[split.axis] * step, dense));
        }
    }
    // Slice axes: the split axis's blocks, then the outer axes; the PE takes
    // its share of the outermost.
    let slice_axes = split.slice_axes(walk);
    let first = pe as u64 * split.share;
    let outer = slice_axes[0];
    if first >= outer {
        return None;
    }
    let share = split.share.min(outer - first);
    let count = slice_axes.len();
    let mut offset_elements = walk.origins[index];
    let mut slice_dense = SLICE_STRIDE as i64;
    let mut chunk_dense = span as i64;
    for (position, &extent) in slice_axes.iter().enumerate().rev() {
        let axis = if position == count - 1 {
            split.axis
        } else {
            position
        };
        let stride = if position == count - 1 {
            strides[axis] * split.part as i64
        } else {
            strides[axis]
        };
        let extent = if position == 0 { share } else { extent };
        if position == 0 {
            offset_elements += stride * first as i64;
        }
        axes.push(match staging {
            Staging::Direct => (extent, stride * step, slice_dense),
            Staging::Gather(_) => (extent, stride * step, chunk_dense),
            Staging::Spread(_) => (extent, chunk_dense, slice_dense),
        });
        slice_dense *= extent as i64;
        chunk_dense *= extent as i64;
    }
    // The PE's first chunk in scratch.
    let rest: u64 = slice_axes[1..].iter().product();
    let chunk_at = first * rest * span;
    // A word-parity load: every other element of the innermost axis, each
    // into a word of its own.
    let (mut hbm_extra, mut sram_extra) = (0, 0);
    if let Some(parity) = parity {
        let (extent, hbm, sram) = axes[0];
        if extent % 2 != 0 || sram != bytes as i64 {
            return None;
        }
        axes[0] = (extent / 2, 2 * hbm, 2 * sram);
        hbm_extra = i64::from(parity) * hbm;
        sram_extra = u64::from(parity) * sram as u64;
    }
    // Absorb contiguous inner axes into the fragment.
    let index_axis = 0;
    while index_axis < axes.len() {
        let (extent, hbm, sram) = axes[index_axis];
        if extent == 1 {
            axes.remove(index_axis);
            continue;
        }
        if hbm == fragment && sram == fragment {
            fragment *= extent as i64;
            axes.remove(index_axis);
            continue;
        }
        break;
    }
    let mut fragment = fragment as u64;
    if fragment > FRAGMENT_MAX {
        let piece = (1..=FRAGMENT_MAX).rev().find(|piece| {
            fragment.is_multiple_of(*piece) && piece % bytes == 0
        })?;
        axes.insert(0, (fragment / piece, piece as i64, piece as i64));
        fragment = piece;
    }
    axes.retain(|&(extent, _, _)| extent != 1);
    if axes.len() > 7 {
        return None;
    }
    let mut hbm_limits = [1_u16; 8];
    let mut hbm_strides = [0_i32; 8];
    let mut sram_strides = [0_i32; 8];
    hbm_strides[0] = i32::try_from(fragment).ok()?;
    sram_strides[0] = hbm_strides[0];
    for (axis, &(extent, hbm, sram)) in axes.iter().enumerate() {
        if hbm < 0 {
            return None;
        }
        hbm_limits[axis + 1] = u16::try_from(extent).ok()?;
        hbm_strides[axis + 1] = i32::try_from(hbm).ok()?;
        sram_strides[axis + 1] = i32::try_from(sram).ok()?;
    }
    let sram = End::Sram(SLICE_WINDOW + u64::from(at) + sram_extra);
    let hbm = End::Port {
        slot: port.slot,
        offset: offset_elements * step
            + 4 * i64::from(
                half.filter(|&held| held != BOTH_HALVES).unwrap_or(0),
            )
            + hbm_extra
            - before,
    };
    let (source, destination, source_strides, destination_strides) =
        match staging {
            Staging::Direct if port.output => {
                (sram, hbm, sram_strides, hbm_strides)
            }
            Staging::Direct => (hbm, sram, hbm_strides, sram_strides),
            Staging::Gather(offset) => (
                hbm,
                End::Scratch(offset + chunk_at),
                hbm_strides,
                sram_strides,
            ),
            Staging::Spread(offset) => (
                End::Scratch(offset + chunk_at),
                sram,
                hbm_strides,
                sram_strides,
            ),
        };
    Some(Transfer {
        descriptor: DirectDmaDescriptor {
            source_base: 0,
            destination_base: 0,
            source_limits: hbm_limits,
            source_strides,
            destination_limits: hbm_limits,
            destination_strides,
        },
        source,
        destination,
        pe,
    })
}

/// How an input reaches the slices: directly; through scratch (a repeated
/// element, a source off whole words, narrow fragments of other widths);
/// or, for four-byte fragments along an innermost axis of even extent, as
/// two word-parity loads an OR pass merges (each SRAM word takes one
/// element, its other half cleared).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Route {
    Direct,
    Scratch,
    Parity,
}

fn route(
    walk: &Walk,
    split: &Split,
    index: usize,
    run: Run,
    half: Option<u32>,
) -> Option<Route> {
    let direct =
        transfer(walk, split, index, 0, (run, half, None), Staging::Direct)?;
    let d = &direct.descriptor;
    let End::Port { offset: start, .. } = direct.source else {
        return None;
    };
    let fragment = i64::from(d.source_strides[0]);
    let bytes = if half.is_some() {
        4
    } else {
        u64::from(run.lane.bytes())
    };
    let chunk = if run.repeat {
        WORD_PAIR as u64
    } else {
        split.block * bytes
    };
    // A load of word pairs starts on its word: the port's place counts.
    let port = walk.ports[index];
    let place = match (half, pairs(walk, index), port.place) {
        (None, Some(_), Some(place))
            if run.lane.bytes() > lane(port.encoding)?.bytes() =>
        {
            i64::from(place)
        }
        _ => 0,
    };
    let words = (start + place) % 4 == 0
        && fragment % 4 == 0
        && (1..8).all(|axis| {
            d.source_limits[axis] == 1 || d.source_strides[axis] % 4 == 0
        });
    Some(if run.repeat || !words {
        Route::Scratch
    } else if fragment >= WORD_PAIR || fragment as u64 == chunk {
        Route::Direct
    } else if fragment == 4
        && d.source_limits[1] % 2 == 0
        && d.destination_strides[1] == 4
    {
        Route::Parity
    } else {
        Route::Scratch
    })
}

/// The half of its 32-bit word that every element of BF16 input `index`
/// sits in (`true`: the high half), where the input walks its elements two
/// apart along the walk's inner axis, every stride even, from a known
/// place: its words hold each element beside a neighbour, and one load of
/// the words whole takes the place of a scratch gather of two-byte
/// fragments.
fn pairs(walk: &Walk, index: usize) -> Option<bool> {
    let port = walk.ports[index];
    let strides = walk.strides.get(index)?;
    if port.output
        || port.encoding != Encoding::Bf16
        || strides.last() != Some(&2)
        || strides.iter().any(|stride| stride % 2 != 0)
    {
        return None;
    }
    match (i64::from(port.place?) + 2 * walk.origins[index]).rem_euclid(4) {
        0 => Some(false),
        2 => Some(true),
        _ => None,
    }
}

/// One load of an input run: the run, its 32-bit half and word parity.
type Load = (Run, Option<u32>, Option<u32>);

/// The loads of one input run.
type Loads = Vec<Load>;

/// The run of input `index` (32-bit half `half`) and its loads (run, half,
/// word parity): a word-parity pair merges by an OR pass into the run.
fn load(
    k: &mut Kernel,
    walk: &Walk,
    split: &Split,
    index: usize,
    lane: Lane,
    half: Option<u32>,
    repeat: bool,
) -> Option<(Run, Loads)> {
    // A BF16 input of word pairs loads its words whole into FP32 lanes, and
    // one Logic pass keeps each element's half as its FP32 value (the low
    // half shifted up, the high half under its mask), which the BF16 run
    // takes exactly.
    let words = Run {
        at: 0,
        lane: Lane::F32,
        repeat: false,
    };
    if half.is_none()
        && !repeat
        && lane == Lane::Bf16
        && let Some(high) = pairs(walk, index)
        && route(walk, split, index, words, None)? == Route::Direct
    {
        let words = k.run(Lane::F32)?;
        let logic = scalar_mode(code::LOGIC, STREAM_FIRST);
        let keep = if high {
            op(Unit::And, logic, Scalar::Bits(0xffff_0000))
        } else {
            op(Unit::Lshift, logic, Scalar::Bits(16))
        };
        let run = k.map(words, &[keep], Lane::Bf16)?;
        return Some((run, vec![(words, None, None)]));
    }
    let mut run = k.run(lane)?;
    run.repeat = repeat;
    if route(walk, split, index, run, half)? != Route::Parity {
        return Some((run, vec![(run, half, None)]));
    }
    let odd = k.run(lane)?;
    let merged = k.runs(
        run,
        odd,
        Unit::Or,
        &[paired(Unit::Or, code::LOGIC, STREAM_FIRST)],
        lane,
    )?;
    Some((merged, vec![(run, half, Some(0)), (odd, half, Some(1))]))
}

/// The transfer of a uniform port's one element into scalar word `field`
/// of Main `step`: FP32 whole, BF16 into the word's high half.
fn scalar_transfer(
    walk: &Walk,
    index: usize,
    half: Option<u32>,
    step: usize,
    field: u32,
) -> Option<Transfer> {
    let port = walk.ports[index];
    let (bytes, high) = match (port.encoding, half) {
        (Encoding::F32 | Encoding::I32, None) => (4, 0),
        (Encoding::Bf16, None) => (2, 2),
        (Encoding::I64 | Encoding::F64, Some(_)) => (4, 0),
        _ => return None,
    };
    let element = if half.is_some() { 8 } else { i64::from(bytes) };
    let mut limits = [1_u16; 8];
    limits[0] = 1;
    let mut strides = [0_i32; 8];
    strides[0] = bytes;
    Some(Transfer {
        descriptor: DirectDmaDescriptor {
            source_base: 0,
            destination_base: 0,
            source_limits: limits,
            source_strides: strides,
            destination_limits: limits,
            destination_strides: strides,
        },
        source: End::Port {
            slot: port.slot,
            offset: walk.origins[index] * element
                + 4 * i64::from(half.unwrap_or(0)),
        },
        destination: End::Main {
            step,
            offset: field + high,
        },
        pe: 0,
    })
}

/// The descriptor of move `held` for PE `pe`: in each of the PE's slices
/// the block's 32-bit words of the run at `held.from`, four-byte fragments
/// into eight-byte words from `held.to`.
fn word_move(
    walk: &Walk,
    split: &Split,
    pe: usize,
    held: Move,
) -> Option<Transfer> {
    let slice_axes = split.slice_axes(walk);
    let first = pe as u64 * split.share;
    let outer = slice_axes[0];
    if first >= outer {
        return None;
    }
    let rest: u64 = slice_axes[1..].iter().product();
    let slices = split.share.min(outer - first) * rest;
    let mut limits = [1_u16; 8];
    let mut source = [0_i32; 8];
    let mut destination = [0_i32; 8];
    source[0] = 4;
    destination[0] = 4;
    limits[1] = u16::try_from(split.block).ok()?;
    source[1] = 4;
    destination[1] = 8;
    limits[2] = u16::try_from(slices).ok()?;
    source[2] = i32::try_from(SLICE_STRIDE).ok()?;
    destination[2] = source[2];
    Some(Transfer {
        descriptor: DirectDmaDescriptor {
            source_base: 0,
            destination_base: 0,
            source_limits: limits,
            source_strides: source,
            destination_limits: limits,
            destination_strides: destination,
        },
        source: End::Sram(SLICE_WINDOW + u64::from(held.from)),
        destination: End::Sram(SLICE_WINDOW + u64::from(held.to)),
        pe,
    })
}

// ---------------------------------------------------------------------------
// Kernels: the Mains of one form over its slices' runs.
// ---------------------------------------------------------------------------

/// A slice SRAM run; `repeat` holds one flit of a value broadcast over the
/// slice's block.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Run {
    at: u32,
    lane: Lane,
    repeat: bool,
}

/// A scalar operand: a constant's FP32 or I32 bits, or the one element of a
/// uniform port the call loads.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Scalar {
    Bits(u32),
    Port(usize),
    Half(usize, u32),
}

/// One operand of a kernel: a run in every slice, or a scalar.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Value {
    Run(Run),
    Scalar(Scalar),
    Wide(Run, Run),
    WideScalar(Scalar, Scalar),
}

/// One unit operation of a kernel Main: its scalar words 0 and 1, each a
/// constant or a uniform port's element.
#[derive(Copy, Clone, Debug)]
struct Op {
    unit: Unit,
    mode: u64,
    scalar: Scalar,
    second: Scalar,
}

fn op(unit: Unit, mode: u64, scalar: Scalar) -> Op {
    Op {
        unit,
        mode,
        scalar,
        second: Scalar::Bits(0),
    }
}
fn bits(unit: Unit, mode: u64, value: f32) -> Op {
    op(unit, mode, Scalar::Bits(f32_bits(value)))
}

/// One Main of a plan and the scalar words (uniform port, image offset)
/// the call's DMA writes before its LOADSFR.
#[derive(Clone, Debug)]
struct Step {
    spec: LaneMain,
    runtime: Vec<(usize, Option<u32>, u32)>,
}

/// One move of a run's 32-bit words into a run of eight-byte words ahead of
/// Main `step`: word `i` of the run at `from` into the word at `to + 8·i`,
/// the rest of each eight-byte word cleared.
#[derive(Copy, Clone, Debug)]
struct Move {
    step: usize,
    from: u32,
    to: u32,
}

struct Kernel {
    flits: u32,
    chunk: u32,
    next: u32,
    steps: Vec<Step>,
    moves: Vec<Move>,
}

use crate::consts::compiler::lower::rngd::vector::code;

/// A pass's Branch compare (word, threshold) and converters (FXP to FP,
/// FP to FXP).
#[derive(Copy, Clone, Debug, Default)]
struct Extra {
    compare: Option<(u32, Scalar)>,
    convert: (u8, u8),
}

impl Kernel {
    fn new(block: u64) -> Self {
        let flits = (block.div_ceil(8) as u32).max(1);
        let chunk = flits.min(CHUNK);
        let flits = flits.next_multiple_of(chunk);
        Self {
            flits,
            chunk,
            next: 0,
            steps: Vec::new(),
            moves: Vec::new(),
        }
    }

    /// A fresh run of `lane`, 256-byte aligned, room for 32-byte flits.
    fn run(&mut self, lane: Lane) -> Option<Run> {
        let at = self.next;
        self.next = (at + self.flits * 32).next_multiple_of(256);
        (self.next <= SLICE_BYTES).then_some(Run {
            at,
            lane,
            repeat: false,
        })
    }

    fn pass(
        &mut self,
        source: Run,
        operand: Operand,
        ops: &[Op],
        extra: Extra,
        out: Lane,
    ) -> Option<Run> {
        let target = self.run(out)?;
        let mut runtime = Vec::new();
        let mut word = |scalar: Scalar, field: u32| match scalar {
            Scalar::Bits(bits) => bits,
            Scalar::Port(port) => {
                runtime.push((port, None, field));
                0
            }
            Scalar::Half(port, half) => {
                runtime.push((port, Some(half), field));
                0
            }
        };
        // In alternating runs every scalar unit works on the stream's chunks
        // alone: the first run's chunks reach the register file unchanged.
        let runs = matches!(operand, Operand::Runs { .. });
        let units = ops
            .iter()
            .map(|op| {
                let at = op.unit.offset() as u32;
                let mode = if runs && (op.mode >> 8) & 3 == 1 {
                    stream_only(op.mode)
                } else {
                    op.mode
                };
                UnitOp {
                    unit: op.unit,
                    mode,
                    scalars: [
                        word(op.scalar, at + 8),
                        word(op.second, at + 12),
                        0,
                    ],
                }
            })
            .collect();
        let branch = extra
            .compare
            .map(|(compare, threshold)| (compare, word(threshold, 0x238)));
        let spec = LaneMain {
            source: source.at,
            lane: source.lane,
            flits: self.flits,
            repeat: source.repeat,
            operand,
            ops: units,
            branch,
            convert: extra.convert,
            target: target.at,
            out,
        };
        self.steps.push(Step { spec, runtime });
        Some(Run {
            at: target.at,
            lane: out,
            repeat: false,
        })
    }

    /// The run with a repeated flit spread over the block.
    fn spread(&mut self, x: Run) -> Option<Run> {
        if x.repeat {
            self.map(x, &[], x.lane)
        } else {
            Some(x)
        }
    }

    /// One pass of `x` through `ops`.
    fn map(&mut self, x: Run, ops: &[Op], out: Lane) -> Option<Run> {
        self.pass(x, Operand::None, ops, Extra::default(), out)
    }

    /// One pass of `x` through `ops` after a Branch compare of x.
    fn compare(
        &mut self,
        x: Run,
        compare: (u32, Scalar),
        ops: &[Op],
        out: Lane,
    ) -> Option<Run> {
        self.pass(
            x,
            Operand::None,
            ops,
            Extra {
                compare: Some(compare),
                convert: (0, 0),
            },
            out,
        )
    }

    /// One pass of `x` through `ops`, `reader` taking x's own flit from the
    /// ring.
    fn ring(
        &mut self,
        x: Run,
        reader: Unit,
        ops: &[Op],
        out: Lane,
    ) -> Option<Run> {
        let x = self.spread(x)?;
        self.pass(x, Operand::Ring { reader }, ops, Extra::default(), out)
    }

    /// The run in the 32-bit lane of its kind: FP32 or I32.
    fn widen(&mut self, x: Run) -> Option<Run> {
        if matches!(x.lane, Lane::F32 | Lane::I32) && !x.repeat {
            return Some(x);
        }
        self.map(
            x,
            &[],
            if x.lane.integral() {
                Lane::I32
            } else {
                Lane::F32
            },
        )
    }

    /// One pass of alternating chunks: `first` writes `reader`'s register
    /// file, `stream` goes through `ops`.
    fn runs(
        &mut self,
        first: Run,
        stream: Run,
        reader: Unit,
        ops: &[Op],
        out: Lane,
    ) -> Option<Run> {
        self.runs_with(first, stream, reader, ops, Extra::default(), out)
    }

    /// Alternating runs with the pass's converters.
    fn runs_with(
        &mut self,
        first: Run,
        stream: Run,
        reader: Unit,
        ops: &[Op],
        extra: Extra,
        out: Lane,
    ) -> Option<Run> {
        let (first, stream) = (self.spread(first)?, self.spread(stream)?);
        let (first, stream) = if first.lane == stream.lane {
            (first, stream)
        } else {
            (self.widen(first)?, self.widen(stream)?)
        };
        // The register file takes the first run's chunks from the last unit
        // that works on them ([`first_only`]), else from the reader's.
        let writer = ops
            .iter()
            .rev()
            .find(|op| on_first(op.mode))
            .map_or(reader, |op| op.unit);
        self.pass(
            stream,
            Operand::Runs {
                first: first.at,
                reader,
                writer,
                chunk: self.chunk as u16,
            },
            ops,
            extra,
            out,
        )
    }

    /// FP32 to the integers of `out`, rounded to nearest even as the
    /// reference narrows: below 2^23 in magnitude the lane adds and takes
    /// back 1.5 · 2^23, then the converter takes the whole value.
    fn integers(&mut self, x: Run, out: Lane) -> Option<Run> {
        let rounded = self.compare(
            x,
            (compare_word(true, 4), Scalar::Bits(f32_bits(8_388_608.0))),
            &[
                bits(
                    Unit::Fma,
                    when_mode(code::FMA_ADD, STREAM_FIRST, 1),
                    ROUNDING_MAGIC,
                ),
                bits(
                    Unit::ClipAdd,
                    when_mode(code::CLIP_ADD, STREAM_FIRST, 1),
                    -ROUNDING_MAGIC,
                ),
            ],
            Lane::F32,
        )?;
        self.pass(
            rounded,
            Operand::None,
            &[],
            Extra {
                compare: None,
                convert: (0, WHOLE),
            },
            out,
        )
    }

    /// The lanes as 0 or 1 by `x != 0`: integers or floats.
    fn truth(&mut self, x: Run, out: Lane) -> Option<Run> {
        self.compare(
            x,
            (compare_word(!x.lane.integral(), 1), Scalar::Bits(0)),
            &[
                op(
                    Unit::And,
                    scalar_mode(code::LOGIC, STREAM_FIRST),
                    Scalar::Bits(0),
                ),
                choice(Unit::Or, Scalar::Bits(0), Scalar::Bits(1)),
            ],
            out,
        )
    }

    /// The 64-bit elements of two runs of 32-bit halves as one run of
    /// eight-byte elements: each half moves into eight-byte words of its
    /// own (the other half of each word cleared) and one OR pass over twice
    /// the flits joins them.
    fn join(&mut self, low: Run, high: Run) -> Option<Run> {
        let (low, high) = (self.spread(low)?, self.spread(high)?);
        let flits = self.flits;
        self.flits = 2 * flits;
        let joined = self.joined(low, high);
        self.flits = flits;
        joined
    }

    fn joined(&mut self, low: Run, high: Run) -> Option<Run> {
        let (lows, highs) = (self.run(Lane::I32)?, self.run(Lane::I32)?);
        let run = self.runs(
            lows,
            highs,
            Unit::Or,
            &[paired(Unit::Or, code::LOGIC, STREAM_FIRST)],
            Lane::I32,
        )?;
        let step = self.steps.len() - 1;
        self.moves.push(Move {
            step,
            from: low.at,
            to: lows.at,
        });
        self.moves.push(Move {
            step,
            from: high.at,
            to: highs.at + 4,
        });
        Some(run)
    }
}

/// A scalar operation word applied where the Branch's count tag marks the
/// stream's chunk (register comparator equal, ID 8, mask 8); the first
/// run's chunks pass the unit unchanged.
const fn stream_only(mode: u64) -> u64 {
    mode & !0xff00_0f00 | 2 << 8 | 8 << 24 | 8 << 28
}

/// A scalar operation word applied where the Branch's count tag marks the
/// first run's chunk (register comparator equal, ID 0, mask 8): the first
/// run's chunks reach the register file through the unit, and the stream's
/// chunks pass it unchanged (the supplied mid task's SwiGLU Main 1121: the
/// up clips ahead of the FMA by the gated value).
const fn first_only(mode: u64) -> u64 {
    mode & !0xff00_0f00 | 2 << 8 | 8 << 28
}

/// Whether operation word `mode` works on the first run's chunks alone
/// ([`first_only`]).
const fn on_first(mode: u64) -> bool {
    (mode >> 8) & 0xf == 2 && (mode >> 24) & 0xff == 0x80
}

/// The Logic or arithmetic operation taking `chosen` where tag bit 0 is
/// set and `otherwise` elsewhere: OR onto lanes the AND before cleared.
fn choice(unit: Unit, chosen: Scalar, otherwise: Scalar) -> Op {
    Op {
        unit,
        mode: choose_mode(code::LOGIC, STREAM_FIRST),
        scalar: chosen,
        second: otherwise,
    }
}

/// The operation word of `unit` with a scalar operand.
fn with(unit: Unit, code: u64, order: u64, value: f32) -> Op {
    bits(unit, scalar_mode(code, order), value)
}
/// The operation word of `unit` alone (a unary unit).
fn alone(unit: Unit, code: u64) -> Op {
    op(unit, scalar_mode(code, STREAM_FIRST), NONE)
}
/// The operation word of `unit` with the ring's flit as its operand.
fn ringed(unit: Unit, code: u64, order: u64) -> Op {
    op(unit, ring_mode(code, order), NONE)
}
/// The operation word of `unit` with the alternating run as its operand.
fn paired(unit: Unit, code: u64, order: u64) -> Op {
    op(unit, runs_mode(code, order), NONE)
}

/// A unary floating map over a stream x, or nothing for an operation the
/// units leave to the row's call.
fn unary_chain(
    k: &mut Kernel,
    x: Run,
    op_code: u64,
    first: f64,
    second: f64,
    out: Lane,
) -> Option<Run> {
    use Unit::{ClipAdd, ClipMax, ClipMin, Div, Exp, Fma, Fpu, Mul0, Mul1};
    use operator::Unary;
    let unary = Unary::from_word(op_code)?;
    let (a, b) = (first as f32, second as f32);
    let ln2 = core::f32::consts::LN_2;
    Some(match unary {
        Unary::Identity => k.map(x, &[], out)?,
        Unary::Neg => {
            k.map(x, &[with(Mul0, code::MUL, STREAM_FIRST, -1.0)], out)?
        }
        Unary::Abs => k.map(
            x,
            &[op(
                Unit::And,
                scalar_mode(code::LOGIC, STREAM_FIRST),
                Scalar::Bits(0x7fff_ffff),
            )],
            out,
        )?,
        Unary::Square => {
            k.ring(x, Mul0, &[ringed(Mul0, code::MUL, OPERAND_FIRST)], out)?
        }
        Unary::PowScalar if first == 2.0 => {
            k.ring(x, Mul0, &[ringed(Mul0, code::MUL, OPERAND_FIRST)], out)?
        }
        Unary::PowScalar if first == 1.0 => k.map(x, &[], out)?,
        Unary::PowScalar if first == 0.5 => {
            k.map(x, &[alone(Fpu, code::FPU_SQRT)], out)?
        }
        Unary::PowScalar if first == -0.5 => k.map(
            x,
            &[
                alone(Fpu, code::FPU_SQRT),
                with(Div, code::DIV, OPERAND_FIRST, 1.0),
            ],
            out,
        )?,
        Unary::PowScalar if first == -1.0 => {
            k.map(x, &[with(Div, code::DIV, OPERAND_FIRST, 1.0)], out)?
        }
        Unary::PowScalar if first == -2.0 => k.ring(
            x,
            Mul0,
            &[
                ringed(Mul0, code::MUL, OPERAND_FIRST),
                with(Div, code::DIV, OPERAND_FIRST, 1.0),
            ],
            out,
        )?,
        Unary::PowScalar if first == 0.0 => k.map(
            x,
            &[
                with(Mul0, code::MUL, STREAM_FIRST, 0.0),
                with(Fma, code::FMA_ADD, STREAM_FIRST, 1.0),
            ],
            out,
        )?,
        Unary::PowScalar if first == 3.0 => {
            let square = k.ring(
                x,
                Mul0,
                &[ringed(Mul0, code::MUL, OPERAND_FIRST)],
                Lane::F32,
            )?;
            let x = k.widen(x)?;
            k.runs(
                x,
                square,
                Fma,
                &[paired(Fma, code::FMA_MUL, OPERAND_FIRST)],
                out,
            )?
        }
        // exp(p · log |x|) of a whole exponent, x's sign bit on odd ones.
        Unary::PowScalar
            if first.fract() == 0.0 && first.abs() < 16_777_216.0 =>
        {
            let power = k.map(
                x,
                &[
                    op(
                        Unit::And,
                        scalar_mode(code::LOGIC, STREAM_FIRST),
                        Scalar::Bits(0x7fff_ffff),
                    ),
                    alone(Fpu, code::FPU_LOG),
                    with(Mul0, code::MUL, STREAM_FIRST, a),
                    alone(Exp, code::EXP),
                ],
                Lane::F32,
            )?;
            if first.rem_euclid(2.0) == 1.0 {
                signed(k, x, power, out)?
            } else {
                k.map(power, &[], out)?
            }
        }
        // exp(p · log x): the logarithm, the product, the exponential.
        Unary::PowScalar => k.map(
            x,
            &[
                alone(Fpu, code::FPU_LOG),
                with(Mul0, code::MUL, STREAM_FIRST, a),
                alone(Exp, code::EXP),
            ],
            out,
        )?,
        Unary::Exp => k.map(x, &[alone(Exp, code::EXP)], out)?,
        Unary::Exp2 => k.map(
            x,
            &[
                with(Mul0, code::MUL, STREAM_FIRST, ln2),
                alone(Exp, code::EXP),
            ],
            out,
        )?,
        Unary::Log => k.map(x, &[alone(Fpu, code::FPU_LOG)], out)?,
        Unary::Log2 => k.map(
            x,
            &[
                alone(Fpu, code::FPU_LOG),
                with(Mul0, code::MUL, STREAM_FIRST, core::f32::consts::LOG2_E),
            ],
            out,
        )?,
        Unary::Log1p => {
            let x = k.widen(x)?;
            let y = log1p(k, x)?;
            k.map(y, &[], out)?
        }
        Unary::Sqrt => k.map(x, &[alone(Fpu, code::FPU_SQRT)], out)?,
        Unary::Rsqrt => k.map(
            x,
            &[
                alone(Fpu, code::FPU_SQRT),
                with(Div, code::DIV, OPERAND_FIRST, 1.0),
            ],
            out,
        )?,
        Unary::Reciprocal => {
            k.map(x, &[with(Div, code::DIV, OPERAND_FIRST, 1.0)], out)?
        }
        Unary::Sigmoid => k.map(x, &[alone(Fpu, code::FPU_SIGMOID)], out)?,
        Unary::Silu if first == 0.0 || first == 1.0 => k.ring(
            x,
            Mul0,
            &[
                alone(Fpu, code::FPU_SIGMOID),
                ringed(Mul0, code::MUL, OPERAND_FIRST),
            ],
            out,
        )?,
        // x · σ(βx): the scaled sigmoid times the ring's x.
        Unary::Silu => k.ring(
            x,
            Mul1,
            &[
                with(Mul0, code::MUL, STREAM_FIRST, a),
                alone(Fpu, code::FPU_SIGMOID),
                ringed(Mul1, code::MUL, OPERAND_FIRST),
            ],
            out,
        )?,
        Unary::Tanh => k.map(x, &[alone(Fpu, code::FPU_TANH)], out)?,
        Unary::Erf => k.map(x, &[alone(Fpu, code::FPU_ERF)], out)?,
        // The FPU takes |x| ≤ 2π: x − 2π·rne(x / 2π) first, each product of
        // the reduction exact.
        Unary::Sin => {
            let r = turn(k, x)?;
            k.map(r, &[alone(Fpu, code::FPU_SIN)], out)?
        }
        Unary::Cos => {
            let r = turn(k, x)?;
            k.map(r, &[alone(Fpu, code::FPU_COS)], out)?
        }
        // x · (1 + erf(x/√2)) / 2: one pass, the ring's x into Mul1.
        Unary::GeluErf => k.ring(
            x,
            Mul1,
            &[
                with(
                    Mul0,
                    code::MUL,
                    STREAM_FIRST,
                    core::f32::consts::FRAC_1_SQRT_2,
                ),
                alone(Fpu, code::FPU_ERF),
                with(Fma, code::FMA_ADD, STREAM_FIRST, 1.0),
                ringed(Mul1, code::MUL, OPERAND_FIRST),
                with(Div, code::DIV, STREAM_FIRST, 2.0),
            ],
            out,
        )?,
        // inner = 0.7978846 · x · (1 + 0.044715 x²); x · (1 + tanh(inner)) / 2.
        Unary::GeluTanh => {
            let factor = k.ring(
                x,
                Mul0,
                &[
                    ringed(Mul0, code::MUL, OPERAND_FIRST),
                    with(Fma, code::FMA_MUL, STREAM_FIRST, 0.044_715),
                    with(ClipAdd, code::CLIP_ADD, STREAM_FIRST, 1.0),
                ],
                Lane::F32,
            )?;
            let x = k.widen(x)?;
            let inner = k.runs(
                x,
                factor,
                Fma,
                &[
                    paired(Fma, code::FMA_MUL, OPERAND_FIRST),
                    with(Mul0, code::MUL, STREAM_FIRST, 0.797_884_6),
                ],
                Lane::F32,
            )?;
            let half = k.map(
                inner,
                &[
                    alone(Fpu, code::FPU_TANH),
                    with(Fma, code::FMA_ADD, STREAM_FIRST, 1.0),
                ],
                Lane::F32,
            )?;
            k.runs(
                x,
                half,
                Fma,
                &[
                    paired(Fma, code::FMA_MUL, OPERAND_FIRST),
                    with(Div, code::DIV, STREAM_FIRST, 2.0),
                ],
                out,
            )?
        }
        Unary::Relu => {
            k.map(x, &[with(ClipMax, code::CLIP_MAX, STREAM_FIRST, 0.0)], out)?
        }
        // a·x where x < 0.
        Unary::LeakyRelu => k.compare(
            x,
            (compare_word(true, 2), Scalar::Bits(0)),
            &[bits(Mul0, when_mode(code::MUL, STREAM_FIRST, 1), a)],
            out,
        )?,
        // clamp(x/6 + 1/2, 0, 1).
        Unary::HardSigmoid => k.map(
            x,
            &[
                with(Div, code::DIV, STREAM_FIRST, 6.0),
                with(ClipAdd, code::CLIP_ADD, STREAM_FIRST, 0.5),
                with(ClipMax, code::CLIP_MAX, STREAM_FIRST, 0.0),
                with(ClipMin, code::CLIP_MIN, STREAM_FIRST, 1.0),
            ],
            out,
        )?,
        // x · clamp(x + 3, 0, 6) / 6.
        Unary::HardSwish => {
            let clamped = k.map(
                x,
                &[
                    with(Fma, code::FMA_ADD, STREAM_FIRST, 3.0),
                    with(ClipMax, code::CLIP_MAX, STREAM_FIRST, 0.0),
                    with(ClipMin, code::CLIP_MIN, STREAM_FIRST, 6.0),
                ],
                Lane::F32,
            )?;
            let x = k.widen(x)?;
            k.runs(
                x,
                clamped,
                Fma,
                &[
                    with(Fpu, code::FPU_DIV, STREAM_FIRST, 6.0),
                    paired(Fma, code::FMA_MUL, OPERAND_FIRST),
                ],
                out,
            )?
        }
        Unary::Clamp => {
            let mut ops = Vec::new();
            if !first.is_nan() {
                ops.push(with(ClipMax, code::CLIP_MAX, STREAM_FIRST, a));
            }
            if !second.is_nan() {
                ops.push(with(ClipMin, code::CLIP_MIN, STREAM_FIRST, b));
            }
            k.map(x, &ops, out)?
        }
        // a·x + b, two roundings as the reference.
        Unary::Affine => k.map(
            x,
            &[
                with(Mul0, code::MUL, STREAM_FIRST, a),
                with(Fma, code::FMA_ADD, STREAM_FIRST, b),
            ],
            out,
        )?,
        // Whole values with x's sign bit: -0 where x rounds to zero from below.
        Unary::RoundEven => {
            let rounded = nearest(k, x)?;
            signed(k, x, rounded, out)?
        }
        Unary::Floor => {
            let whole = step_to(k, x, true, Lane::F32)?;
            signed(k, x, whole, out)?
        }
        Unary::Ceil => {
            let whole = step_to(k, x, false, Lane::F32)?;
            signed(k, x, whole, out)?
        }
        // floor(|x|) with x's sign bit.
        Unary::Trunc => {
            let magnitude = k.map(
                x,
                &[op(
                    Unit::And,
                    scalar_mode(code::LOGIC, STREAM_FIRST),
                    Scalar::Bits(0x7fff_ffff),
                )],
                Lane::F32,
            )?;
            let whole = step_to(k, magnitude, true, Lane::F32)?;
            signed(k, x, whole, out)?
        }
        // Half away from zero: the converters' own rounding below 2^23 in
        // magnitude, x itself above, x's sign bit on the result.
        Unary::Round => {
            let integers = k.pass(
                x,
                Operand::None,
                &[],
                Extra {
                    compare: None,
                    convert: (0, WHOLE),
                },
                Lane::I32,
            )?;
            let rounded = k.pass(
                integers,
                Operand::None,
                &[],
                Extra {
                    compare: None,
                    convert: (WHOLE, 0),
                },
                Lane::F32,
            )?;
            let small = k.compare(
                x,
                (compare_word(true, 4), Scalar::Bits(f32_bits(8_388_608.0))),
                &[
                    op(
                        Unit::And,
                        scalar_mode(code::LOGIC, STREAM_FIRST),
                        Scalar::Bits(0),
                    ),
                    choice(Unit::Or, Scalar::Bits(u32::MAX), Scalar::Bits(0)),
                ],
                Lane::I32,
            )?;
            let chosen =
                blend(k, small, Value::Run(rounded), Value::Run(x), Lane::F32)?;
            signed(k, x, chosen, out)?
        }
        // 1 where x > 0, -1 where x < 0, x itself at zeros and NaN.
        Unary::Sign => {
            let one = Scalar::Bits(f32_bits(1.0));
            let positive = k.compare(
                x,
                (compare_word(true, 3), Scalar::Bits(0)),
                &[
                    op(
                        Unit::And,
                        when_mode(code::LOGIC, STREAM_FIRST, 1),
                        Scalar::Bits(0),
                    ),
                    op(Unit::Or, when_mode(code::LOGIC, STREAM_FIRST, 1), one),
                ],
                Lane::F32,
            )?;
            k.compare(
                positive,
                (compare_word(true, 2), Scalar::Bits(0)),
                &[
                    op(
                        Unit::And,
                        when_mode(code::LOGIC, STREAM_FIRST, 1),
                        Scalar::Bits(0),
                    ),
                    op(
                        Unit::Or,
                        when_mode(code::LOGIC, STREAM_FIRST, 1),
                        Scalar::Bits(f32_bits(-1.0)),
                    ),
                ],
                out,
            )?
        }
        // x > 0 ? x : a·(exp(x) - 1).
        Unary::Elu => k.compare(
            x,
            (compare_word(true, 3), Scalar::Bits(0)),
            &[
                op(Exp, when_mode(code::EXP, STREAM_FIRST, 0), NONE),
                bits(Fma, when_mode(code::FMA_SUB, STREAM_FIRST, 0), 1.0),
                bits(Mul0, when_mode(code::MUL, STREAM_FIRST, 0), a),
            ],
            out,
        )?,
        Unary::Softplus => softplus(k, x, a, b, out)?,
        // x · tanh(softplus(x)).
        Unary::Mish => {
            let soft = softplus(k, x, 1.0, 20.0, Lane::F32)?;
            let x = k.widen(x)?;
            k.runs(
                x,
                soft,
                Fma,
                &[
                    alone(Fpu, code::FPU_TANH),
                    paired(Fma, code::FMA_MUL, OPERAND_FIRST),
                ],
                out,
            )?
        }
        // |x| > 1/2: exp(x) - 1; else 2t / (1 - t) of t = tanh(x/2). The
        // second pass tells the two apart by |v| < 0.3 (|t| <= tanh(1/4),
        // |exp(x) - 1| >= 1 - exp(-1/2)) and writes the divisor: 1 - t, or 2
        // that the third pass's 2v / w takes back.
        Unary::Expm1 => {
            let v = k.compare(
                x,
                (compare_word(true, 5), Scalar::Bits(f32_bits(0.5))),
                &[
                    op(Exp, when_mode(code::EXP, STREAM_FIRST, 1), NONE),
                    bits(Fma, when_mode(code::FMA_SUB, STREAM_FIRST, 1), 1.0),
                    bits(Mul0, when_mode(code::MUL, STREAM_FIRST, 0), 0.5),
                    op(Fpu, when_mode(code::FPU_TANH, STREAM_FIRST, 0), NONE),
                ],
                Lane::F32,
            )?;
            let w = k.compare(
                v,
                (compare_word(true, 4), Scalar::Bits(f32_bits(0.3))),
                &[
                    op(
                        Unit::And,
                        when_mode(code::LOGIC, STREAM_FIRST, 0),
                        Scalar::Bits(0),
                    ),
                    op(
                        Unit::Or,
                        when_mode(code::LOGIC, STREAM_FIRST, 0),
                        Scalar::Bits(f32_bits(2.0)),
                    ),
                    bits(Fma, when_mode(code::FMA_SUB, OPERAND_FIRST, 1), 1.0),
                ],
                Lane::F32,
            )?;
            k.runs(
                w,
                v,
                Fpu,
                &[
                    paired(Fpu, code::FPU_DIV, STREAM_FIRST),
                    with(Mul0, code::MUL, STREAM_FIRST, 2.0),
                ],
                out,
            )?
        }
        _ => return None,
    })
}

/// rne(x) in FP32: below 2^23 in magnitude the lane adds and takes back
/// 1.5 · 2^23; larger values are whole already.
fn nearest(k: &mut Kernel, x: Run) -> Option<Run> {
    k.compare(
        x,
        (compare_word(true, 4), Scalar::Bits(f32_bits(8_388_608.0))),
        &[
            bits(
                Unit::Fma,
                when_mode(code::FMA_ADD, STREAM_FIRST, 1),
                ROUNDING_MAGIC,
            ),
            bits(
                Unit::ClipAdd,
                when_mode(code::CLIP_ADD, STREAM_FIRST, 1),
                -ROUNDING_MAGIC,
            ),
        ],
        Lane::F32,
    )
}

/// floor (`down`) or ceil of x: r = rne(x); r - 1 where r > x (r + 1
/// where r < x).
fn step_to(k: &mut Kernel, x: Run, down: bool, out: Lane) -> Option<Run> {
    let rounded = nearest(k, x)?;
    let x = k.widen(x)?;
    // d = r - x.
    let difference = k.runs(
        x,
        rounded,
        Unit::Fma,
        &[paired(Unit::Fma, code::FMA_SUB, STREAM_FIRST)],
        Lane::F32,
    )?;
    let (comparator, value) = if down { (3, -1.0) } else { (2, 1.0) };
    let step = k.compare(
        difference,
        (compare_word(true, comparator), Scalar::Bits(0)),
        &[
            op(
                Unit::And,
                scalar_mode(code::LOGIC, STREAM_FIRST),
                Scalar::Bits(0),
            ),
            choice(Unit::Or, Scalar::Bits(f32_bits(value)), Scalar::Bits(0)),
        ],
        Lane::F32,
    )?;
    k.runs(
        rounded,
        step,
        Unit::ClipAdd,
        &[paired(Unit::ClipAdd, code::CLIP_ADD, OPERAND_FIRST)],
        out,
    )
}

/// x − 2π·rne(x / 2π) in FP32: the angle within [−π, π] the FPU's sine
/// and cosine take.
fn turn(k: &mut Kernel, x: Run) -> Option<Run> {
    let tau = core::f32::consts::TAU;
    let x = k.widen(x)?;
    let turns = k.map(
        x,
        &[with(Unit::Mul0, code::MUL, STREAM_FIRST, 1.0 / tau)],
        Lane::F32,
    )?;
    let whole = nearest(k, turns)?;
    reduce(
        k,
        x,
        whole,
        Value::Scalar(Scalar::Bits(f32_bits(tau))),
        Lane::F32,
    )
}

/// `value` with the sign bit of `x`: `value | (x & 0x8000_0000)`.
fn signed(k: &mut Kernel, x: Run, value: Run, out: Lane) -> Option<Run> {
    let sign = k.map(
        x,
        &[op(
            Unit::And,
            scalar_mode(code::LOGIC, STREAM_FIRST),
            Scalar::Bits(0x8000_0000),
        )],
        Lane::I32,
    )?;
    k.runs(
        sign,
        value,
        Unit::Or,
        &[paired(Unit::Or, code::LOGIC, OPERAND_FIRST)],
        out,
    )
}

/// log1p of an FP32 run: x · log(u) / (u - 1) of u = 1 + x (Kahan), the
/// ratio 1 where u rounds to 1 (0/0: the one ratio outside |r| > 0).
fn log1p(k: &mut Kernel, x: Run) -> Option<Run> {
    use Unit::{Fma, Fpu};
    let u =
        k.map(x, &[with(Fma, code::FMA_ADD, STREAM_FIRST, 1.0)], Lane::F32)?;
    let d =
        k.map(u, &[with(Fma, code::FMA_SUB, STREAM_FIRST, 1.0)], Lane::F32)?;
    let l = k.map(u, &[alone(Fpu, code::FPU_LOG)], Lane::F32)?;
    let ratio = k.runs(
        d,
        l,
        Fpu,
        &[paired(Fpu, code::FPU_DIV, STREAM_FIRST)],
        Lane::F32,
    )?;
    let fixed = k.compare(
        ratio,
        (compare_word(true, 5), Scalar::Bits(0)),
        &[
            op(
                Unit::And,
                when_mode(code::LOGIC, STREAM_FIRST, 0),
                Scalar::Bits(0),
            ),
            op(
                Unit::Or,
                when_mode(code::LOGIC, STREAM_FIRST, 0),
                Scalar::Bits(f32_bits(1.0)),
            ),
        ],
        Lane::F32,
    )?;
    k.runs(
        x,
        fixed,
        Fma,
        &[paired(Fma, code::FMA_MUL, OPERAND_FIRST)],
        Lane::F32,
    )
}

/// log1p(exp(βx)) / β where βx is at most `threshold`, x above it.
fn softplus(
    k: &mut Kernel,
    x: Run,
    beta: f32,
    threshold: f32,
    out: Lane,
) -> Option<Run> {
    use Unit::{Div, Exp, Mul0};
    let beta = if beta == 0.0 { 1.0 } else { beta };
    let threshold = if threshold == 0.0 { 20.0 } else { threshold };
    let x = k.widen(x)?;
    let w = k.map(
        x,
        &[
            with(Mul0, code::MUL, STREAM_FIRST, beta),
            alone(Exp, code::EXP),
        ],
        Lane::F32,
    )?;
    let y = log1p(k, w)?;
    let y = if beta == 1.0 {
        y
    } else {
        k.map(y, &[with(Div, code::DIV, STREAM_FIRST, beta)], Lane::F32)?
    };
    let above = k.compare(
        x,
        (
            compare_word(true, 3),
            Scalar::Bits(f32_bits(threshold / beta)),
        ),
        &[
            op(
                Unit::And,
                scalar_mode(code::LOGIC, STREAM_FIRST),
                Scalar::Bits(0),
            ),
            choice(Unit::Or, Scalar::Bits(u32::MAX), Scalar::Bits(0)),
        ],
        Lane::I32,
    )?;
    blend(k, above, Value::Run(x), Value::Run(y), out)
}

/// `b ^ (m & (a ^ b))`: a where the mask is set, b elsewhere, bit for bit.
fn blend(k: &mut Kernel, m: Run, a: Value, b: Value, out: Lane) -> Option<Run> {
    use Unit::{And, Xor};
    let logic = |_: Unit| -> u64 { scalar_mode(code::LOGIC, STREAM_FIRST) };
    // t = a ^ b.
    let t = match (a, b) {
        (Value::Run(a), Value::Run(b)) => {
            let (a, b) = (k.widen(a)?, k.widen(b)?);
            k.runs(
                a,
                b,
                Xor,
                &[paired(Xor, code::LOGIC, STREAM_FIRST)],
                Lane::I32,
            )?
        }
        (Value::Run(a), Value::Scalar(b)) => {
            let a = k.widen(a)?;
            k.map(a, &[op(Xor, logic(Xor), b)], Lane::I32)?
        }
        (Value::Scalar(a), Value::Run(b)) => {
            let b = k.widen(b)?;
            k.map(b, &[op(Xor, logic(Xor), a)], Lane::I32)?
        }
        _ => return None,
    };
    let u = k.runs(
        m,
        t,
        And,
        &[paired(And, code::LOGIC, STREAM_FIRST)],
        Lane::I32,
    )?;
    match b {
        Value::Run(b) => {
            let b = k.widen(b)?;
            let b = if b.lane == Lane::I32 {
                b
            } else {
                Run {
                    lane: Lane::I32,
                    ..b
                }
            };
            k.runs(b, u, Xor, &[paired(Xor, code::LOGIC, STREAM_FIRST)], out)
        }
        Value::Scalar(b) => k.map(u, &[op(Xor, logic(Xor), b)], out),
        _ => None,
    }
}

/// The kernel of one form or chain of forms: its Mains over the slices'
/// runs, the input runs it reads (by port) and each output run with its
/// port and 32-bit half.
struct Built {
    kernel: Kernel,
    inputs: Vec<Loads>,
    outputs: Vec<(usize, Run, Option<u32>)>,
}

/// A binary floating map of two runs: `a ∘ b`, `alpha` scaling b.
fn binary_runs(
    k: &mut Kernel,
    binary: operator::Binary,
    a: Run,
    b: Run,
    alpha: f32,
    out: Lane,
) -> Option<Run> {
    use Unit::{ClipAdd, ClipMax, ClipMin, Exp, Fma, Fpu, Mul0};
    use operator::Binary;
    Some(match binary {
        Binary::Add if alpha == 1.0 => k.runs(
            a,
            b,
            ClipAdd,
            &[paired(ClipAdd, code::CLIP_ADD, OPERAND_FIRST)],
            out,
        )?,
        // a + α·b: b streams through the product, a joins at Clip Add.
        Binary::Add => k.runs(
            a,
            b,
            ClipAdd,
            &[
                with(Mul0, code::MUL, STREAM_FIRST, alpha),
                paired(ClipAdd, code::CLIP_ADD, OPERAND_FIRST),
            ],
            out,
        )?,
        Binary::Sub if alpha == 1.0 => {
            k.runs(b, a, Fma, &[paired(Fma, code::FMA_SUB, STREAM_FIRST)], out)?
        }
        Binary::Sub => k.runs(
            a,
            b,
            ClipAdd,
            &[
                with(Mul0, code::MUL, STREAM_FIRST, -alpha),
                paired(ClipAdd, code::CLIP_ADD, OPERAND_FIRST),
            ],
            out,
        )?,
        Binary::Mul => k.runs(
            a,
            b,
            Fma,
            &[paired(Fma, code::FMA_MUL, OPERAND_FIRST)],
            out,
        )?,
        Binary::Div => {
            k.runs(b, a, Fpu, &[paired(Fpu, code::FPU_DIV, STREAM_FIRST)], out)?
        }
        Binary::Max => k.runs(
            a,
            b,
            ClipMax,
            &[paired(ClipMax, code::CLIP_MAX, OPERAND_FIRST)],
            out,
        )?,
        Binary::Min => k.runs(
            a,
            b,
            ClipMin,
            &[paired(ClipMin, code::CLIP_MIN, OPERAND_FIRST)],
            out,
        )?,
        // floor(a / b).
        Binary::FloorDivide => {
            let quotient = k.runs(
                b,
                a,
                Fpu,
                &[paired(Fpu, code::FPU_DIV, STREAM_FIRST)],
                Lane::F32,
            )?;
            step_to(k, quotient, true, out)?
        }
        // a - floor(a / b) · b: the sign of b, as the reference's modulo.
        Binary::Remainder => {
            let quotient = k.runs(
                b,
                a,
                Fpu,
                &[paired(Fpu, code::FPU_DIV, STREAM_FIRST)],
                Lane::F32,
            )?;
            let whole = step_to(k, quotient, true, Lane::F32)?;
            reduce(k, a, whole, Value::Run(b), out)?
        }
        Binary::Atan2 => atan2(k, a, b, out)?,
        // exp(b · log a): b writes Mul0's register file, a streams.
        Binary::Pow => k.runs(
            b,
            a,
            Fma,
            &[
                alone(Fpu, code::FPU_LOG),
                paired(Fma, code::FMA_MUL, OPERAND_FIRST),
                alone(Exp, code::EXP),
            ],
            out,
        )?,
        _ => return None,
    })
}

/// Ternary rows keep each intermediate in FP32, matching the row's
/// rounding points; the last pass writes the operand's output encoding.
fn ternary_runs(
    k: &mut Kernel,
    operation: operator::Ternary,
    a: Run,
    b: Run,
    c: Run,
    scale: f32,
    out: Lane,
) -> Option<Run> {
    use operator::{Binary, Ternary};
    let (a, b, c) = (k.widen(a)?, k.widen(b)?, k.widen(c)?);
    match operation {
        Ternary::MulAdd | Ternary::MulDiv => {
            let scaled = if scale == 1.0 {
                a
            } else {
                k.map(
                    a,
                    &[with(Unit::Mul0, code::MUL, STREAM_FIRST, scale)],
                    Lane::F32,
                )?
            };
            let binary = if operation == Ternary::MulAdd {
                Binary::Mul
            } else {
                Binary::Div
            };
            let combined = binary_runs(k, binary, scaled, b, 1.0, Lane::F32)?;
            binary_runs(k, Binary::Add, c, combined, 1.0, out)
        }
        Ternary::Lerp => {
            let span = binary_runs(k, Binary::Sub, b, a, 1.0, Lane::F32)?;
            let part = binary_runs(k, Binary::Mul, c, span, 1.0, Lane::F32)?;
            let forward = binary_runs(k, Binary::Add, a, part, 1.0, Lane::F32)?;
            let remainder = scalar_binary(
                k,
                Binary::Sub,
                Scalar::Bits(f32_bits(1.0)),
                c,
                Lane::F32,
            )?;
            let part =
                binary_runs(k, Binary::Mul, span, remainder, 1.0, Lane::F32)?;
            let backward =
                binary_runs(k, Binary::Sub, b, part, 1.0, Lane::F32)?;
            let magnitude = k.map(
                c,
                &[op(
                    Unit::And,
                    scalar_mode(code::LOGIC, STREAM_FIRST),
                    Scalar::Bits(0x7fff_ffff),
                )],
                Lane::F32,
            )?;
            let choose = k.compare(
                magnitude,
                (compare_word(true, 2), Scalar::Bits(f32_bits(0.5))),
                &[
                    op(
                        Unit::And,
                        scalar_mode(code::LOGIC, STREAM_FIRST),
                        Scalar::Bits(0),
                    ),
                    choice(Unit::Or, Scalar::Bits(u32::MAX), Scalar::Bits(0)),
                ],
                Lane::I32,
            )?;
            blend(k, choose, Value::Run(forward), Value::Run(backward), out)
        }
        Ternary::Clamp => {
            // Ordered choices preserve the first operand at equal bounds,
            // including the sign of zero.
            let mut low = a;
            for (left, right, first) in [(a, b, true), (c, a, false)] {
                let (left, right) =
                    if first { (left, right) } else { (left, low) };
                let difference =
                    binary_runs(k, Binary::Sub, left, right, 1.0, Lane::F32)?;
                let choose = k.compare(
                    difference,
                    (compare_word(true, 2), Scalar::Bits(0)),
                    &[
                        op(
                            Unit::And,
                            scalar_mode(code::LOGIC, STREAM_FIRST),
                            Scalar::Bits(0),
                        ),
                        choice(
                            Unit::Or,
                            Scalar::Bits(u32::MAX),
                            Scalar::Bits(0),
                        ),
                    ],
                    Lane::I32,
                )?;
                let (yes, otherwise) = if first { (b, a) } else { (c, low) };
                low = blend(
                    k,
                    choose,
                    Value::Run(yes),
                    Value::Run(otherwise),
                    Lane::F32,
                )?;
            }
            let mut nan = None;
            for value in [a, b, c] {
                let magnitude = k.map(
                    value,
                    &[op(
                        Unit::And,
                        scalar_mode(code::LOGIC, STREAM_FIRST),
                        Scalar::Bits(0x7fff_ffff),
                    )],
                    Lane::I32,
                )?;
                let mask = k.compare(
                    magnitude,
                    (compare_word(false, 3), Scalar::Bits(0x7f80_0000)),
                    &[
                        op(
                            Unit::And,
                            scalar_mode(code::LOGIC, STREAM_FIRST),
                            Scalar::Bits(0),
                        ),
                        choice(
                            Unit::Or,
                            Scalar::Bits(u32::MAX),
                            Scalar::Bits(0),
                        ),
                    ],
                    Lane::I32,
                )?;
                nan = Some(match nan {
                    None => mask,
                    Some(previous) => k.runs(
                        previous,
                        mask,
                        Unit::Or,
                        &[paired(Unit::Or, code::LOGIC, STREAM_FIRST)],
                        Lane::I32,
                    )?,
                });
            }
            blend(
                k,
                nan?,
                Value::Scalar(Scalar::Bits(0x7fc0_0000)),
                Value::Run(low),
                out,
            )
        }
        Ternary::Fma => None,
    }
}

/// a - q · b of a whole q of at most 12 significant bits, each product
/// exact: b splits into its high 12 bits and the rest (Veltkamp), and a
/// takes the two products in turn.
fn reduce(k: &mut Kernel, a: Run, q: Run, b: Value, out: Lane) -> Option<Run> {
    use Unit::{And, Fma, Mul0};
    let a = k.widen(a)?;
    match b {
        Value::Scalar(Scalar::Bits(bits)) => {
            let low =
                f32::from_bits(bits) - f32::from_bits(bits & VELTKAMP_HIGH);
            let rest = k.runs(
                a,
                q,
                Fma,
                &[
                    op(
                        Mul0,
                        scalar_mode(code::MUL, STREAM_FIRST),
                        Scalar::Bits(bits & VELTKAMP_HIGH),
                    ),
                    paired(Fma, code::FMA_SUB, OPERAND_FIRST),
                ],
                Lane::F32,
            )?;
            k.runs(
                rest,
                q,
                Fma,
                &[
                    with(Mul0, code::MUL, STREAM_FIRST, low),
                    paired(Fma, code::FMA_SUB, OPERAND_FIRST),
                ],
                out,
            )
        }
        Value::Scalar(s) => {
            let b = spread_scalar(k, a, s)?;
            reduce(k, a, q, Value::Run(b), out)
        }
        Value::Run(b) => {
            let b = k.widen(b)?;
            let high = k.map(
                b,
                &[op(
                    And,
                    scalar_mode(code::LOGIC, STREAM_FIRST),
                    Scalar::Bits(VELTKAMP_HIGH),
                )],
                Lane::F32,
            )?;
            let low = k.runs(
                high,
                b,
                Fma,
                &[paired(Fma, code::FMA_SUB, STREAM_FIRST)],
                Lane::F32,
            )?;
            let product = k.runs(
                high,
                q,
                Fma,
                &[paired(Fma, code::FMA_MUL, OPERAND_FIRST)],
                Lane::F32,
            )?;
            let rest = k.runs(
                product,
                a,
                Fma,
                &[paired(Fma, code::FMA_SUB, STREAM_FIRST)],
                Lane::F32,
            )?;
            let product = k.runs(
                low,
                q,
                Fma,
                &[paired(Fma, code::FMA_MUL, OPERAND_FIRST)],
                Lane::F32,
            )?;
            k.runs(
                product,
                rest,
                Fma,
                &[paired(Fma, code::FMA_SUB, STREAM_FIRST)],
                out,
            )
        }
        _ => None,
    }
}

/// atan2(y, x): t = min(|y|, |x|) / max(|y|, |x|, 2^-126) reduced to
/// |t'| <= tan(π/8) by t' = (t - 1) / (t + 1) and π/4, the odd polynomial
/// of Cephes' atanf in t'², then π/2 - a where |y| > |x|, π - a where x's
/// sign bit is set, and y's sign bit on the angle.
fn atan2(k: &mut Kernel, y: Run, x: Run, out: Lane) -> Option<Run> {
    use Unit::{And, ClipAdd, ClipMax, ClipMin, Fma, Fpu, Mul0, Or, Rshift};
    let magnitude = |k: &mut Kernel, v: Run| {
        k.map(
            v,
            &[op(
                And,
                scalar_mode(code::LOGIC, STREAM_FIRST),
                Scalar::Bits(0x7fff_ffff),
            )],
            Lane::F32,
        )
    };
    let (ay, ax) = (magnitude(k, y)?, magnitude(k, x)?);
    // ClipMax takes one operation a pass: the floor in a pass of its own.
    let big = k.runs(
        ay,
        ax,
        ClipMax,
        &[paired(ClipMax, code::CLIP_MAX, OPERAND_FIRST)],
        Lane::F32,
    )?;
    let big = k.map(
        big,
        &[with(
            ClipMax,
            code::CLIP_MAX,
            STREAM_FIRST,
            f32::MIN_POSITIVE,
        )],
        Lane::F32,
    )?;
    let small = k.runs(
        ay,
        ax,
        ClipMin,
        &[paired(ClipMin, code::CLIP_MIN, OPERAND_FIRST)],
        Lane::F32,
    )?;
    let t = k.runs(
        big,
        small,
        Fpu,
        &[paired(Fpu, code::FPU_DIV, STREAM_FIRST)],
        Lane::F32,
    )?;
    let reduce = (compare_word(true, 3), Scalar::Bits(f32_bits(TAN_PI_8)));
    // t' = 1 - 2 / (t + 1) where t > tan(π/8).
    let reduced = k.compare(
        t,
        reduce,
        &[
            bits(Fma, when_mode(code::FMA_ADD, STREAM_FIRST, 1), 1.0),
            bits(Fpu, when_mode(code::FPU_DIV, OPERAND_FIRST, 1), 2.0),
            bits(Mul0, when_mode(code::MUL, STREAM_FIRST, 1), -1.0),
            bits(ClipAdd, when_mode(code::CLIP_ADD, STREAM_FIRST, 1), 1.0),
        ],
        Lane::F32,
    )?;
    let offset = k.compare(
        t,
        reduce,
        &[
            op(And, scalar_mode(code::LOGIC, STREAM_FIRST), Scalar::Bits(0)),
            choice(
                Or,
                Scalar::Bits(f32_bits(core::f32::consts::FRAC_PI_4)),
                Scalar::Bits(0),
            ),
        ],
        Lane::F32,
    )?;
    let z = k.ring(
        reduced,
        Mul0,
        &[ringed(Mul0, code::MUL, OPERAND_FIRST)],
        Lane::F32,
    )?;
    let mut p = k.map(
        z,
        &[
            with(Mul0, code::MUL, STREAM_FIRST, 8.053_744_5e-2),
            with(Fma, code::FMA_ADD, STREAM_FIRST, -1.387_768_6e-1),
        ],
        Lane::F32,
    )?;
    for c in [1.997_771_1e-1, -3.333_295e-1] {
        p = k.runs(
            z,
            p,
            Fma,
            &[
                paired(Fma, code::FMA_MUL, OPERAND_FIRST),
                with(ClipAdd, code::CLIP_ADD, STREAM_FIRST, c),
            ],
            Lane::F32,
        )?;
    }
    let zp = k.runs(
        z,
        p,
        Fma,
        &[paired(Fma, code::FMA_MUL, OPERAND_FIRST)],
        Lane::F32,
    )?;
    let tzp = k.runs(
        reduced,
        zp,
        Fma,
        &[paired(Fma, code::FMA_MUL, OPERAND_FIRST)],
        Lane::F32,
    )?;
    let angle = k.runs(
        reduced,
        tzp,
        ClipAdd,
        &[paired(ClipAdd, code::CLIP_ADD, OPERAND_FIRST)],
        Lane::F32,
    )?;
    let angle = k.runs(
        offset,
        angle,
        ClipAdd,
        &[paired(ClipAdd, code::CLIP_ADD, OPERAND_FIRST)],
        Lane::F32,
    )?;
    // a + s · (c - 2a) for s in {0, 1}: the reflection where s is set.
    let reflect = |k: &mut Kernel, a: Run, s: Run, c: f32| -> Option<Run> {
        let v = k.map(
            a,
            &[
                with(Mul0, code::MUL, STREAM_FIRST, -2.0),
                with(ClipAdd, code::CLIP_ADD, STREAM_FIRST, c),
            ],
            Lane::F32,
        )?;
        let u = k.runs(
            s,
            v,
            Fma,
            &[paired(Fma, code::FMA_MUL, OPERAND_FIRST)],
            Lane::F32,
        )?;
        k.runs(
            u,
            a,
            ClipAdd,
            &[paired(ClipAdd, code::CLIP_ADD, OPERAND_FIRST)],
            Lane::F32,
        )
    };
    let d = k.runs(
        ax,
        ay,
        Fma,
        &[paired(Fma, code::FMA_SUB, STREAM_FIRST)],
        Lane::F32,
    )?;
    let steep = k.compare(
        d,
        (compare_word(true, 3), Scalar::Bits(0)),
        &[
            op(And, scalar_mode(code::LOGIC, STREAM_FIRST), Scalar::Bits(0)),
            choice(Or, Scalar::Bits(f32_bits(1.0)), Scalar::Bits(0)),
        ],
        Lane::F32,
    )?;
    let angle = reflect(k, angle, steep, core::f32::consts::FRAC_PI_2)?;
    // x's sign bit as 0.0 or 1.0.
    let negative = k.pass(
        x,
        Operand::None,
        &[
            op(
                And,
                scalar_mode(code::LOGIC, STREAM_FIRST),
                Scalar::Bits(0x8000_0000),
            ),
            op(Rshift, scalar_mode(1, STREAM_FIRST), Scalar::Bits(31)),
        ],
        Extra {
            compare: None,
            convert: (WHOLE, 0),
        },
        Lane::F32,
    )?;
    let angle = reflect(k, angle, negative, core::f32::consts::PI)?;
    signed(k, y, angle, out)
}

/// A binary floating map of a run and a scalar: `a ∘ s`.
fn binary_scalar(
    k: &mut Kernel,
    binary: operator::Binary,
    a: Run,
    s: Scalar,
    alpha: f32,
    out: Lane,
) -> Option<Run> {
    use Unit::{ClipMax, ClipMin, Exp, Fma, Fpu, Mul0};
    use operator::Binary;
    if alpha != 1.0 && !matches!(binary, Binary::Add | Binary::Sub) {
        return None;
    }
    let scaled = |k: &mut Kernel, code: u64| -> Option<Run> {
        if alpha == 1.0 {
            return k.map(
                a,
                &[op(Fma, scalar_mode(code, STREAM_FIRST), s)],
                out,
            );
        }
        // a ± α·s: α·s enters as the product's scalar, then the sum.
        let Scalar::Bits(bits) = s else { return None };
        let value = f32::from_bits(bits) * alpha;
        k.map(a, &[with(Fma, code, STREAM_FIRST, value)], out)
    };
    Some(match binary {
        Binary::Add => scaled(k, code::FMA_ADD)?,
        Binary::Sub => scaled(k, code::FMA_SUB)?,
        Binary::Mul => {
            k.map(a, &[op(Mul0, scalar_mode(code::MUL, STREAM_FIRST), s)], out)?
        }
        Binary::Div => k.map(
            a,
            &[op(Fpu, scalar_mode(code::FPU_DIV, STREAM_FIRST), s)],
            out,
        )?,
        Binary::Max => k.map(
            a,
            &[op(ClipMax, scalar_mode(code::CLIP_MAX, STREAM_FIRST), s)],
            out,
        )?,
        Binary::Min => k.map(
            a,
            &[op(ClipMin, scalar_mode(code::CLIP_MIN, STREAM_FIRST), s)],
            out,
        )?,
        Binary::Atan2 => {
            let x = spread_scalar(k, a, s)?;
            atan2(k, a, x, out)?
        }
        Binary::FloorDivide => {
            let quotient = k.map(
                a,
                &[op(Fpu, scalar_mode(code::FPU_DIV, STREAM_FIRST), s)],
                Lane::F32,
            )?;
            step_to(k, quotient, true, out)?
        }
        Binary::Remainder => {
            let quotient = k.map(
                a,
                &[op(Fpu, scalar_mode(code::FPU_DIV, STREAM_FIRST), s)],
                Lane::F32,
            )?;
            let whole = step_to(k, quotient, true, Lane::F32)?;
            reduce(k, a, whole, Value::Scalar(s), out)?
        }
        Binary::Pow => match s {
            Scalar::Bits(bits) if f32::from_bits(bits) == 2.0 => {
                k.ring(a, Mul0, &[ringed(Mul0, code::MUL, OPERAND_FIRST)], out)?
            }
            _ => k.map(
                a,
                &[
                    alone(Fpu, code::FPU_LOG),
                    op(Mul0, scalar_mode(code::MUL, STREAM_FIRST), s),
                    alone(Exp, code::EXP),
                ],
                out,
            )?,
        },
        _ => return None,
    })
}

/// A run of the scalar `s` over every lane of `like`'s block: the AND
/// clears the lanes, the OR writes the scalar's bits.
fn spread_scalar(k: &mut Kernel, like: Run, s: Scalar) -> Option<Run> {
    let like = k.widen(like)?;
    k.map(
        like,
        &[
            op(
                Unit::And,
                scalar_mode(code::LOGIC, STREAM_FIRST),
                Scalar::Bits(0),
            ),
            op(Unit::Or, scalar_mode(code::LOGIC, STREAM_FIRST), s),
        ],
        Lane::F32,
    )
}

/// A scalar and a run: `s ∘ b`.
fn scalar_binary(
    k: &mut Kernel,
    binary: operator::Binary,
    s: Scalar,
    b: Run,
    out: Lane,
) -> Option<Run> {
    use Unit::{ClipMax, ClipMin, Fma, Fpu, Mul0};
    use operator::Binary;
    Some(match binary {
        Binary::Add => k.map(
            b,
            &[op(Fma, scalar_mode(code::FMA_ADD, STREAM_FIRST), s)],
            out,
        )?,
        Binary::Sub => k.map(
            b,
            &[op(Fma, scalar_mode(code::FMA_SUB, OPERAND_FIRST), s)],
            out,
        )?,
        Binary::Mul => {
            k.map(b, &[op(Mul0, scalar_mode(code::MUL, STREAM_FIRST), s)], out)?
        }
        Binary::Div => k.map(
            b,
            &[op(Fpu, scalar_mode(code::FPU_DIV, OPERAND_FIRST), s)],
            out,
        )?,
        Binary::Max => k.map(
            b,
            &[op(ClipMax, scalar_mode(code::CLIP_MAX, STREAM_FIRST), s)],
            out,
        )?,
        Binary::Min => k.map(
            b,
            &[op(ClipMin, scalar_mode(code::CLIP_MIN, STREAM_FIRST), s)],
            out,
        )?,
        Binary::Atan2 => {
            let y = spread_scalar(k, b, s)?;
            atan2(k, y, b, out)?
        }
        _ => return None,
    })
}

/// The gate's activation as a floating run of lane `out`: SiLU (β, the gate
/// clamped above at `g_max`), the GELUs, the sigmoid, ReLU, the identity.
fn activation(
    k: &mut Kernel,
    gate: Run,
    act: u64,
    beta: f32,
    g_max: f64,
    out: Lane,
) -> Option<Run> {
    use Unit::{ClipMax, ClipMin, Fpu, Mul0, Mul1};
    use operator::Activation;
    let gate = if g_max.is_nan() {
        gate
    } else {
        k.map(
            gate,
            &[with(ClipMin, code::CLIP_MIN, STREAM_FIRST, g_max as f32)],
            Lane::F32,
        )?
    };
    Some(match Activation::from_word(act)? {
        Activation::Silu if beta == 1.0 => k.ring(
            gate,
            Mul0,
            &[
                alone(Fpu, code::FPU_SIGMOID),
                ringed(Mul0, code::MUL, OPERAND_FIRST),
            ],
            out,
        )?,
        Activation::Silu => k.ring(
            gate,
            Mul1,
            &[
                with(Mul0, code::MUL, STREAM_FIRST, beta),
                alone(Fpu, code::FPU_SIGMOID),
                ringed(Mul1, code::MUL, OPERAND_FIRST),
            ],
            out,
        )?,
        Activation::GeluErf => unary_chain(
            k,
            gate,
            operator::Unary::GeluErf.word(),
            0.0,
            0.0,
            out,
        )?,
        Activation::GeluTanh => unary_chain(
            k,
            gate,
            operator::Unary::GeluTanh.word(),
            0.0,
            0.0,
            out,
        )?,
        Activation::Sigmoid => {
            k.map(gate, &[alone(Fpu, code::FPU_SIGMOID)], out)?
        }
        Activation::Relu => k.map(
            gate,
            &[with(ClipMax, code::CLIP_MAX, STREAM_FIRST, 0.0)],
            out,
        )?,
        Activation::Identity if out == Lane::F32 => k.widen(gate)?,
        Activation::Identity => k.map(gate, &[], out)?,
    })
}

/// The FP32 value one ULP above (`up`) or below the finite `bits`; next to
/// zero the smallest normal, the units flushing subnormals to zero.
fn adjacent(bits: u32, up: bool) -> u32 {
    let value = f32::from_bits(bits);
    if value == 0.0 {
        return if up { 0x0080_0000 } else { 0x8080_0000 };
    }
    let towards = (value > 0.0) == up;
    if towards { bits + 1 } else { bits - 1 }
}

/// x ∘ s of a comparison into 0/1 (integers) or 0.0/1.0 (floats).
fn compare_scalar(
    k: &mut Kernel,
    binary: operator::Binary,
    x: Run,
    s: Scalar,
    out: Lane,
) -> Option<Run> {
    use operator::Binary;
    let floating = !x.lane.integral();
    let (one, zero) = if out.integral() {
        (1, 0)
    } else {
        (f32_bits(1.0), 0)
    };
    // (comparator, threshold, inverted): ≤ and ≥ of a constant compare
    // against its neighbour; of a run-time value, the negated strict order.
    let (comparator, threshold, inverted) = match (binary, s) {
        (Binary::Eq, _) => (1, s, false),
        (Binary::Ne, _) => (1, s, true),
        (Binary::Lt, _) => (2, s, false),
        (Binary::Gt, _) => (3, s, false),
        (Binary::Le, Scalar::Bits(bits))
            if floating && f32::from_bits(bits).is_finite() =>
        {
            (2, Scalar::Bits(adjacent(bits, true)), false)
        }
        (Binary::Le, Scalar::Bits(bits))
            if !floating && bits as i32 != i32::MAX =>
        {
            (2, Scalar::Bits(bits.wrapping_add(1)), false)
        }
        (Binary::Le, _) => (3, s, true),
        (Binary::Ge, Scalar::Bits(bits))
            if floating && f32::from_bits(bits).is_finite() =>
        {
            (3, Scalar::Bits(adjacent(bits, false)), false)
        }
        (Binary::Ge, Scalar::Bits(bits))
            if !floating && bits as i32 != i32::MIN =>
        {
            (3, Scalar::Bits(bits.wrapping_sub(1)), false)
        }
        (Binary::Ge, _) => (2, s, true),
        _ => return None,
    };
    let (chosen, otherwise) = if inverted { (zero, one) } else { (one, zero) };
    k.compare(
        x,
        (compare_word(floating, comparator), threshold),
        &[
            op(
                Unit::And,
                scalar_mode(code::LOGIC, STREAM_FIRST),
                Scalar::Bits(0),
            ),
            choice(Unit::Or, Scalar::Bits(chosen), Scalar::Bits(otherwise)),
        ],
        out,
    )
}

/// An integer map of two runs or a run and a scalar: the FXP and Logic units.
fn integer_binary(
    k: &mut Kernel,
    binary: operator::Binary,
    a: Run,
    b: Value,
    out: Lane,
) -> Option<Run> {
    use Unit::{And, FxpAdd, FxpMul, Or, Xor};
    use operator::Binary;
    // (unit, operation, b writes the register file first).
    let (unit, code, swapped) = match binary {
        Binary::Add => (FxpAdd, 1, false),
        Binary::Sub => (FxpAdd, 3, true),
        Binary::Mul => (FxpMul, 2, false),
        Binary::And => (And, code::LOGIC, false),
        Binary::Or => (Or, code::LOGIC, false),
        Binary::Xor => (Xor, code::LOGIC, false),
        Binary::ShiftLeft | Binary::ShiftRight => {
            return shift(k, binary == Binary::ShiftLeft, a, b, out);
        }
        _ => return None,
    };
    Some(match b {
        Value::Run(b) => {
            let (a, b) = (k.widen(a)?, k.widen(b)?);
            if swapped {
                k.runs(b, a, unit, &[paired(unit, code, STREAM_FIRST)], out)?
            } else {
                k.runs(a, b, unit, &[paired(unit, code, OPERAND_FIRST)], out)?
            }
        }
        Value::Scalar(b) => {
            k.map(a, &[op(unit, scalar_mode(code, STREAM_FIRST), b)], out)?
        }
        _ => return None,
    })
}

/// `a << b` or `a >> b` (arithmetic) as the reference shifts the widened
/// integer by `b & 63` and keeps the low word: the units shift by the low
/// five bits; past 31 the left shift clears the lane and the right shift
/// takes 31.
fn shift(
    k: &mut Kernel,
    left: bool,
    a: Run,
    b: Value,
    out: Lane,
) -> Option<Run> {
    use Unit::{And, FxpAdd, Lshift, Or, Rshift};
    let logic = scalar_mode(code::LOGIC, STREAM_FIRST);
    let a = k.widen(a)?;
    match b {
        Value::Scalar(Scalar::Bits(bits)) => {
            let amount = bits & 63;
            match (left, amount > 31) {
                (true, true) => {
                    k.map(a, &[op(And, logic, Scalar::Bits(0))], out)
                }
                (true, false) => {
                    k.map(a, &[op(Lshift, logic, Scalar::Bits(amount))], out)
                }
                (false, _) => k.map(
                    a,
                    &[op(
                        Rshift,
                        scalar_mode(2, STREAM_FIRST),
                        Scalar::Bits(amount.min(31)),
                    )],
                    out,
                ),
            }
        }
        Value::Run(b) => {
            let b = k.widen(b)?;
            if left {
                // keep = bit 5 of b ? 0 : all ones.
                let keep = k.map(
                    b,
                    &[
                        op(And, logic, Scalar::Bits(32)),
                        op(
                            Rshift,
                            scalar_mode(1, STREAM_FIRST),
                            Scalar::Bits(5),
                        ),
                        op(
                            FxpAdd,
                            scalar_mode(1, STREAM_FIRST),
                            Scalar::Bits(u32::MAX),
                        ),
                    ],
                    Lane::I32,
                )?;
                let shifted = k.runs(
                    b,
                    a,
                    Lshift,
                    &[paired(Lshift, code::LOGIC, STREAM_FIRST)],
                    Lane::I32,
                )?;
                k.runs(
                    keep,
                    shifted,
                    And,
                    &[paired(And, code::LOGIC, STREAM_FIRST)],
                    out,
                )
            } else {
                // b | (bit 5 of b ? 31 : 0): the low five bits 31 past 31.
                let fill = k.map(
                    b,
                    &[
                        op(Lshift, logic, Scalar::Bits(26)),
                        op(
                            Rshift,
                            scalar_mode(2, STREAM_FIRST),
                            Scalar::Bits(31),
                        ),
                        op(And, logic, Scalar::Bits(31)),
                    ],
                    Lane::I32,
                )?;
                let amount = k.runs(
                    b,
                    fill,
                    Or,
                    &[paired(Or, code::LOGIC, STREAM_FIRST)],
                    Lane::I32,
                )?;
                k.runs(
                    amount,
                    a,
                    Rshift,
                    &[paired(Rshift, 2, STREAM_FIRST)],
                    out,
                )
            }
        }
        _ => None,
    }
}

/// FP32 of the FP64 value in 32-bit halves: |h| = the exponent rebased and
/// the high 20 fraction bits (exact in FP32), l = the low 31 fraction bits
/// as FP32 times 2^(e - 1074), the sum |h| + l rounded once; exponents
/// below 897 answer ±0, above 1150 ±inf, 2047 with a fraction NaN.
fn narrow64(k: &mut Kernel, low: Run, high: Run) -> Option<Run> {
    use Unit::{And, ClipAdd, Fma, FxpAdd, FxpLshift, Lshift, Or, Rshift, Xor};
    let logic = scalar_mode(code::LOGIC, STREAM_FIRST);
    let magnitude = k.map(
        high,
        &[op(And, logic, Scalar::Bits(0x7fff_ffff))],
        Lane::I32,
    )?;
    // |h| bits: (|hi| << 3) - (896 << 23).
    let whole = k.map(
        magnitude,
        &[
            op(Lshift, logic, Scalar::Bits(3)),
            op(
                FxpAdd,
                scalar_mode(3, STREAM_FIRST),
                Scalar::Bits(896 << 23),
            ),
        ],
        Lane::F32,
    )?;
    // 2^(e - 1074) where e >= 948, else 0.
    let scale = k.compare(
        magnitude,
        (compare_word(false, 2), Scalar::Bits(948 << 20)),
        &[
            op(
                And,
                when_mode(code::LOGIC, STREAM_FIRST, 1),
                Scalar::Bits(0),
            ),
            op(Rshift, when_mode(1, STREAM_FIRST, 0), Scalar::Bits(20)),
            op(FxpAdd, when_mode(3, STREAM_FIRST, 0), Scalar::Bits(947)),
            op(FxpLshift, when_mode(2, STREAM_FIRST, 0), Scalar::Bits(23)),
        ],
        Lane::F32,
    )?;
    let fraction = k.pass(
        low,
        Operand::None,
        &[op(Rshift, scalar_mode(1, STREAM_FIRST), Scalar::Bits(1))],
        Extra {
            compare: None,
            convert: (WHOLE, 0),
        },
        Lane::F32,
    )?;
    let tail = k.runs(
        scale,
        fraction,
        Fma,
        &[paired(Fma, code::FMA_MUL, OPERAND_FIRST)],
        Lane::F32,
    )?;
    let sum = k.runs(
        whole,
        tail,
        ClipAdd,
        &[paired(ClipAdd, code::CLIP_ADD, OPERAND_FIRST)],
        Lane::I32,
    )?;
    // Masks of the exponent ranges: below 897, above 1150, NaN.
    let range = |k: &mut Kernel, comparator: u32, bound: u32| {
        k.compare(
            magnitude,
            (compare_word(false, comparator), Scalar::Bits(bound)),
            &[
                op(And, logic, Scalar::Bits(0)),
                choice(Or, Scalar::Bits(u32::MAX), Scalar::Bits(0)),
            ],
            Lane::I32,
        )
    };
    let tiny = range(k, 2, 897 << 20)?;
    let huge = range(k, 3, (1151 << 20) - 1)?;
    let nan = range(k, 3, 0x7ff0_0000)?;
    // sum & ~(tiny | huge), then | (huge & inf) | (nan & quiet bit).
    let cleared = k.runs(
        tiny,
        huge,
        Or,
        &[
            paired(Or, code::LOGIC, STREAM_FIRST),
            op(Xor, logic, Scalar::Bits(u32::MAX)),
        ],
        Lane::I32,
    )?;
    let kept = k.runs(
        cleared,
        sum,
        And,
        &[paired(And, code::LOGIC, STREAM_FIRST)],
        Lane::I32,
    )?;
    let infinite = k.map(
        huge,
        &[op(And, logic, Scalar::Bits(0x7f80_0000))],
        Lane::I32,
    )?;
    let kept = k.runs(
        infinite,
        kept,
        Or,
        &[paired(Or, code::LOGIC, STREAM_FIRST)],
        Lane::I32,
    )?;
    let quiet =
        k.map(nan, &[op(And, logic, Scalar::Bits(0x0040_0000))], Lane::I32)?;
    let kept = k.runs(
        quiet,
        kept,
        Or,
        &[paired(Or, code::LOGIC, STREAM_FIRST)],
        Lane::I32,
    )?;
    // The sign bit of hi.
    let sign = k.map(
        high,
        &[op(And, logic, Scalar::Bits(0x8000_0000))],
        Lane::I32,
    )?;
    k.runs(
        sign,
        kept,
        Or,
        &[paired(Or, code::LOGIC, STREAM_FIRST)],
        Lane::F32,
    )
}

/// The float of a 64-bit integer in 32-bit halves: v = h'·2^32 + l with l
/// the low word as a signed integer and h' the high word plus l's sign
/// bit, each converted and the two summed; exact below 2^31 in magnitude.
fn float64(k: &mut Kernel, low: Run, high: Run, out: Lane) -> Option<Run> {
    use Unit::{ClipAdd, FxpAdd, Mul0, Rshift};
    let carry = k.map(
        low,
        &[op(Rshift, scalar_mode(1, STREAM_FIRST), Scalar::Bits(31))],
        Lane::I32,
    )?;
    let upper = k.runs_with(
        carry,
        high,
        FxpAdd,
        &[
            paired(FxpAdd, 1, STREAM_FIRST),
            with(Mul0, code::MUL, STREAM_FIRST, 4_294_967_296.0),
        ],
        Extra {
            compare: None,
            convert: (WHOLE, 0),
        },
        Lane::F32,
    )?;
    let lower = k.pass(
        low,
        Operand::None,
        &[],
        Extra {
            compare: None,
            convert: (WHOLE, 0),
        },
        Lane::F32,
    )?;
    k.runs(
        lower,
        upper,
        ClipAdd,
        &[paired(ClipAdd, code::CLIP_ADD, OPERAND_FIRST)],
        out,
    )
}

/// a ∘ b of 64-bit integers into 0/1 (0.0/1.0 for a float output): order by
/// the sign of the 64-bit difference (exact while |a - b| < 2^63),
/// equality by its two words.
fn wide_compare(
    k: &mut Kernel,
    binary: operator::Binary,
    a: Value,
    b: Value,
    out: Lane,
) -> Option<Run> {
    use Unit::{Or, Rshift, Xor};
    use operator::Binary;
    let like = match (a, b) {
        (Value::Wide(low, _), _) | (_, Value::Wide(low, _)) => low,
        _ => return None,
    };
    // Equality with a constant: both words of `x ^ c` zero, their OR
    // compared with zero.
    if let (
        Binary::Eq | Binary::Ne,
        Value::Wide(low, high),
        Value::WideScalar(Scalar::Bits(c_low), Scalar::Bits(c_high)),
    )
    | (
        Binary::Eq | Binary::Ne,
        Value::WideScalar(Scalar::Bits(c_low), Scalar::Bits(c_high)),
        Value::Wide(low, high),
    ) = (binary, a, b)
    {
        let logic = scalar_mode(code::LOGIC, STREAM_FIRST);
        let mut word = |run: Run, bits: u32| {
            if bits == 0 {
                Some(run)
            } else {
                k.map(run, &[op(Xor, logic, Scalar::Bits(bits))], Lane::I32)
            }
        };
        let (low, high) = (word(low, c_low)?, word(high, c_high)?);
        let either = k.runs(
            low,
            high,
            Or,
            &[paired(Or, code::LOGIC, STREAM_FIRST)],
            Lane::I32,
        )?;
        return compare_scalar(k, binary, either, Scalar::Bits(0), out);
    }
    let mut halves = |v: Value| -> Option<(Run, Run)> {
        match v {
            Value::Wide(low, high) => Some((low, high)),
            Value::WideScalar(low, high) => {
                let (low, high) = (
                    spread_scalar(k, like, low)?,
                    spread_scalar(k, like, high)?,
                );
                Some((
                    Run {
                        lane: Lane::I32,
                        ..low
                    },
                    Run {
                        lane: Lane::I32,
                        ..high
                    },
                ))
            }
            _ => None,
        }
    };
    // (b - a in place of a - b, the answer negated).
    let (swap, negated) = match binary {
        Binary::Lt | Binary::Eq => (false, false),
        Binary::Gt => (true, false),
        Binary::Le => (true, true),
        Binary::Ge | Binary::Ne => (false, true),
        _ => return None,
    };
    let (x, y) = if swap { (b, a) } else { (a, b) };
    let x = halves(x)?;
    let y = match y {
        Value::Wide(..) => y,
        _ => {
            let (low, high) = halves(y)?;
            Value::Wide(low, high)
        }
    };
    let (low, high) = wide_sum(k, x, y, true)?;
    let logic = scalar_mode(code::LOGIC, STREAM_FIRST);
    let flip = if negated { 1 } else { 0 };
    let truth = match binary {
        // 1 where both words of x - y are zero.
        Binary::Eq | Binary::Ne => {
            let either = k.runs(
                low,
                high,
                Or,
                &[paired(Or, code::LOGIC, STREAM_FIRST)],
                Lane::I32,
            )?;
            return compare_scalar(
                k,
                if negated { Binary::Ne } else { Binary::Eq },
                either,
                Scalar::Bits(0),
                out,
            );
        }
        // The sign bit of the high word: x < y.
        _ => k.map(
            high,
            &[
                op(Rshift, scalar_mode(1, STREAM_FIRST), Scalar::Bits(31)),
                op(Xor, logic, Scalar::Bits(flip)),
            ],
            Lane::I32,
        )?,
    };
    if out.integral() {
        k.map(truth, &[], out)
    } else {
        k.pass(
            truth,
            Operand::None,
            &[],
            Extra {
                compare: None,
                convert: (WHOLE, 0),
            },
            out,
        )
    }
}

/// The two halves of `a ± b` over 64-bit integers: the low words' sum and
/// its carry (borrow) into the high words, from the low words' bits.
fn wide_sum(
    k: &mut Kernel,
    a: (Run, Run),
    b: Value,
    subtract: bool,
) -> Option<(Run, Run)> {
    use Unit::{And, FxpAdd, Or, Rshift, Xor};
    let logic = scalar_mode(code::LOGIC, STREAM_FIRST);
    // FXP Add: 1 wrapping sum, 3 wrapping difference.
    let code = if subtract { 3 } else { 1 };
    let (a_low, a_high) = a;
    // One binary step of the low or high words against b's half.
    let step = |k: &mut Kernel,
                run: Run,
                b: Value,
                high: bool,
                unit: Unit,
                code: u64|
     -> Option<Run> {
        match b {
            Value::Wide(low, upper) => k.runs(
                if high { upper } else { low },
                run,
                unit,
                &[paired(unit, code, STREAM_FIRST)],
                Lane::I32,
            ),
            Value::WideScalar(low, upper) => k.map(
                run,
                &[op(
                    unit,
                    scalar_mode(code, STREAM_FIRST),
                    if high { upper } else { low },
                )],
                Lane::I32,
            ),
            _ => None,
        }
    };
    let low = step(k, a_low, b, false, FxpAdd, code)?;
    let carry = if subtract {
        // borrow = (~a & b) | (~(a ^ b) & d), bit 31.
        let flipped =
            k.map(a_low, &[op(Xor, logic, Scalar::Bits(u32::MAX))], Lane::I32)?;
        let first = step(k, flipped, b, false, And, code::LOGIC)?;
        let differs = step(k, a_low, b, false, Xor, code::LOGIC)?;
        let second = k.runs(
            low,
            differs,
            And,
            &[
                op(Xor, logic, Scalar::Bits(u32::MAX)),
                paired(And, code::LOGIC, STREAM_FIRST),
            ],
            Lane::I32,
        )?;
        k.runs(
            first,
            second,
            Or,
            &[
                paired(Or, code::LOGIC, STREAM_FIRST),
                op(Rshift, scalar_mode(1, STREAM_FIRST), Scalar::Bits(31)),
            ],
            Lane::I32,
        )?
    } else {
        // carry = (a & b) | ((a | b) & ~s), bit 31.
        let both = step(k, a_low, b, false, And, code::LOGIC)?;
        let either = step(k, a_low, b, false, Or, code::LOGIC)?;
        let cleared = k.runs(
            either,
            low,
            And,
            &[
                op(Xor, logic, Scalar::Bits(u32::MAX)),
                paired(And, code::LOGIC, STREAM_FIRST),
            ],
            Lane::I32,
        )?;
        k.runs(
            both,
            cleared,
            Or,
            &[
                paired(Or, code::LOGIC, STREAM_FIRST),
                op(Rshift, scalar_mode(1, STREAM_FIRST), Scalar::Bits(31)),
            ],
            Lane::I32,
        )?
    };
    let high = step(k, a_high, b, true, FxpAdd, code)?;
    let high = k.runs(
        carry,
        high,
        FxpAdd,
        &[paired(FxpAdd, code, STREAM_FIRST)],
        Lane::I32,
    )?;
    Some((low, high))
}

/// `(low, high) · 2^s` of 64-bit words: the low words shift left, their top
/// `s` bits join the high words shifted left.
fn wide_shift_left(
    k: &mut Kernel,
    (low, high): (Run, Run),
    s: u32,
) -> Option<(Run, Run)> {
    use Unit::{And, Lshift, Or, Rshift};
    let logic = scalar_mode(code::LOGIC, STREAM_FIRST);
    match s {
        0 => Some((k.map(low, &[], Lane::I32)?, k.map(high, &[], Lane::I32)?)),
        1..=31 => {
            let shifted =
                k.map(low, &[op(Lshift, logic, Scalar::Bits(s))], Lane::I32)?;
            let spill = k.map(
                low,
                &[op(
                    Rshift,
                    scalar_mode(1, STREAM_FIRST),
                    Scalar::Bits(32 - s),
                )],
                Lane::I32,
            )?;
            let raised =
                k.map(high, &[op(Lshift, logic, Scalar::Bits(s))], Lane::I32)?;
            let joined = k.runs(
                spill,
                raised,
                Or,
                &[paired(Or, code::LOGIC, STREAM_FIRST)],
                Lane::I32,
            )?;
            Some((shifted, joined))
        }
        32..=63 => {
            let cleared =
                k.map(low, &[op(And, logic, Scalar::Bits(0))], Lane::I32)?;
            let raised = k.map(
                low,
                &[op(Lshift, logic, Scalar::Bits(s - 32))],
                Lane::I32,
            )?;
            Some((cleared, raised))
        }
        _ => None,
    }
}

fn build(shape: &Shape, walk: &Walk, split: &Split) -> Option<Built> {
    let mut kernel = Kernel::new(split.block);
    let count = walk.ports.len();
    let ports = (0..count).collect::<Vec<_>>();
    let mut inputs = vec![Vec::new(); count - 1];
    let mut given = vec![None; count];
    let mut outputs = compute_row(
        &mut kernel,
        shape,
        walk,
        split,
        &ports,
        &mut inputs,
        &mut given,
    )?;
    // An I64 output of `JOINED_ELEMENTS` elements a PE or more joins its
    // halves in slice SRAM and leaves as whole elements: each half alone
    // writes four-byte fragments into HBM.
    let rest: u64 = split.slice_axes(walk)[1..].iter().product();
    if let [(low, Some(0)), (high, Some(1))] = *outputs.as_slice()
        && !kernel.steps.is_empty()
        && split.share * rest * split.block >= JOINED_ELEMENTS
        && let Some(joined) = kernel.join(low, high)
    {
        outputs = vec![(joined, Some(BOTH_HALVES))];
    }
    Some(Built {
        kernel,
        inputs,
        outputs: outputs
            .into_iter()
            .map(|(run, half)| (count - 1, run, half))
            .collect(),
    })
}

/// One row's passes in `kernel`: its operand slots are the walk's ports
/// `ports` (inputs, then the output), each input the value `given` holds for
/// its port, else loaded here (its loads into `inputs`, its value into
/// `given`). Answers the output runs and their 32-bit halves.
fn compute_row(
    kernel: &mut Kernel,
    shape: &Shape,
    walk: &Walk,
    split: &Split,
    ports: &[usize],
    inputs: &mut [Loads],
    given: &mut [Option<Value>],
) -> Option<Vec<(Run, Option<u32>)>> {
    use operator::{Binary, Unary};
    let row = shape.row;
    let mut k = std::mem::replace(kernel, Kernel::new(1));
    let count = ports.len();
    let output_port = walk.ports[ports[count - 1]];
    let out_lane = match output_port.encoding {
        Encoding::I64 => Lane::I32,
        encoding => lane(encoding)?,
    };
    let boolean = output_port.encoding == Encoding::Bool8;
    // Input runs, or scalars for uniform inputs a DMA writes into a scalar
    // word.
    let mut values = Vec::with_capacity(count - 1);
    for (index, &joint) in ports.iter().enumerate().take(count - 1) {
        if let Some(value) = given.get(joint).copied().flatten() {
            values.push(value);
            continue;
        }
        let port = walk.ports[joint];
        // The stream operand stays a run: index 0, but for a binary map
        // whose right operand is a run.
        let streams = index == 0
            && !(row == Opcode::MapBinary
                && count == 3
                && !walk.uniform(ports[1]));
        if matches!(port.encoding, Encoding::I64 | Encoding::F64) {
            // Two runs of 32-bit halves, or two scalar words.
            let value = if walk.uniform(joint) && !streams {
                Value::WideScalar(
                    Scalar::Half(joint, 0),
                    Scalar::Half(joint, 1),
                )
            } else {
                let (low, mut loads) = load(
                    &mut k,
                    walk,
                    split,
                    joint,
                    Lane::I32,
                    Some(0),
                    false,
                )?;
                let (high, more) = load(
                    &mut k,
                    walk,
                    split,
                    joint,
                    Lane::I32,
                    Some(1),
                    false,
                )?;
                loads.extend(more);
                *inputs.get_mut(joint)? = loads;
                Value::Wide(low, high)
            };
            values.push(value);
            *given.get_mut(joint)? = Some(value);
            continue;
        }
        let lane = lane(port.encoding)?;
        let value = if walk.uniform(joint)
            && matches!(port.encoding, Encoding::F32 | Encoding::Bf16)
            && !matches!(row, Opcode::Gated | Opcode::MapTernary)
            && !streams
        {
            Value::Scalar(Scalar::Port(joint))
        } else {
            let repeat = split.block > 8 && split.constant(walk, joint);
            let (run, loads) =
                load(&mut k, walk, split, joint, lane, None, repeat)?;
            *inputs.get_mut(joint)? = loads;
            Value::Run(run)
        };
        values.push(value);
        *given.get_mut(joint)? = Some(value);
    }
    let wide_out = output_port.encoding == Encoding::I64;
    let first_input = walk.ports[ports[0]].encoding;
    let attribute = |index: usize| shape.attribute(index);
    let real = |index: usize| f64::from_bits(shape.attribute(index));
    let output = match row {
        Opcode::Convert if first_input == Encoding::I64 => {
            let Value::Wide(low, high) = values[0] else {
                return None;
            };
            if out_lane.integral() {
                return None;
            }
            float64(&mut k, low, high, out_lane)?
        }
        Opcode::Convert if first_input == Encoding::F64 => {
            let Value::Wide(low, high) = values[0] else {
                return None;
            };
            if out_lane != Lane::F32 {
                return None;
            }
            narrow64(&mut k, low, high)?
        }
        // A 64-bit integer of a 32-bit run: the low word the integer (an
        // FP32 rounded to nearest even), the high word its sign.
        Opcode::Convert if wide_out => {
            let Value::Run(x) = values[0] else {
                return None;
            };
            let low = if x.lane.integral() {
                k.widen(x)?
            } else {
                k.integers(x, Lane::I32)?
            };
            let high = k.map(
                low,
                &[op(
                    Unit::Rshift,
                    scalar_mode(2, STREAM_FIRST),
                    Scalar::Bits(31),
                )],
                Lane::I32,
            )?;
            *kernel = k;
            return Some(vec![(low, Some(0)), (high, Some(1))]);
        }
        Opcode::Convert => {
            let Value::Run(x) = values[0] else {
                return None;
            };
            match (x.lane.integral(), out_lane.integral()) {
                (false, false) => k.map(x, &[], out_lane)?,
                (true, false) => k.pass(
                    x,
                    Operand::None,
                    &[],
                    Extra {
                        compare: None,
                        convert: (WHOLE, 0),
                    },
                    out_lane,
                )?,
                (_, true) if boolean => k.truth(x, out_lane)?,
                (false, true) => k.integers(x, out_lane)?,
                (true, true) => k.map(x, &[], out_lane)?,
            }
        }
        Opcode::MapUnary => {
            let Value::Run(x) = values[0] else {
                return None;
            };
            let unary = Unary::from_word(attribute(0))?;
            match (x.lane.integral(), unary) {
                // Logical negation: 1 where x is zero (0.0/1.0 for floats).
                (_, Unary::Not) => {
                    let (one, zero) = if out_lane.integral() {
                        (1, 0)
                    } else {
                        (f32_bits(1.0), 0)
                    };
                    k.compare(
                        x,
                        (compare_word(!x.lane.integral(), 1), Scalar::Bits(0)),
                        &[
                            op(
                                Unit::And,
                                scalar_mode(code::LOGIC, STREAM_FIRST),
                                Scalar::Bits(0),
                            ),
                            choice(
                                Unit::Or,
                                Scalar::Bits(one),
                                Scalar::Bits(zero),
                            ),
                        ],
                        out_lane,
                    )?
                }
                (false, _) if !out_lane.integral() => unary_chain(
                    &mut k,
                    x,
                    attribute(0),
                    real(1),
                    real(2),
                    out_lane,
                )?,
                (true, Unary::Identity) if out_lane.integral() => {
                    k.map(x, &[], out_lane)?
                }
                // -x = ~x + 1, two's complement.
                (true, Unary::Neg) if out_lane.integral() => k.map(
                    x,
                    &[
                        op(
                            Unit::Xor,
                            scalar_mode(code::LOGIC, STREAM_FIRST),
                            Scalar::Bits(u32::MAX),
                        ),
                        op(
                            Unit::FxpAdd,
                            scalar_mode(1, STREAM_FIRST),
                            Scalar::Bits(1),
                        ),
                    ],
                    out_lane,
                )?,
                (true, Unary::Abs) if out_lane.integral() => k.compare(
                    x,
                    (compare_word(false, 2), Scalar::Bits(0)),
                    &[
                        op(
                            Unit::Xor,
                            when_mode(code::LOGIC, STREAM_FIRST, 1),
                            Scalar::Bits(u32::MAX),
                        ),
                        op(
                            Unit::FxpAdd,
                            when_mode(1, STREAM_FIRST, 1),
                            Scalar::Bits(1),
                        ),
                    ],
                    out_lane,
                )?,
                _ => return None,
            }
        }
        // Comparisons of 64-bit integers.
        Opcode::MapBinary
            if matches!(values[0], Value::Wide(..) | Value::WideScalar(..))
                && !wide_out =>
        {
            let binary = Binary::from_word(attribute(0))?;
            let b = match shape.operand(1) {
                Some(_) => values[1],
                None => {
                    let constant = real(1) as i64;
                    Value::WideScalar(
                        Scalar::Bits(constant as u32),
                        Scalar::Bits((constant >> 32) as u32),
                    )
                }
            };
            wide_compare(&mut k, binary, values[0], b, out_lane)?
        }
        Opcode::MapBinary if wide_out => {
            let binary = Binary::from_word(attribute(0))?;
            if attribute(2) != 0 && real(2) != 1.0 {
                return None;
            }
            let Value::Wide(low, high) = values[0] else {
                return None;
            };
            let b = match shape.operand(1) {
                Some(_) => values[1],
                None => {
                    let constant = real(1) as i64;
                    Value::WideScalar(
                        Scalar::Bits(constant as u32),
                        Scalar::Bits((constant >> 32) as u32),
                    )
                }
            };
            // A product by a constant 2^s: the 64-bit left shift by s.
            if binary == Binary::Mul {
                let Value::WideScalar(
                    Scalar::Bits(low_bits),
                    Scalar::Bits(high_bits),
                ) = b
                else {
                    return None;
                };
                let constant = u64::from(high_bits) << 32 | u64::from(low_bits);
                if !constant.is_power_of_two() {
                    return None;
                }
                let (low, high) = wide_shift_left(
                    &mut k,
                    (low, high),
                    constant.trailing_zeros(),
                )?;
                *kernel = k;
                return Some(vec![(low, Some(0)), (high, Some(1))]);
            }
            let subtract = match binary {
                Binary::Add => false,
                Binary::Sub => true,
                _ => return None,
            };
            let (low, high) = wide_sum(&mut k, (low, high), b, subtract)?;
            *kernel = k;
            return Some(vec![(low, Some(0)), (high, Some(1))]);
        }
        Opcode::MapBinary => {
            let binary = Binary::from_word(attribute(0))?;
            let alpha = if attribute(2) == 0 {
                1.0
            } else {
                real(2) as f32
            };
            let a = values[0];
            // The right operand: the run, the uniform port, or the constant.
            let integral = matches!(a, Value::Run(run) if run.lane.integral());
            let b = match shape.operand(1) {
                Some(_) => values[1],
                None if integral => {
                    Value::Scalar(Scalar::Bits(real(1) as i64 as u32))
                }
                None => Value::Scalar(Scalar::Bits(f32_bits(real(1) as f32))),
            };
            let comparison = matches!(
                binary,
                Binary::Eq
                    | Binary::Ne
                    | Binary::Lt
                    | Binary::Le
                    | Binary::Gt
                    | Binary::Ge
            );
            match (a, b) {
                (Value::Run(a), b) if comparison => match b {
                    Value::Scalar(s) => {
                        compare_scalar(&mut k, binary, a, s, out_lane)?
                    }
                    // a ∘ b as (a - b) ∘ 0.
                    Value::Run(b) => {
                        let (code, unit) = if integral {
                            (3, Unit::FxpAdd)
                        } else {
                            (code::FMA_SUB, Unit::Fma)
                        };
                        let (a, b) = (k.widen(a)?, k.widen(b)?);
                        let lane = if integral { Lane::I32 } else { Lane::F32 };
                        let difference = k.runs(
                            b,
                            a,
                            unit,
                            &[paired(unit, code, STREAM_FIRST)],
                            lane,
                        )?;
                        compare_scalar(
                            &mut k,
                            binary,
                            difference,
                            Scalar::Bits(0),
                            out_lane,
                        )?
                    }
                    _ => return None,
                },
                (Value::Run(a), b)
                    if integral && alpha == 1.0 && out_lane.integral() =>
                {
                    integer_binary(&mut k, binary, a, b, out_lane)?
                }
                (Value::Run(a), Value::Run(b)) if !integral => {
                    binary_runs(&mut k, binary, a, b, alpha, out_lane)?
                }
                (Value::Run(a), Value::Scalar(s)) if !integral => {
                    binary_scalar(&mut k, binary, a, s, alpha, out_lane)?
                }
                (Value::Scalar(s), Value::Run(b))
                    if alpha == 1.0 && !b.lane.integral() =>
                {
                    scalar_binary(&mut k, binary, s, b, out_lane)?
                }
                _ => return None,
            }
        }
        Opcode::MapTernary => {
            let (Value::Run(a), Value::Run(b), Value::Run(c)) =
                (values[0], values[1], values[2])
            else {
                return None;
            };
            if a.lane.integral()
                || b.lane.integral()
                || c.lane.integral()
                || out_lane.integral()
            {
                return None;
            }
            let operation = operator::Ternary::from_word(attribute(0))?;
            let scale = if attribute(1) == 0 { 1.0 } else { real(1) };
            if matches!(
                operation,
                operator::Ternary::MulAdd | operator::Ternary::MulDiv
            ) && f64::from(scale as f32) != scale
            {
                return None;
            }
            ternary_runs(&mut k, operation, a, b, c, scale as f32, out_lane)?
        }
        // y = c ? a : b.
        Opcode::Select => {
            let Value::Run(c) = values[0] else {
                return None;
            };
            let truth = (compare_word(!c.lane.integral(), 1), Scalar::Bits(0));
            match (values[1], values[2]) {
                // One pass: the OR takes b where c is zero, a elsewhere.
                (Value::Scalar(a), Value::Scalar(b)) => k.compare(
                    c,
                    truth,
                    &[
                        op(
                            Unit::And,
                            scalar_mode(code::LOGIC, STREAM_FIRST),
                            Scalar::Bits(0),
                        ),
                        choice(Unit::Or, b, a),
                    ],
                    out_lane,
                )?,
                (a, b) => {
                    let m = k.compare(
                        c,
                        truth,
                        &[
                            op(
                                Unit::And,
                                scalar_mode(code::LOGIC, STREAM_FIRST),
                                Scalar::Bits(0),
                            ),
                            choice(
                                Unit::Or,
                                Scalar::Bits(0),
                                Scalar::Bits(u32::MAX),
                            ),
                        ],
                        Lane::I32,
                    )?;
                    blend(&mut k, m, a, b, out_lane)?
                }
            }
        }
        Opcode::Gated => {
            let (Value::Run(gate), Value::Run(up)) = (values[0], values[1])
            else {
                return None;
            };
            if gate.lane.integral() || up.lane.integral() || out_lane.integral()
            {
                return None;
            }
            let beta = if attribute(1) == 0 {
                1.0
            } else {
                real(1) as f32
            };
            let (u_min, u_max, offset) = (real(3), real(4), real(5));
            // The activation commits in the output's lane ahead of the
            // product, as the gated Mains of the official tasks commit it.
            let activated = activation(
                &mut k,
                gate,
                attribute(0),
                beta,
                real(2),
                out_lane,
            )?;
            // The up operand: clamped and offset where the row names it, on
            // the first run's chunks of the alternating-run FMA Main, as the
            // supplied mid task's Main 1121 clips the up run ahead of its FMA
            // by the gated value.
            let mut ops = Vec::new();
            if !u_min.is_nan() {
                ops.push(with(
                    Unit::ClipMax,
                    code::CLIP_MAX,
                    STREAM_FIRST,
                    u_min as f32,
                ));
            }
            if !u_max.is_nan() {
                ops.push(with(
                    Unit::ClipMin,
                    code::CLIP_MIN,
                    STREAM_FIRST,
                    u_max as f32,
                ));
            }
            if offset != 0.0 {
                ops.push(with(
                    Unit::ClipAdd,
                    code::CLIP_ADD,
                    STREAM_FIRST,
                    offset as f32,
                ));
            }
            let up = if ops.is_empty() { k.widen(up)? } else { up };
            for op in &mut ops {
                op.mode = first_only(op.mode);
            }
            ops.push(paired(Unit::Fma, code::FMA_MUL, OPERAND_FIRST));
            k.runs(up, activated, Unit::Fma, &ops, out_lane)?
        }
        _ => return None,
    };
    if wide_out {
        return None;
    }
    *kernel = k;
    Some(vec![(output, None)])
}

// ---------------------------------------------------------------------------
// Plans.
// ---------------------------------------------------------------------------

/// One command of a plan's schedule.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Command {
    /// The SRAM page table into its SFRs.
    Setup,
    /// One DMA_W of transfer group `group` (a descriptor per fused PE) under
    /// `tag`.
    Dma { group: usize, tag: u16 },
    /// WAIT on DMA tag `tag`.
    Wait(u16),
    /// LOADSFR of Main `step`.
    Load(usize),
    /// SETSFR of the alternating runs' branch word of Main `step`.
    Branch(usize),
    /// EXEC of the loaded Main and its WAIT.
    Exec,
}

/// The static schedule of one elementwise form.
#[derive(Clone, Debug)]
pub(crate) struct Plan {
    transfers: Vec<Transfer>,
    /// Transfers of one DMA_W, by fused PE.
    groups: Vec<Vec<usize>>,
    steps: Vec<Step>,
    commands: Vec<Command>,
    /// HBM scratch bytes of the repeated elements' patterns.
    scratch: u64,
}

impl Plan {}

/// The operand slots of an elementwise row: inputs, then the output.
fn slots(shape: &Shape) -> Option<Vec<usize>> {
    let (inputs, output): (&[usize], usize) = match shape.row {
        Opcode::MapUnary => (&[0], 1),
        Opcode::MapBinary => (&[0, 1], 2),
        Opcode::MapTernary => (&[0, 1, 2], 3),
        Opcode::Select => (&[0, 1, 2], 3),
        Opcode::Gated => (&[0, 1], 2),
        Opcode::Convert => (&[0], 1),
        _ => return None,
    };
    let mut found: Vec<usize> = inputs
        .iter()
        .copied()
        .filter(|&slot| shape.operand(slot).is_some())
        .collect();
    for &slot in &found {
        let operand = shape.operand(slot)?;
        if operand.role != Role::Read || !operand.plain {
            return None;
        }
    }
    let y = shape.operand(output)?;
    if y.role != Role::Write || !y.plain {
        return None;
    }
    // Slots past the named operands hold scales: none here.
    for slot in 0..shape.operands.len() {
        if !inputs.contains(&slot)
            && slot != output
            && shape.operand(slot).is_some()
        {
            return None;
        }
    }
    found.push(output);
    Some(found)
}

/// The plan of one row over `pes` fused PEs, or nothing for a form the
/// vector units leave to the row's call.
fn plan_shape(shape: &Shape, pes: u8) -> Option<Plan> {
    let row = shape.row;
    if row == Opcode::Convert
        && shape.operand(0)?.encoding == shape.operand(1)?.encoding
    {
        return None;
    }
    let slots = slots(shape)?;
    let last = slots.len() - 1;
    let ports: Vec<Port> = slots
        .iter()
        .enumerate()
        .map(|(index, &slot)| {
            shape.operand(slot).map(|operand| Port {
                slot,
                encoding: operand.encoding,
                output: index == last,
                place: operand.place,
            })
        })
        .collect::<Option<_>>()?;
    let walk = walk(shape, &ports)?;
    let pes = usize::from(pes).clamp(1, MAX_PES);
    // The cheapest split the slices' SRAM and the tags hold.
    splits(&walk, pes)
        .into_iter()
        .take(SPLIT_TRIES)
        .find_map(|split| {
            let built = build(shape, &walk, &split)?;
            plan_built(&walk, split, built, false)
        })
}

/// The plan of a kernel over the split `split` of its walk: the input loads
/// on tags of their own, the Mains, each output run back to its port; the
/// output transfers of `disjoint` outputs (no two touch one byte) run side
/// by side, any other in order.
fn plan_built(
    walk: &Walk,
    split: Split,
    built: Built,
    disjoint: bool,
) -> Option<Plan> {
    let mut transfers = Vec::new();
    let mut groups = Vec::new();
    let mut commands = vec![Command::Setup];
    let mut tag = 0_u16;
    let mut next_tag = || {
        tag += 1;
        tag
    };
    // Inputs: one DMA_W per port over the PEs.
    let mut input_tags = Vec::new();
    let mut scratch = 0;
    let slices = split.slice_axes(walk).iter().product::<u64>();
    for (index, runs) in built.inputs.iter().enumerate() {
        for &(run, half, parity) in runs {
            // Narrow or repeated loads go through scratch.
            let stages = if parity.is_none()
                && route(walk, &split, index, run, half)? == Route::Scratch
            {
                let bytes = if half.is_some() {
                    4
                } else {
                    u64::from(run.lane.bytes())
                };
                let chunk = if run.repeat {
                    WORD_PAIR as u64
                } else {
                    split.block * bytes
                };
                let offset = scratch;
                scratch += slices * chunk.next_multiple_of(FLIT);
                vec![Staging::Gather(offset), Staging::Spread(offset)]
            } else {
                vec![Staging::Direct]
            };
            for (position, &staging) in stages.iter().enumerate() {
                let mut group = Vec::new();
                for pe in 0..split.pes {
                    group.push(transfers.len());
                    transfers.push(transfer(
                        walk,
                        &split,
                        index,
                        pe,
                        (run, half, parity),
                        staging,
                    )?);
                }
                let t = next_tag();
                commands.push(Command::Dma {
                    group: groups.len(),
                    tag: t,
                });
                groups.push(group);
                if position + 1 < stages.len() {
                    commands.push(Command::Wait(t));
                } else {
                    input_tags.push(t);
                }
            }
        }
    }
    let steps = built.kernel.steps;
    let moves = built.kernel.moves;
    for (position, step) in steps.iter().enumerate() {
        // Word moves into the Main's runs of eight-byte words.
        let mut move_tags = Vec::new();
        for &held in moves.iter().filter(|held| held.step == position) {
            let mut group = Vec::new();
            for pe in 0..split.pes {
                group.push(transfers.len());
                transfers.push(word_move(walk, &split, pe, held)?);
            }
            let t = next_tag();
            commands.push(Command::Dma {
                group: groups.len(),
                tag: t,
            });
            groups.push(group);
            move_tags.push(t);
        }
        commands.extend(move_tags.into_iter().map(Command::Wait));
        // Uniform ports' elements into the Main's scalar words.
        for &(port, half, field) in &step.runtime {
            let t = next_tag();
            commands.push(Command::Dma {
                group: groups.len(),
                tag: t,
            });
            groups.push(vec![transfers.len()]);
            transfers.push(scalar_transfer(walk, port, half, position, field)?);
            commands.push(Command::Wait(t));
        }
        commands.push(Command::Load(position));
        if matches!(step.spec.operand, Operand::Runs { .. }) {
            commands.push(Command::Branch(position));
        }
        if position == 0 {
            commands.extend(input_tags.iter().map(|&t| Command::Wait(t)));
        }
        commands.push(Command::Exec);
    }
    let mut output_tags = Vec::new();
    for &(port, run, half) in &built.outputs {
        let mut group = Vec::new();
        for pe in 0..split.pes {
            group.push(transfers.len());
            transfers.push(transfer(
                walk,
                &split,
                port,
                pe,
                (run, half, None),
                Staging::Direct,
            )?);
        }
        let t = next_tag();
        commands.push(Command::Dma {
            group: groups.len(),
            tag: t,
        });
        groups.push(group);
        if disjoint {
            output_tags.push(t);
        } else {
            commands.push(Command::Wait(t));
        }
    }
    commands.extend(output_tags.into_iter().map(Command::Wait));
    if tag > 31 {
        return None;
    }
    Some(Plan {
        transfers,
        groups,
        steps,
        commands,
        scratch,
    })
}

/// The Main image of step `step`, 1344 bytes.
fn image(step: &Step) -> Result<Vec<u8>, String> {
    let mut image = lane_main(&step.spec)?.bytes().to_vec();
    image.resize(1344, 0);
    Ok(image)
}

/// Compiles one elementwise row into the stage's unit commands: Main
/// images and DMA descriptors as blocks, the plan's commands with their
/// cells. Answers `Ok(false)` for a form outside the vector units' rules.
pub(crate) fn program(
    form: &Form,
    unit: &mut Schedule,
) -> Result<bool, String> {
    let shape = Shape::of_form(form);
    let (plan, pieces, shifts) = match plan_shape(&shape, unit.pes()) {
        Some(plan) => (plan, 1, vec![0; shape.operands.len()]),
        None => match pieces(&shape, unit.pes()) {
            Some(pieced) => pieced,
            None => return Ok(false),
        },
    };
    let ports = form
        .operands
        .iter()
        .map(|view| view.map(|view| view.at))
        .collect::<Vec<_>>();
    emit(&plan, unit, &ports, pieces, &shifts)?;
    Ok(true)
}

/// Compiles a chain of elementwise rows ([`chain_length`]) as one kernel:
/// every row's passes over one walk of the rows' index space, each input
/// loaded once, an input a chain row ahead of it writes read from that
/// row's run in slice SRAM, the output of every row that `live` names back
/// to its place; the output of any other row stays in slice SRAM alone.
/// Answers `Ok(false)` for a chain outside the vector units' rules.
pub(crate) fn chain_program(
    forms: &[Form],
    live: &[bool],
    unit: &mut Schedule,
) -> Result<bool, String> {
    let Some((plan, ports)) = plan_chain(forms, live, unit.pes()) else {
        return Ok(false);
    };
    let shifts = vec![0; ports.len()];
    emit(&plan, unit, &ports, 1, &shifts)?;
    Ok(true)
}

/// The rows of `forms` from the first that compile as one chain: rows of
/// the vector units over one index space without 64-bit operands, every
/// row past the first naming no run-time index and reading the bytes a
/// chain row ahead of it writes through that row's own output view alone.
pub(crate) fn chain_length(forms: &[Form]) -> usize {
    let (same, overlaps) = (same_view, overlapping_views);
    let mut outputs = Vec::<View>::new();
    for (position, form) in forms.iter().enumerate() {
        let shape = Shape::of_form(form);
        let Some(slots) = slots(&shape) else {
            return position;
        };
        let views = slots
            .iter()
            .filter_map(|&slot| form.operand(slot).copied())
            .collect::<Vec<_>>();
        if views.len() != slots.len()
            || views.iter().any(|view| {
                matches!(view.encoding, Encoding::I64 | Encoding::F64)
            })
        {
            return position;
        }
        let (output, inputs) = views.split_last().unzip();
        let (Some(&output), Some(inputs)) = (output, inputs) else {
            return position;
        };
        if let Some(first) = outputs.first()
            && (output.rank != first.rank
                || output.extents[..output.rank] != first.extents[..first.rank]
                || views.iter().any(|view| view.at.index.is_some())
                || inputs.iter().any(|input| {
                    !outputs.iter().any(|held| same(held, input))
                        && outputs.iter().any(|held| overlaps(held, input))
                }))
        {
            return position;
        }
        outputs.push(output);
    }
    forms.len()
}

/// Whether two views count as sharing a byte: one base, and spans that meet
/// (a run-time index or an unknown span meets every span of its base).
fn overlapping_views(a: &View, b: &View) -> bool {
    if a.at.base != b.at.base {
        return false;
    }
    match (a.span(), b.span()) {
        (Some((a_low, a_bytes)), Some((b_low, b_bytes)))
            if a.at.index.is_none() && b.at.index.is_none() =>
        {
            let a_low = a.at.addend + a_low;
            let b_low = b.at.addend + b_low;
            a_low < b_low + b_bytes as i64 && b_low < a_low + a_bytes as i64
        }
        _ => true,
    }
}

/// Whether two views name the same elements at the same places.
fn same_view(a: &View, b: &View) -> bool {
    a.at == b.at
        && a.encoding == b.encoding
        && a.rank == b.rank
        && a.extents[..a.rank] == b.extents[..b.rank]
        && a.strides[..a.rank] == b.strides[..b.rank]
}

/// Where an input of a chain row comes from: an outside view (its place
/// among the chain's outside views) or the output of a chain row ahead of
/// it.
#[derive(Copy, Clone, Debug)]
enum Source {
    Outside(usize),
    Row(usize),
}

/// The plan of a chain ([`chain_length`]) and each port's address: the
/// distinct inputs from outside the chain first, then every row's output,
/// the last row's output last. The output of a row that `live` names
/// leaves for its place.
fn plan_chain(
    forms: &[Form],
    live: &[bool],
    pes: u8,
) -> Option<(Plan, Vec<Option<Address>>)> {
    let kept = |position: usize| live.get(position).copied().unwrap_or(true);
    let same = same_view;
    let shapes = forms.iter().map(Shape::of_form).collect::<Vec<_>>();
    let mut external = Vec::<View>::new();
    let mut rows = Vec::<(Vec<Source>, View)>::new();
    for (form, shape) in forms.iter().zip(&shapes) {
        let slots = slots(shape)?;
        let (&out, inputs) = slots.split_last()?;
        let mut sources = Vec::with_capacity(inputs.len());
        for &slot in inputs {
            let view = *form.operand(slot)?;
            let source = match rows
                .iter()
                .rposition(|(_, output)| same(output, &view))
            {
                Some(row) => Source::Row(row),
                None => Source::Outside(
                    match external.iter().position(|held| same(held, &view)) {
                        Some(index) => index,
                        None => {
                            external.push(view);
                            external.len() - 1
                        }
                    },
                ),
            };
            sources.push(source);
        }
        rows.push((sources, *form.operand(out)?));
    }
    let outside = external.len();
    let views = external
        .iter()
        .copied()
        .chain(rows.iter().map(|(_, output)| *output))
        .collect::<Vec<_>>();
    let spec = |view: &View| Spec {
        encoding: view.encoding,
        rank: view.rank,
        extents: view.extents,
        strides: view.strides,
        role: view.role,
        plain: true,
        place: place(view),
    };
    let joint = Shape {
        row: forms.first()?.row,
        operands: views.iter().map(|view| Some(spec(view))).collect(),
        attributes: Vec::new(),
    };
    let ports = views
        .iter()
        .enumerate()
        .map(|(slot, view)| Port {
            slot,
            encoding: view.encoding,
            output: slot >= outside,
            place: place(view),
        })
        .collect::<Vec<_>>();
    let walk = walk(&joint, &ports)?;
    // Every output writes distinct elements along every walked axis.
    if (outside..views.len()).any(|index| walk.strides[index].contains(&0)) {
        return None;
    }
    // Outputs no two of which touch one byte leave side by side.
    let written = views[outside..]
        .iter()
        .enumerate()
        .filter(|&(position, _)| kept(position))
        .map(|(_, view)| *view)
        .collect::<Vec<_>>();
    let disjoint = written.iter().enumerate().all(|(index, view)| {
        written[index + 1..]
            .iter()
            .all(|other| !overlapping_views(view, other))
    });
    let pes = usize::from(pes).clamp(1, MAX_PES);
    let plan =
        splits(&walk, pes)
            .into_iter()
            .take(SPLIT_TRIES)
            .find_map(|split| {
                let mut kernel = Kernel::new(split.block);
                let mut inputs = vec![Vec::new(); outside];
                let mut given = vec![None; views.len()];
                let mut outputs = Vec::with_capacity(rows.len());
                for (position, ((sources, _), shape)) in
                    rows.iter().zip(&shapes).enumerate()
                {
                    let mut row_ports = sources
                        .iter()
                        .map(|source| match *source {
                            Source::Outside(index) => index,
                            Source::Row(row) => outside + row,
                        })
                        .collect::<Vec<_>>();
                    row_ports.push(outside + position);
                    let produced = compute_row(
                        &mut kernel,
                        shape,
                        &walk,
                        &split,
                        &row_ports,
                        &mut inputs,
                        &mut given,
                    )?;
                    let [(run, None)] = produced.as_slice() else {
                        return None;
                    };
                    given[outside + position] = Some(Value::Run(*run));
                    if kept(position) {
                        outputs.push((outside + position, *run, None));
                    }
                }
                plan_built(
                    &walk,
                    split,
                    Built {
                        kernel,
                        inputs,
                        outputs,
                    },
                    disjoint,
                )
            })?;
    Some((plan, views.iter().map(|view| Some(view.at)).collect()))
}

/// Writes `plan` into `unit`: its Main images, page table and descriptors as
/// blocks and its commands, port `slot` at `ports[slot]` shifted by
/// `shifts[slot]` bytes a piece.
fn emit(
    plan: &Plan,
    unit: &mut Schedule,
    ports: &[Option<Address>],
    pieces: usize,
    shifts: &[i64],
) -> Result<(), String> {
    let scratch = (plan.scratch > 0).then(|| unit.scratch(plan.scratch));
    let page = unit.block(&sram_page_table(), 64);
    let mut mains = Vec::with_capacity(plan.steps.len());
    for step in &plan.steps {
        mains.push(unit.block(&image(step)?, 256));
    }
    for piece in 0..pieces {
        let address = |end: End| -> Result<Address, String> {
            Ok(match end {
                End::Port { slot, offset } => ports
                    .get(slot)
                    .copied()
                    .flatten()
                    .ok_or("vector plan port")?
                    .offset(offset + shifts[slot] * piece as i64),
                End::Sram(at) => Address::zero(at),
                End::Main { step, offset } => {
                    Address::block(mains[step]).offset(i64::from(offset))
                }
                End::Scratch(at) => {
                    scratch.ok_or("vector plan scratch")?.offset(at as i64)
                }
            })
        };
        let mut descriptors = Vec::with_capacity(plan.transfers.len());
        for transfer in &plan.transfers {
            let d = &transfer.descriptor;
            descriptors.push(unit.dma(&Dma::direct(
                address(transfer.source)?,
                d.source_limits,
                d.source_strides,
                address(transfer.destination)?,
                d.destination_limits,
                d.destination_strides,
            )));
        }
        commands(plan, unit, page, &mains, &descriptors)?;
    }
    Ok(())
}

/// Whether [`program`] compiles `form` over `pes` fused PEs.
pub(crate) fn admits(form: &Form, pes: u8) -> bool {
    let shape = Shape::of_form(form);
    plan_shape(&shape, pes).is_some() || pieces(&shape, pes).is_some()
}

/// Whether [`chain_program`] compiles `forms` with `live` over `pes` fused
/// PEs.
pub(crate) fn chain_admits(forms: &[Form], live: &[bool], pes: u8) -> bool {
    plan_chain(forms, live, pes).is_some()
}

/// A row whose walk outgrows one pass over the slices: equal pieces of the
/// output's outermost axis, each one pass of the same plan; answers the
/// plan, the piece count and each operand's byte shift from one piece to
/// the next.
fn pieces(shape: &Shape, pes: u8) -> Option<(Plan, usize, Vec<i64>)> {
    let output = *slots(shape)?.last()?;
    let y = *shape.operand(output)?;
    let axis = (0..y.rank)
        .filter(|&axis| y.extents[axis] > 1)
        .max_by_key(|&axis| y.strides[axis])?;
    let extent = y.extents[axis];
    for count in
        (2..=extent.min(PIECES_MAX)).filter(|count| extent % count == 0)
    {
        let part = extent / count;
        let mut piece = shape.clone();
        let mut shifts = vec![0_i64; shape.operands.len()];
        let mut whole = true;
        for (slot, operand) in piece.operands.iter_mut().enumerate() {
            let Some(operand) = operand.as_mut() else {
                continue;
            };
            let Some(own) = axis.checked_sub(y.rank - operand.rank) else {
                continue;
            };
            if operand.extents[own] != extent {
                continue;
            }
            operand.extents[own] = part;
            let (per, bytes) = operand.encoding.block();
            let elements = operand.strides[own] * part as i64;
            whole &= elements % per as i64 == 0;
            shifts[slot] = elements / per as i64 * bytes as i64;
            // A piece shifted by part of a word takes `None` as its place.
            if shifts[slot] % 4 != 0 {
                operand.place = None;
            }
        }
        if !whole {
            continue;
        }
        if let Some(plan) = plan_shape(&piece, pes) {
            return Some((plan, count as usize, shifts));
        }
    }
    None
}

/// The plan's commands over its blocks and its descriptors.
fn commands(
    plan: &Plan,
    unit: &mut Schedule,
    page: BlockId,
    mains: &[BlockId],
    descriptors: &[BlockId],
) -> Result<(), String> {
    let empty = Cell::immediate(EMPTY_SLOT);
    for command in &plan.commands {
        match *command {
            Command::Setup => {
                unit.command(
                    TucCommand::imm_to_sfr(0, 1)?,
                    &[Cell::immediate(0x0000_0001_00ff_0030)],
                )?;
                unit.command(
                    TucCommand::registers(4, [0; 4], false)?,
                    &[Cell::at(Address::block(page), LOAD_PAGES)],
                )?;
                unit.command(
                    TucCommand::imm_to_sfr(0, 128)?,
                    &[Cell::immediate(0x0000_0001_00ff_0200)],
                )?;
            }
            Command::Dma { group, tag } => {
                let mut cells = [empty; 4];
                for &member in &plan.groups[group] {
                    let pe = plan.transfers[member].pe;
                    cells[pe] = Cell::at(
                        Address::descriptor(descriptors[member], pe),
                        u64::from(tag) << 40,
                    );
                }
                unit.command(TucCommand::dma_w([0, 1, 2, 3])?, &cells)?;
            }
            Command::Wait(tag) => {
                unit.command(TucCommand::wait(false, 1, tag), &[])?
            }
            Command::Load(step) => unit.command(
                TucCommand::registers(4, [0; 4], false)?,
                &[Cell::at(Address::block(mains[step]), LOAD_MAIN)],
            )?,
            Command::Branch(step) => {
                let Operand::Runs { chunk, .. } = plan.steps[step].spec.operand
                else {
                    continue;
                };
                unit.command(
                    TucCommand::registers(2, [0, 1, 0, 0], false)?,
                    &[
                        Cell::immediate(u64::from(chunk) << 24 | 2),
                        Cell::immediate(BRANCH_SFR),
                    ],
                )?;
            }
            Command::Exec => {
                unit.command(TucCommand::execute(false, 0, EXEC_VECTOR), &[])?;
                unit.command(TucCommand::wait(false, 0, 0), &[])?;
            }
        }
    }
    Ok(())
}
