//! Cross-slice K contraction for K wider than one slice's TRF.
//!
//! Eight consecutive slices form a K group. Slice `8g + j` holds the 16
//! weight channels of group g over K chunk j (`128·u` columns; the last
//! chunk carries zero columns past K) and reads chunk j of every input row.
//! The DPE output of the group meets in the vector route (Main route 11,
//! VRU route mask 7): the group accumulator adds the eight partial packets of
//! one row and delivers the sum to slice `8g + t mod 8`, whose Commit writes
//! it. One DMA gathers each row's channel groups into slice `t mod 8`; a
//! second writes the rows into Y. The core builds descriptors only.

use crate::isa::{Condition, Label, MainSfrImage, RngdAssembler, TucCommand, TucOperand, Width};
use crate::native_matrix::MatrixOutput;

use super::stationary::{self, clear_descriptor, destination_stride, fragment, fused, limit,
    slots, source_stride, Shape};
use super::{cache_lines, globalize, phase_start, phase_stop, preamble, publish_span,
    publish_span_register, region_address, submit, CacheOperation, OUTPUTS, REGION, ROWS,
    SCALAR_BYTES, SLICE_WINDOW, W_BASE, W_STRIDE, X_BASE, X_STRIDE, Y_BASE};

/// Slices per K group and its log2.
const GROUP: u64 = 8;
const LOG_GROUP: u8 = 3;
/// Columns per 256-byte K unit.
const UNIT: u64 = 128;
/// Channels per slice: eight MAC rows of two accumulator entries.
const CHANNELS: u64 = 16;
/// Channels per PE panel: one 16-channel group per K group of 64 slices.
const PANEL_CHANNELS: u64 = CHANNELS * 64 / GROUP;
const MAX_BLOCK_ROWS: u64 = 128;

/// Slice SRAM offsets.
const WEIGHTS: u64 = 0x0_0000;
const GATHER: u64 = 0x1_0000;
const COMMIT: u64 = 0x2_0000;
const INPUT: u64 = 0x2_8000;
const SLICE_STRIDE: u64 = 0x40_0000;
const GROUP_STRIDE: u64 = GROUP * SLICE_STRIDE;

// Frame words in the resident schedule's scalar area (exclusive per call).
const ROW0: u32 = 256;
const BLOCK_ROWS: u32 = 264;
const PANEL_BASE: u32 = 272;
const PE_CHANNELS: u32 = 280;
const GATHER_ROW: u32 = 288;
const Y_ROW: u32 = 296;
const FRAG_X: u32 = 304;
const FRAG_W: u32 = 312;
const ROW_GROUPS: u32 = 320;
const MAIN_COPY: u32 = 328;
const FINAL_A: u32 = 336;
const FINAL_D: u32 = 344;
const FINAL_SPLIT: u32 = 352;
const PANEL_GROUPS: u32 = 360;
/// Source step of one weight channel group: 16 · W_STRIDE.
const W_GROUP_STEP: u32 = 368;
const SL_IN_A: u32 = 384;
const SL_IN_B: u32 = 416;
const SL_W_A: u32 = 448;
const SL_W_B: u32 = 480;
const SL_W_Z: u32 = 512;
const SL_GATHER: u32 = 544;
const SL_FIN_A: u32 = 576;
const SL_FIN_B: u32 = 608;
const SL_IN_Z: u32 = 672;
const SL_IN_P: u32 = 704;

// Region offsets: one 256-byte descriptor per fused PE and kind.
const R_IN_A: u64 = 0x0000;
const R_IN_B: u64 = 0x0400;
const R_W_A: u64 = 0x0800;
const R_W_B: u64 = 0x0c00;
const R_W_Z: u64 = 0x1000;
const R_GATHER: u64 = 0x1400;
const R_FIN_A: u64 = 0x1800;
const R_FIN_B: u64 = 0x1c00;
const R_IN_Z: u64 = 0x2000;
const R_MAIN: u64 = 0x2400;
const R_ZERO: u64 = 0x2a00;
const R_IN_P: u64 = 0x2c00;

const MAIN_BYTES: u64 = 1320;
const B_TRF: u64 = 1536;
const B_BYTES: usize = 1792;

/// Main image patch offsets for the padded block row count.
const FETCH_ROWS: u32 = 0x26;
const FETCH_FLITS: u32 = 0x50;
const ITER_ROWS: u32 = 0xa6;
const COMMIT_ROWS: u32 = 0x112;
const ROUTE_ROWS: u32 = 0x16c;

/// Layout `stationary_forms` bit that runs wide K through this form in
/// place of the split-K core fold.
pub(super) const CROSS: u8 = 16;

/// K chunks of one width: `units` 256-byte units per slice; slices
/// `0..full` carry whole chunks and slice `full` the `rem` remaining units.
#[derive(Clone, Copy)]
struct Chunks {
    units: u64,
    full: u64,
    rem: u64,
}

impl Chunks {
    fn of(columns: u64) -> Option<Self> {
        if columns <= stationary::MAX_K || columns % UNIT != 0 { return None; }
        let total = columns / UNIT;
        let units = total.div_ceil(GROUP);
        let (full, rem) = (total / units, total % units);
        // Every slice of a group carries K columns.
        (units * UNIT <= stationary::MAX_K && full + u64::from(rem > 0) == GROUP)
            .then_some(Self { units, full, rem })
    }
    fn columns(self) -> u64 { self.units * UNIT }
    fn row_bytes(self) -> u64 { 2 * self.columns() }
}

/// Widths the cross-slice form takes: FP32 output, K a whole number of
/// 128-column units in eight chunks of at most 1024 columns.
pub(super) fn admits(columns: u64, output: MatrixOutput) -> bool {
    output == MatrixOutput::F32 && Chunks::of(columns)
        .and_then(|chunks| Shape::of(chunks.columns(), output)).is_some()
}

/// Route-11 Main of one chunk width: the stationary DPE walk, the eight-slice
/// group accumulator and a Commit of `rows / 8` rows per slice. Layout
/// `stationary_forms` bits 5..7 pick the Main variant: 1 sets the fetch
/// network geometry of the supplied DPE Mains (`+0x59 = 8`), 2 routes the
/// reduce unit's cluster IO straight from its input, 3 commits each slice's
/// own packets through route 9, 4 runs route 11 with groups of one slice, 5
/// sends rows `Q·d..Q·d+Q` to group ordinal d.
fn main_template(shape: Shape, output: MatrixOutput, variant: u8)
    -> Result<MainSfrImage, String> {
    let mut sfr = stationary::main_template(shape, output)?;
    if variant == 3 { return Ok(sfr); }
    sfr.set_u8(0x80, 11)?;
    if variant == 1 { sfr.set_u8(0x59, 8)?; }
    // VRU: IO ← DistributeChannel, GACC ← VRU, Reduce ← DataPath.
    sfr.set_u16(0x160, 0x0143)?;
    let (mask, log, route) = match variant {
        4 => (0, 0, [(2_u16, 0_u16), (1, 0), (1, 0)]),
        5 => ((GROUP - 1) as u8, LOG_GROUP, [(2, 0), (1, 0), (GROUP as u16, 1)]),
        // Packet n = e + 2t of the group sum goes to group ordinal t mod 8.
        _ => ((GROUP - 1) as u8, LOG_GROUP, [(2, 0), (GROUP as u16, 1), (1, 0)]),
    };
    sfr.set_u8(0x164, mask)?;
    sfr.set_u8(0x165, log)?;
    for axis in 0..8 {
        let (bound, stride) = route.get(axis).copied().unwrap_or((1, 0));
        sfr.set_u16(0x168 + 2 * axis, bound)?;
        sfr.set_u16(0x178 + 2 * axis, stride)?;
    }
    if variant == 2 {
        sfr.set_u32(0x1c8, 0x0005_0000)?;
    } else {
        // VRD Add ← cluster IO, cluster IO ← Add.
        sfr.set_u32(0x1c8, 0x0001_0005)?;
        sfr.set_u32(0x1e8, 0x0001_0002)?;
        sfr.set_u32(0x1ec, 0x00f0_0000)?;
    }
    // Logic, fixed-point, FP and clip stages pass the packet through.
    sfr.set_u32(0x250, 0x0060_0000)?;
    sfr.set_u32(0x2d0, 0x0005_0000)?;
    sfr.set_u32(0x338, 0x0060_0000)?;
    sfr.set_u32(0x3f8, 0x4000)?;
    Ok(sfr)
}

/// Main template and TRF image of COLUMNS, or `None` outside the form.
pub(super) fn block(a: &mut RngdAssembler, columns: u64, output: MatrixOutput, forms: u8)
    -> Result<Option<Label>, String> {
    if !admits(columns, output) { return Ok(None); }
    let chunks = Chunks::of(columns).ok_or("cross-slice chunks")?;
    let shape = Shape::of(chunks.columns(), output).ok_or("cross-slice shape")?;
    let mut data = vec![0_u8; B_BYTES];
    data[..MAIN_BYTES as usize].copy_from_slice(main_template(shape, output, forms >> 5)?.bytes());
    data[B_TRF as usize..][..256].copy_from_slice(&stationary::trf_image(shape)?);
    let entry = a.label();
    a.b(entry)?;
    let label = a.append_data_aligned(&data, 256)?;
    a.bind(entry)?;
    Ok(Some(label))
}

/// One descriptor axis value: a frame word or a constant.
#[derive(Clone, Copy)]
enum Value { Word(u32), Const(u64) }

/// Axis INDEX of the descriptor at X22: BOUND with SOURCE and DESTINATION
/// byte strides. Uses X4..X6.
fn axis(a: &mut RngdAssembler, index: u32, bound: Value, source: Value, destination: Value)
    -> Result<(), String> {
    for (register, value) in [(4_u8, bound), (5, source), (6, destination)] {
        match value {
            Value::Word(word) => a.load(Width::Dword, register, 31, word)?,
            Value::Const(value) => a.mov_imm64(register, value)?,
        }
    }
    limit(a, index, 4)?;
    source_stride(a, index, 5)?;
    destination_stride(a, index, 6)
}

/// Axes 0 and 1 of the descriptor at X22: fragments of the frame word FRAG
/// covering BYTES. Uses X1, X3..X6.
fn fragments(a: &mut RngdAssembler, frag: u32, bytes: u64) -> Result<(), String> {
    a.load(Width::Dword, 1, 31, frag)?;
    for index in 0..2 {
        source_stride(a, index, 1)?;
        destination_stride(a, index, 1)?;
    }
    a.mov_imm64(3, bytes)?;
    a.udiv_reg64(3, 3, 1)?;
    limit(a, 1, 3)
}

/// Descriptor at region offset TABLE + 256·PE with SOURCE (X1) and
/// DESTINATION (X2) bases, globalized for fused PE PE. Uses X10, X22.
fn open(a: &mut RngdAssembler, table: u64, pe: usize) -> Result<(), String> {
    region_address(a, 22, table + 256 * pe as u64)?;
    clear_descriptor(a)?;
    globalize(a, 7, pe)?;
    globalize(a, 8, pe)?;
    a.store(Width::Dword, 7, 22, 0x10)?;
    a.store(Width::Dword, 8, 22, 0x18)
}

/// X7 = X_BASE + ROW0 · X_STRIDE + OFFSET.
fn input_row(a: &mut RngdAssembler, offset: u64) -> Result<(), String> {
    a.load(Width::Dword, 7, 31, ROW0)?;
    a.load(Width::Dword, 1, 31, X_STRIDE)?;
    a.mul_reg64(7, 7, 1)?;
    a.load(Width::Dword, 1, 31, X_BASE)?;
    a.add_reg64(7, 7, 1)?;
    if offset > 0 {
        a.mov_imm64(1, offset)?;
        a.add_reg64(7, 7, 1)?;
    }
    Ok(())
}

/// X7 = W_BASE + (PANEL_BASE + PE · PE_CHANNELS) · W_STRIDE + OFFSET.
fn weight_row(a: &mut RngdAssembler, pe: usize, offset: u64) -> Result<(), String> {
    a.load(Width::Dword, 7, 31, PE_CHANNELS)?;
    a.mov_imm64(1, pe as u64)?;
    a.mul_reg64(7, 7, 1)?;
    a.load(Width::Dword, 1, 31, PANEL_BASE)?;
    a.add_reg64(7, 7, 1)?;
    a.load(Width::Dword, 1, 31, W_STRIDE)?;
    a.mul_reg64(7, 7, 1)?;
    a.load(Width::Dword, 1, 31, W_BASE)?;
    a.add_reg64(7, 7, 1)?;
    if offset > 0 {
        a.mov_imm64(1, offset)?;
        a.add_reg64(7, 7, 1)?;
    }
    Ok(())
}

/// X8 = SLICE_WINDOW + SLICE · SLICE_STRIDE + OFFSET.
fn slice_address(a: &mut RngdAssembler, slice: u64, offset: u64) -> Result<(), String> {
    a.mov_imm64(8, SLICE_WINDOW + slice * SLICE_STRIDE + offset)
}

/// Input descriptors of the row block: chunk j of each row into slices
/// `8g + j` of every group.
fn input_descriptors(a: &mut RngdAssembler, chunks: Chunks, pes: usize) -> Result<(), String> {
    let row = chunks.row_bytes();
    for pe in 0..pes {
        input_row(a, 0)?;
        slice_address(a, 0, INPUT)?;
        open(a, R_IN_A, pe)?;
        fragments(a, FRAG_X, chunks.units * 256)?;
        axis(a, 2, Value::Word(BLOCK_ROWS), Value::Word(X_STRIDE), Value::Const(row))?;
        axis(a, 3, Value::Const(chunks.full), Value::Const(row), Value::Const(SLICE_STRIDE))?;
        axis(a, 4, Value::Const(GROUP), Value::Const(0), Value::Const(GROUP_STRIDE))?;
        if chunks.rem > 0 {
            input_row(a, chunks.full * row)?;
            slice_address(a, chunks.full, INPUT)?;
            open(a, R_IN_B, pe)?;
            fragments(a, FRAG_X, chunks.rem * 256)?;
            axis(a, 2, Value::Word(BLOCK_ROWS), Value::Word(X_STRIDE), Value::Const(row))?;
            axis(a, 3, Value::Const(GROUP), Value::Const(0), Value::Const(GROUP_STRIDE))?;
            // Zero input columns past K: the MAC evaluates 0 × NaN as NaN, so
            // both factors of the padding carry zero.
            region_address(a, 7, R_ZERO)?;
            slice_address(a, chunks.full, INPUT + chunks.rem * 256)?;
            open(a, R_IN_Z, pe)?;
            axis(a, 0, Value::Const(1), Value::Const(256), Value::Const(256))?;
            axis(a, 1, Value::Const(chunks.units - chunks.rem), Value::Const(0),
                Value::Const(256))?;
            axis(a, 2, Value::Word(BLOCK_ROWS), Value::Const(0), Value::Const(row))?;
            axis(a, 3, Value::Const(GROUP), Value::Const(0), Value::Const(GROUP_STRIDE))?;
        }
    }
    // Zero the eight rows after the block in every slice: the padded rows
    // of the last row group carry zero products.
    for pe in 0..pes {
        region_address(a, 7, R_ZERO)?;
        a.load(Width::Dword, 8, 31, BLOCK_ROWS)?;
        a.mov_imm64(1, row)?;
        a.mul_reg64(8, 8, 1)?;
        a.mov_imm64(1, SLICE_WINDOW + INPUT)?;
        a.add_reg64(8, 8, 1)?;
        open(a, R_IN_P, pe)?;
        axis(a, 0, Value::Const(1), Value::Const(256), Value::Const(256))?;
        axis(a, 1, Value::Const(chunks.units), Value::Const(0), Value::Const(256))?;
        axis(a, 2, Value::Const(GROUP), Value::Const(0), Value::Const(row))?;
        axis(a, 3, Value::Const(64), Value::Const(0), Value::Const(SLICE_STRIDE))?;
    }
    region_address(a, 22, R_IN_A)?;
    publish_span(a, 22, R_W_A - R_IN_A)?;
    region_address(a, 22, R_IN_Z)?;
    publish_span(a, 22, 256 * pes as u64)?;
    region_address(a, 22, R_IN_P)?;
    publish_span(a, 22, 256 * pes as u64)?;
    slots(a, R_IN_P, SL_IN_P, pes, None)?;
    slots(a, R_IN_A, SL_IN_A, pes, None)?;
    if chunks.rem > 0 {
        slots(a, R_IN_B, SL_IN_B, pes, None)?;
        slots(a, R_IN_Z, SL_IN_Z, pes, None)?;
    }
    Ok(())
}

/// Panel descriptors: weights of the PE's channel groups, the zero tail of
/// the last chunk, the gather into slice `t mod 8` and the final Y rows.
fn panel_descriptors(a: &mut RngdAssembler, chunks: Chunks, piece: u64, element: u64,
    pes: usize) -> Result<(), String> {
    let row = chunks.row_bytes();
    a.load(Width::Dword, 9, 31, W_STRIDE)?;
    a.lsl_imm64(9, 9, 4)?;
    a.store(Width::Dword, 9, 31, W_GROUP_STEP)?;
    for pe in 0..pes {
        weight_row(a, pe, 0)?;
        slice_address(a, 0, WEIGHTS)?;
        open(a, R_W_A, pe)?;
        fragments(a, FRAG_W, chunks.units * 256)?;
        axis(a, 2, Value::Const(CHANNELS), Value::Word(W_STRIDE), Value::Const(row))?;
        axis(a, 3, Value::Const(chunks.full), Value::Const(row), Value::Const(SLICE_STRIDE))?;
        axis(a, 4, Value::Word(PANEL_GROUPS), Value::Word(W_GROUP_STEP),
            Value::Const(GROUP_STRIDE))?;
        if chunks.rem > 0 {
            weight_row(a, pe, chunks.full * row)?;
            slice_address(a, chunks.full, WEIGHTS)?;
            open(a, R_W_B, pe)?;
            fragments(a, FRAG_W, chunks.rem * 256)?;
            axis(a, 2, Value::Const(CHANNELS), Value::Word(W_STRIDE), Value::Const(row))?;
            axis(a, 3, Value::Word(PANEL_GROUPS), Value::Word(W_GROUP_STEP),
                Value::Const(GROUP_STRIDE))?;
            region_address(a, 7, R_ZERO)?;
            slice_address(a, chunks.full, WEIGHTS + chunks.rem * 256)?;
            open(a, R_W_Z, pe)?;
            axis(a, 0, Value::Const(1), Value::Const(256), Value::Const(256))?;
            axis(a, 1, Value::Const(chunks.units - chunks.rem), Value::Const(0),
                Value::Const(256))?;
            axis(a, 2, Value::Const(CHANNELS), Value::Const(0), Value::Const(row))?;
            axis(a, 3, Value::Word(PANEL_GROUPS), Value::Const(0), Value::Const(GROUP_STRIDE))?;
        }
        // Gather: group g's piece of row t = 8a + d, held by slice 8g + d at
        // COMMIT + piece·a, lands in slice d at GATHER + RB·a + piece·g.
        slice_address(a, 0, COMMIT)?;
        a.mov_reg64(7, 8)?;
        slice_address(a, 0, GATHER)?;
        open(a, R_GATHER, pe)?;
        axis(a, 0, Value::Const(1), Value::Const(piece), Value::Const(piece))?;
        axis(a, 1, Value::Word(PANEL_GROUPS), Value::Const(GROUP_STRIDE), Value::Const(piece))?;
        axis(a, 2, Value::Word(ROW_GROUPS), Value::Const(piece), Value::Word(GATHER_ROW))?;
        axis(a, 3, Value::Const(GROUP), Value::Const(SLICE_STRIDE), Value::Const(SLICE_STRIDE))?;
        // Final: slice d's gathered rows into Y rows ROW0 + 8a + d.
        for (table, second) in [(R_FIN_A, false), (R_FIN_B, true)] {
            let skip = a.label();
            if second {
                a.load(Width::Dword, 1, 31, FINAL_SPLIT)?;
                a.cmp_imm64(1, 0)?;
                a.b_cond(Condition::Eq, skip)?;
            }
            // X24 = Y + (ROW0 + 8·first) · Y_ROW + channel base · element.
            a.load(Width::Dword, 1, 31, ROW0)?;
            if second {
                a.load(Width::Dword, 2, 31, FINAL_A)?;
                a.lsl_imm64(2, 2, LOG_GROUP)?;
                a.add_reg64(1, 1, 2)?;
            }
            a.load(Width::Dword, 2, 31, Y_ROW)?;
            a.mul_reg64(1, 1, 2)?;
            a.load(Width::Dword, 2, 31, PE_CHANNELS)?;
            a.mov_imm64(3, pe as u64)?;
            a.mul_reg64(2, 2, 3)?;
            a.load(Width::Dword, 3, 31, PANEL_BASE)?;
            a.add_reg64(2, 2, 3)?;
            a.mov_imm64(3, element)?;
            a.mul_reg64(2, 2, 3)?;
            a.add_reg64(1, 1, 2)?;
            a.load(Width::Dword, 2, 31, Y_BASE)?;
            a.add_reg64(24, 2, 1)?;
            // Source: slice 0's gathered rows from group `first`.
            slice_address(a, 0, GATHER)?;
            if second {
                a.load(Width::Dword, 1, 31, FINAL_A)?;
                a.load(Width::Dword, 2, 31, GATHER_ROW)?;
                a.mul_reg64(1, 1, 2)?;
                a.add_reg64(8, 8, 1)?;
            }
            a.mov_reg64(7, 8)?;
            a.mov_reg64(8, 24)?;
            open(a, table, pe)?;
            // Fragment: the widest that divides the destination, the
            // gathered row and Y's row pitch.
            a.load(Width::Dword, 2, 31, Y_ROW)?;
            a.orr_reg64(2, 2, 24)?;
            a.load(Width::Dword, 3, 31, GATHER_ROW)?;
            fragment(a)?;
            for index in 0..2 {
                source_stride(a, index, 1)?;
                destination_stride(a, index, 1)?;
            }
            a.load(Width::Dword, 3, 31, GATHER_ROW)?;
            a.udiv_reg64(3, 3, 1)?;
            limit(a, 1, 3)?;
            a.load(Width::Dword, 6, 31, Y_ROW)?;
            a.lsl_imm64(6, 6, LOG_GROUP)?;
            a.load(Width::Dword, 5, 31, GATHER_ROW)?;
            if second { a.mov_imm64(4, 1)?; } else { a.load(Width::Dword, 4, 31, FINAL_A)?; }
            limit(a, 2, 4)?;
            source_stride(a, 2, 5)?;
            destination_stride(a, 2, 6)?;
            if second {
                a.load(Width::Dword, 4, 31, BLOCK_ROWS)?;
                a.mov_imm64(5, GROUP - 1)?;
                a.and_reg64(4, 4, 5)?;
            } else {
                a.load(Width::Dword, 4, 31, FINAL_D)?;
            }
            a.mov_imm64(5, SLICE_STRIDE)?;
            a.load(Width::Dword, 6, 31, Y_ROW)?;
            limit(a, 3, 4)?;
            source_stride(a, 3, 5)?;
            destination_stride(a, 3, 6)?;
            a.bind(skip)?;
        }
    }
    region_address(a, 22, R_W_A)?;
    publish_span(a, 22, R_IN_Z - R_W_A)?;
    slots(a, R_W_A, SL_W_A, pes, None)?;
    if chunks.rem > 0 {
        slots(a, R_W_B, SL_W_B, pes, None)?;
        slots(a, R_W_Z, SL_W_Z, pes, None)?;
    }
    slots(a, R_GATHER, SL_GATHER, pes, None)?;
    slots(a, R_FIN_A, SL_FIN_A, pes, None)?;
    slots(a, R_FIN_B, SL_FIN_B, pes, None)
}

/// Cross-slice schedule for COLUMNS. Entry: X22 names the width's block.
/// Calls outside the shape and alignment continue at RESIDENT with X21
/// intact.
#[allow(clippy::too_many_arguments)]
pub(super) fn emit(a: &mut RngdAssembler, columns: u64, output: MatrixOutput, pes: usize,
    forms: u8, fill: Label, resident: Label, done: Label, returned: Label, phases: Option<u64>)
    -> Result<(), String> {
    let variant = forms >> 5;
    // Commit rows per slice (padded rows or row groups) and the VRU axis
    // that carries the per-block count.
    let padded_commit = matches!(variant, 3 | 4);
    let route_axis = match variant { 3 => None, 4 | 5 => Some(0x16a_u32), _ => Some(ROUTE_ROWS) };
    let chunks = Chunks::of(columns).ok_or("cross-slice chunks")?;
    let shape = Shape::of(chunks.columns(), output).ok_or("cross-slice shape")?;
    let element = match output { MatrixOutput::F32 => 4_u64, MatrixOutput::Bf16 => 2 };
    let piece = shape.entries * shape.packet(output);
    let flits = shape.slots() * shape.part_flits();
    // Admission: whole 16-channel slices per fused PE, 32-byte bases and
    // strides.
    let reject = a.label();
    let admitted = a.label();
    a.mov_imm64(2, CHANNELS * pes as u64)?;
    a.load(Width::Dword, 1, 31, OUTPUTS)?;
    a.udiv_reg64(3, 1, 2)?;
    a.mul_reg64(3, 3, 2)?;
    a.cmp_reg64(3, 1)?;
    a.b_cond(Condition::Ne, reject)?;
    for (base, stride) in [(X_BASE, Some(X_STRIDE)), (W_BASE, Some(W_STRIDE)), (Y_BASE, None)] {
        a.load(Width::Dword, 1, 31, base)?;
        if let Some(stride) = stride {
            a.load(Width::Dword, 2, 31, stride)?;
            a.orr_reg64(1, 1, 2)?;
        }
        a.mov_imm64(2, 31)?;
        a.and_reg64(1, 1, 2)?;
        a.cmp_imm64(1, 0)?;
        a.b_cond(Condition::Ne, reject)?;
    }
    a.b(admitted)?;
    a.bind(reject)?;
    a.b(resident)?;
    a.bind(admitted)?;
    phase_start(a, phases)?;
    a.add_imm64(1, 31, SCALAR_BYTES as u16)?;
    a.add_imm64(1, 1, 255)?;
    a.lsr_imm64(1, 1, 8)?;
    a.lsl_imm64(1, 1, 8)?;
    a.store(Width::Dword, 1, 31, REGION)?;
    // Main copy for the per-block row counts; the TRF image stays in the
    // block.
    region_address(a, 23, R_MAIN)?;
    a.store(Width::Dword, 23, 31, MAIN_COPY)?;
    a.mov_reg64(1, 22)?;
    a.mov_reg64(2, 23)?;
    a.mov_imm64(3, MAIN_BYTES.div_ceil(8))?;
    let copy = a.label();
    a.bind(copy)?;
    a.load(Width::Dword, 4, 1, 0)?;
    a.store(Width::Dword, 4, 2, 0)?;
    a.add_imm64(1, 1, 8)?;
    a.add_imm64(2, 2, 8)?;
    a.sub_imm64(3, 3, 1)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Ne, copy)?;
    a.add_imm64(28, 22, B_TRF as u16)?;
    // 256 zero bytes fill the K columns past the last chunk.
    region_address(a, 24, R_ZERO)?;
    for offset in (0..256).step_by(8) { a.store(Width::Dword, 31, 24, offset)?; }
    publish_span(a, 24, 256)?;
    // Fragments: 256 bytes for 256-byte bases and row strides.
    for (base, stride, word) in [(X_BASE, X_STRIDE, FRAG_X), (W_BASE, W_STRIDE, FRAG_W)] {
        a.load(Width::Dword, 2, 31, base)?;
        a.load(Width::Dword, 3, 31, stride)?;
        a.orr_reg64(2, 2, 3)?;
        a.mov_imm64(3, 256)?;
        fragment(a)?;
        a.store(Width::Dword, 1, 31, word)?;
    }
    a.load(Width::Dword, 1, 31, OUTPUTS)?;
    a.mov_imm64(2, element)?;
    a.mul_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 31, Y_ROW)?;
    // Inputs in lead SCM reach the DMA engines through a cache clean.
    for (base, stride, rows) in [(X_BASE, X_STRIDE, ROWS), (W_BASE, W_STRIDE, OUTPUTS)] {
        let far = a.label();
        a.load(Width::Dword, 24, 31, base)?;
        a.mov_imm64(1, SLICE_WINDOW)?;
        a.cmp_reg64(24, 1)?;
        a.b_cond(Condition::Cs, far)?;
        a.load(Width::Dword, 1, 31, stride)?;
        a.load(Width::Dword, 2, 31, rows)?;
        a.mul_reg64(25, 1, 2)?;
        publish_span_register(a, 24, 25)?;
        a.bind(far)?;
    }
    phase_stop(a, phases, 8)?;

    let imm = TucOperand::Immediate;
    let empty = [imm(0); 4];
    let op4 = TucCommand::registers(4, [0; 4], false)?;
    let dma = TucCommand::dma_w([0, 1, 2, 3])?;
    let wait_dma = TucCommand::wait(false, 1, 0);
    let remainder = chunks.rem > 0;
    let mut input_batch = preamble()?;
    input_batch.push((dma, fused(SL_IN_P)));
    input_batch.push((dma, fused(SL_IN_A)));
    if remainder {
        input_batch.push((dma, fused(SL_IN_B)));
        input_batch.push((dma, fused(SL_IN_Z)));
    }
    input_batch.push((wait_dma, empty));
    let mut panel_batch = preamble()?;
    panel_batch.push((dma, fused(SL_W_A)));
    if remainder {
        panel_batch.push((dma, fused(SL_W_B)));
        panel_batch.push((dma, fused(SL_W_Z)));
    }
    panel_batch.push((wait_dma, empty));
    for register in 5..=8 {
        panel_batch.push((op4, [TucOperand::Register(register), imm(0), imm(0), imm(0)]));
    }
    panel_batch.extend([
        (TucCommand::execute(true, 0, 0x141), empty),
        (TucCommand::wait(true, 0, 0), empty),
        (op4, [TucOperand::Register(9), imm(0), imm(0), imm(0)]),
        (TucCommand::execute(false, 0, 0x2f), empty),
        (TucCommand::wait(false, 0, 0), empty),
        (dma, fused(SL_GATHER)), (wait_dma, empty),
        (dma, fused(SL_FIN_A)),
    ]);
    let mut split_batch = panel_batch.clone();
    panel_batch.push((wait_dma, empty));
    split_batch.extend([(dma, fused(SL_FIN_B)), (wait_dma, empty)]);

    let next_block = a.label();
    let finished = a.label();
    a.store(Width::Dword, 31, 31, ROW0)?;
    a.bind(next_block)?;
    a.load(Width::Dword, 1, 31, ROW0)?;
    a.load(Width::Dword, 2, 31, ROWS)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cs, finished)?;
    phase_start(a, phases)?;
    a.sub_reg64(2, 2, 1)?;
    a.mov_imm64(3, MAX_BLOCK_ROWS)?;
    a.cmp_reg64(2, 3)?;
    a.csel64(2, 2, 3, Condition::Cc)?;
    a.store(Width::Dword, 2, 31, BLOCK_ROWS)?;
    // Padded rows: whole row groups of eight.
    a.add_imm64(3, 2, (GROUP - 1) as u16)?;
    a.lsr_imm64(3, 3, LOG_GROUP)?;
    a.store(Width::Dword, 3, 31, ROW_GROUPS)?;
    a.load(Width::Dword, 23, 31, MAIN_COPY)?;
    a.lsl_imm64(5, 3, LOG_GROUP)?;
    a.store(Width::Half, if padded_commit { 5 } else { 3 }, 23, COMMIT_ROWS)?;
    if let Some(route) = route_axis {
        a.store(Width::Half, if variant == 4 { 5 } else { 3 }, 23, route)?;
    }
    a.lsl_imm64(3, 3, LOG_GROUP)?;
    a.store(Width::Half, 3, 23, FETCH_ROWS)?;
    a.store(Width::Half, 3, 23, ITER_ROWS)?;
    a.mov_imm64(4, flits)?;
    a.mul_reg64(4, 4, 3)?;
    a.store(Width::Word, 4, 23, FETCH_FLITS)?;
    publish_span(a, 23, MAIN_BYTES)?;
    // Final rows: 8a + d for a < FINAL_A, d < FINAL_D, then (FINAL_SPLIT)
    // the remaining BLOCK_ROWS mod 8 rows of group FINAL_A.
    let (whole, written) = (a.label(), a.label());
    a.load(Width::Dword, 2, 31, BLOCK_ROWS)?;
    a.lsr_imm64(1, 2, LOG_GROUP)?;
    a.mov_imm64(3, GROUP - 1)?;
    a.and_reg64(3, 2, 3)?;
    a.store(Width::Dword, 31, 31, FINAL_SPLIT)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Ne, whole)?;
    a.mov_imm64(1, 1)?;
    a.b(written)?;
    a.bind(whole)?;
    a.store(Width::Dword, 3, 31, FINAL_SPLIT)?;
    a.mov_imm64(3, GROUP)?;
    a.bind(written)?;
    a.store(Width::Dword, 1, 31, FINAL_A)?;
    a.store(Width::Dword, 3, 31, FINAL_D)?;
    input_descriptors(a, chunks, pes)?;
    a.adr(29, fill)?;
    submit(a, &input_batch, returned)?;
    phase_stop(a, phases, 9)?;

    // Panels of up to 128 channels per fused PE.
    let next_panel = a.label();
    let block_done = a.label();
    a.store(Width::Dword, 31, 31, PANEL_BASE)?;
    a.bind(next_panel)?;
    a.load(Width::Dword, 1, 31, PANEL_BASE)?;
    a.load(Width::Dword, 2, 31, OUTPUTS)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cs, block_done)?;
    phase_start(a, phases)?;
    a.sub_reg64(2, 2, 1)?;
    a.mov_imm64(3, pes as u64)?;
    a.udiv_reg64(2, 2, 3)?;
    a.mov_imm64(3, PANEL_CHANNELS)?;
    a.cmp_reg64(2, 3)?;
    a.csel64(2, 2, 3, Condition::Cc)?;
    a.store(Width::Dword, 2, 31, PE_CHANNELS)?;
    a.lsr_imm64(3, 2, 4)?;
    a.store(Width::Dword, 3, 31, PANEL_GROUPS)?;
    a.mov_imm64(4, piece)?;
    a.mul_reg64(3, 3, 4)?;
    a.store(Width::Dword, 3, 31, GATHER_ROW)?;
    panel_descriptors(a, chunks, piece, element, pes)?;
    a.adr(29, fill)?;
    a.load(Width::Dword, 23, 31, MAIN_COPY)?;
    let (split, submitted) = (a.label(), a.label());
    a.load(Width::Dword, 1, 31, FINAL_SPLIT)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Ne, split)?;
    submit(a, &panel_batch, returned)?;
    a.b(submitted)?;
    a.bind(split)?;
    submit(a, &split_batch, returned)?;
    a.bind(submitted)?;
    phase_stop(a, phases, 10)?;
    a.load(Width::Dword, 1, 31, PE_CHANNELS)?;
    a.mov_imm64(2, pes as u64)?;
    a.mul_reg64(1, 1, 2)?;
    a.load(Width::Dword, 2, 31, PANEL_BASE)?;
    a.add_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 31, PANEL_BASE)?;
    a.b(next_panel)?;
    a.bind(block_done)?;
    a.load(Width::Dword, 1, 31, ROW0)?;
    a.load(Width::Dword, 2, 31, BLOCK_ROWS)?;
    a.add_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 31, ROW0)?;
    a.b(next_block)?;

    a.bind(finished)?;
    // Y in lead SCM: drop stale lines over the DMA-written rows.
    a.load(Width::Dword, 24, 31, Y_BASE)?;
    a.mov_imm64(1, SLICE_WINDOW)?;
    a.cmp_reg64(24, 1)?;
    a.b_cond(Condition::Cs, done)?;
    a.load(Width::Dword, 1, 31, ROWS)?;
    a.load(Width::Dword, 2, 31, Y_ROW)?;
    a.mul_reg64(9, 1, 2)?;
    cache_lines(a, 24, CacheOperation::Invalidate)?;
    a.b(done)
}
