//! Row copies of the weight-stationary panel for narrow outputs and many
//! rows.
//!
//! When all N channels fill S slices (S ≤ 32), every fused PE holds the
//! whole panel and the PEs split the rows: the 64 slices of a PE hold
//! `C = 64 / S` copies, and copy g = p·C + c of the pass (PE p) reads rows
//! `g·Q .. g·Q + Q` (Q = ⌈rows / (pes·C)⌉ ≤ the block's row limit), so each
//! copy writes whole Y rows, one contiguous run. When a PE's share of the
//! channels fills S ≤ 32 slices instead, the PEs split the channels and
//! every PE's copies take the same rows. The DPE walk, Main and TRF images
//! are those of the stationary block; the weights load once per call and
//! every pass reuses the TRF. Per pass one DMA gathers each copy's rows into
//! the copy's first slice and one writes them into Y; the last copy's short
//! row run has its own input and output transfers. Every transfer of a
//! batch carries its own DMA tag and WAIT.

use crate::compiler::isa::{Condition, Label, RngdAssembler, TucCommand, TucOperand, Width};

use super::stationary::{clear_descriptor, destination_stride, fragment, fused, limit,
    run_fragment, slots, source_stride, tagged_slots, B_MAIN, B_SCALARS, B_TRF};
use super::{cache_lines, globalize, MAX_PES, phase_start, phase_stop, preamble, publish_span,
    publish_span_register, region_address, submit, CacheOperation, OUTPUTS, REGION, ROWS,
    SCALAR_BYTES, SLICE_WINDOW, W_BASE, W_STRIDE, X_BASE, X_STRIDE, Y_BASE, MAIN_BYTES};

/// Slice SRAM offsets of the stationary block's images.
const WEIGHTS: u64 = 0x0_0000;
const GATHER: u64 = 0x1_0000;
const COMMIT: u64 = 0x2_0000;
const INPUT: u64 = 0x2_8000;
const SLICE_STRIDE: u64 = 0x40_0000;
/// Copies run when each PE's channels fill at most this many slices.
const MAX_SLICES: u64 = 32;

// Frame words in the resident schedule's scalar area (exclusive per call).
const ROW0: u32 = 256;
const PASS_ROWS: u32 = 264;
const COPY_ROWS: u32 = 272;
const FULL_COPIES: u32 = 280;
const TAIL_ROWS: u32 = 288;
const SLICES: u32 = 296;
const COPIES: u32 = 304;
const PE_CHANNELS: u32 = 312;
const ROW_BYTES: u32 = 320;
const MAIN_COPY: u32 = 328;
const FRAG_X: u32 = 336;
const FRAG_W: u32 = 344;
const Y_ROW: u32 = 352;
const PIECE: u32 = 360;
const GATHER_ROW: u32 = 368;
const BLOCK: u32 = 376;
const SL_WEIGHT: u32 = 384;
const SL_IN: u32 = 416;
const SL_IN_TAIL: u32 = 448;
const SL_GATHER: u32 = 480;
const SL_OUT: u32 = 512;
const SL_OUT_TAIL: u32 = 544;
const COPY_STRIDE: u32 = 576;
const MAX_COPY_ROWS: u32 = 584;
const ELEMENT: u32 = 592;
/// 1 when the PEs split the rows (every PE holds all channels), 0 when they
/// split the channels.
const PE_ROWS: u32 = 600;
/// Per fused PE: its full copies of the pass and whether it holds the
/// short last copy.
const PE_FULL: u32 = 608;
const PE_TAIL: u32 = 664;
/// Per-PE steps: first row (rows split), weight row bytes and Y bytes
/// (channels split).
const ROW_STEP: u32 = 696;
const W_PE_STEP: u32 = 704;
const Y_PE_STEP: u32 = 712;

// Region offsets: one 256-byte descriptor per fused PE and kind.
const R_WEIGHT: u64 = 0x0000;
const R_IN: u64 = 0x0400;
const R_IN_TAIL: u64 = 0x0800;
const R_GATHER: u64 = 0x0c00;
const R_OUT: u64 = 0x1000;
const R_OUT_TAIL: u64 = 0x1400;
const R_MAIN: u64 = 0x1800;

/// Main image patch offsets for the copy row count.
const FETCH_ROWS: u32 = 0x26;
const FETCH_FLITS: u32 = 0x50;
const ITER_ROWS: u32 = 0xa6;
const COMMIT_ROWS: u32 = 0x112;

/// X{dst} = frame word WORD. Uses nothing else.
fn word(a: &mut RngdAssembler, dst: u8, word: u32) -> Result<(), String> {
    a.load(Width::Dword, dst, 31, word)
}

/// Descriptor at region offset TABLE + 256·PE with SOURCE (X7) and
/// DESTINATION (X8) bases, globalized for fused PE PE. Uses X10, X22.
fn open(a: &mut RngdAssembler, table: u64, pe: usize) -> Result<(), String> {
    region_address(a, 22, table + 256 * pe as u64)?;
    clear_descriptor(a)?;
    globalize(a, 7, pe)?;
    globalize(a, 8, pe)?;
    a.store(Width::Dword, 7, 22, 0x10)?;
    a.store(Width::Dword, 8, 22, 0x18)
}

/// Axis INDEX of the descriptor at X22 from registers BOUND, SOURCE and
/// DESTINATION.
fn axis(a: &mut RngdAssembler, index: u32, bound: u8, source: u8, destination: u8)
    -> Result<(), String> {
    limit(a, index, bound)?;
    source_stride(a, index, source)?;
    destination_stride(a, index, destination)
}

/// Axes 0 and 1: fragments of frame word FRAG over frame word BYTES. Uses
/// X1, X3.
fn fragments(a: &mut RngdAssembler, frag: u32, bytes: u32) -> Result<(), String> {
    word(a, 1, frag)?;
    for index in 0..2 {
        source_stride(a, index, 1)?;
        destination_stride(a, index, 1)?;
    }
    word(a, 3, bytes)?;
    a.udiv_reg64(3, 3, 1)?;
    limit(a, 1, 3)
}

/// Weight descriptors: each PE's channels into S slices of every copy.
fn weight_descriptors(a: &mut RngdAssembler, pes: usize) -> Result<(), String> {
    for pe in 0..pes {
        // X7 = W + pe · W_PE_STEP.
        word(a, 7, W_PE_STEP)?;
        a.mov_imm64(1, pe as u64)?;
        a.mul_reg64(7, 7, 1)?;
        word(a, 1, W_BASE)?;
        a.add_reg64(7, 7, 1)?;
        a.mov_imm64(8, SLICE_WINDOW + WEIGHTS)?;
        open(a, R_WEIGHT, pe)?;
        fragments(a, FRAG_W, ROW_BYTES)?;
        // Channels of a slice: W rows into SRAM rows.
        word(a, 22, BLOCK)?;
        a.load(Width::Dword, 4, 22, B_SCALARS as u32 + 24)?;
        region_address(a, 22, R_WEIGHT + 256 * pe as u64)?;
        word(a, 5, W_STRIDE)?;
        word(a, 6, ROW_BYTES)?;
        axis(a, 2, 4, 5, 6)?;
        // Slices of a copy: the next channels.
        a.mul_reg64(5, 5, 4)?;
        a.mov_imm64(6, SLICE_STRIDE)?;
        word(a, 4, SLICES)?;
        axis(a, 3, 4, 5, 6)?;
        // Copies: the same rows.
        word(a, 4, COPIES)?;
        a.mov_imm64(5, 0)?;
        word(a, 6, COPY_STRIDE)?;
        axis(a, 4, 4, 5, 6)?;
    }
    region_address(a, 22, R_WEIGHT)?;
    publish_span(a, 22, 256 * pes as u64)?;
    slots(a, R_WEIGHT, SL_WEIGHT, pes, None)
}

/// Input descriptors of a pass: copy c's rows into its S slices; the short
/// last copy in its own transfer.
fn input_descriptors(a: &mut RngdAssembler, pes: usize) -> Result<(), String> {
    for (table, tail) in [(R_IN, false), (R_IN_TAIL, true)] {
        for pe in 0..pes {
            // X7 = X + (ROW0 + pe·ROW_STEP + tail · local full copies ·
            // COPY_ROWS) · X_STRIDE.
            word(a, 7, ROW0)?;
            word(a, 1, ROW_STEP)?;
            a.mov_imm64(2, pe as u64)?;
            a.mul_reg64(1, 1, 2)?;
            a.add_reg64(7, 7, 1)?;
            if tail {
                word(a, 1, PE_FULL + 8 * pe as u32)?;
                word(a, 2, COPY_ROWS)?;
                a.mul_reg64(1, 1, 2)?;
                a.add_reg64(7, 7, 1)?;
            }
            word(a, 1, X_STRIDE)?;
            a.mul_reg64(7, 7, 1)?;
            word(a, 1, X_BASE)?;
            a.add_reg64(7, 7, 1)?;
            a.mov_imm64(8, SLICE_WINDOW + INPUT)?;
            if tail {
                word(a, 1, PE_FULL + 8 * pe as u32)?;
                word(a, 2, COPY_STRIDE)?;
                a.mul_reg64(1, 1, 2)?;
                a.add_reg64(8, 8, 1)?;
            }
            open(a, table, pe)?;
            fragments(a, FRAG_X, ROW_BYTES)?;
            word(a, 4, if tail { TAIL_ROWS } else { COPY_ROWS })?;
            word(a, 5, X_STRIDE)?;
            word(a, 6, ROW_BYTES)?;
            axis(a, 2, 4, 5, 6)?;
            word(a, 4, SLICES)?;
            a.mov_imm64(5, 0)?;
            a.mov_imm64(6, SLICE_STRIDE)?;
            axis(a, 3, 4, 5, 6)?;
            if !tail {
                word(a, 4, PE_FULL + 8 * pe as u32)?;
                word(a, 5, COPY_ROWS)?;
                word(a, 6, X_STRIDE)?;
                a.mul_reg64(5, 5, 6)?;
                word(a, 6, COPY_STRIDE)?;
                axis(a, 4, 4, 5, 6)?;
            }
        }
    }
    region_address(a, 22, R_IN)?;
    publish_span(a, 22, R_GATHER - R_IN)?;
    tagged_slots(a, R_IN, SL_IN, pes, Some(PE_FULL), 1)?;
    tagged_slots(a, R_IN_TAIL, SL_IN_TAIL, pes, Some(PE_TAIL), 2)
}

/// Gather and output descriptors of a pass: slice `c·S + j`'s piece of row
/// r into slice c·S at `GATHER + r·RB + piece·j`; copy c's gathered rows
/// into Y rows `ROW0 + c·Q + r` at the PE's channel base.
fn output_descriptors(a: &mut RngdAssembler, pes: usize) -> Result<(), String> {
    for pe in 0..pes {
        a.mov_imm64(7, SLICE_WINDOW + COMMIT)?;
        a.mov_imm64(8, SLICE_WINDOW + GATHER)?;
        open(a, R_GATHER, pe)?;
        word(a, 1, PIECE)?;
        source_stride(a, 0, 1)?;
        destination_stride(a, 0, 1)?;
        word(a, 4, SLICES)?;
        a.mov_imm64(5, SLICE_STRIDE)?;
        axis(a, 1, 4, 5, 1)?;
        word(a, 4, COPY_ROWS)?;
        word(a, 6, GATHER_ROW)?;
        axis(a, 2, 4, 1, 6)?;
        word(a, 4, COPIES)?;
        word(a, 5, COPY_STRIDE)?;
        axis(a, 3, 4, 5, 5)?;
        for (table, tail) in [(R_OUT, false), (R_OUT_TAIL, true)] {
            // X24 = Y + (ROW0 + pe·ROW_STEP + tail · local full copies ·
            //       COPY_ROWS) · Y_ROW + pe · Y_PE_STEP.
            word(a, 1, ROW0)?;
            word(a, 2, ROW_STEP)?;
            a.mov_imm64(3, pe as u64)?;
            a.mul_reg64(2, 2, 3)?;
            a.add_reg64(1, 1, 2)?;
            if tail {
                word(a, 2, PE_FULL + 8 * pe as u32)?;
                word(a, 3, COPY_ROWS)?;
                a.mul_reg64(2, 2, 3)?;
                a.add_reg64(1, 1, 2)?;
            }
            word(a, 2, Y_ROW)?;
            a.mul_reg64(1, 1, 2)?;
            word(a, 2, Y_PE_STEP)?;
            a.mov_imm64(3, pe as u64)?;
            a.mul_reg64(2, 2, 3)?;
            a.add_reg64(1, 1, 2)?;
            word(a, 2, Y_BASE)?;
            a.add_reg64(24, 2, 1)?;
            a.mov_imm64(7, SLICE_WINDOW + GATHER)?;
            if tail {
                word(a, 1, PE_FULL + 8 * pe as u32)?;
                word(a, 2, COPY_STRIDE)?;
                a.mul_reg64(1, 1, 2)?;
                a.add_reg64(7, 7, 1)?;
            }
            a.mov_reg64(8, 24)?;
            open(a, table, pe)?;
            // A copy's rows: one run of whole Y rows when the PEs split the
            // rows (gathered rows and Y rows then share their pitch), else
            // row by row. Fragment: the whole run, or the widest dividing
            // the destination, the run and Y's row pitch.
            let (by_rows, shaped) = (a.label(), a.label());
            word(a, 1, PE_ROWS)?;
            a.cmp_imm64(1, 0)?;
            a.b_cond(Condition::Eq, by_rows)?;
            word(a, 3, GATHER_ROW)?;
            word(a, 4, if tail { TAIL_ROWS } else { COPY_ROWS })?;
            a.mul_reg64(3, 3, 4)?;
            word(a, 2, Y_ROW)?;
            a.orr_reg64(2, 2, 24)?;
            a.mov_reg64(9, 3)?;
            run_fragment(a)?;
            for index in 0..2 {
                source_stride(a, index, 1)?;
                destination_stride(a, index, 1)?;
            }
            a.udiv_reg64(3, 9, 1)?;
            limit(a, 1, 3)?;
            a.b(shaped)?;
            a.bind(by_rows)?;
            word(a, 2, Y_ROW)?;
            a.orr_reg64(2, 2, 24)?;
            word(a, 3, GATHER_ROW)?;
            run_fragment(a)?;
            for index in 0..2 {
                source_stride(a, index, 1)?;
                destination_stride(a, index, 1)?;
            }
            word(a, 3, GATHER_ROW)?;
            a.udiv_reg64(3, 3, 1)?;
            limit(a, 1, 3)?;
            word(a, 4, if tail { TAIL_ROWS } else { COPY_ROWS })?;
            word(a, 5, GATHER_ROW)?;
            word(a, 6, Y_ROW)?;
            axis(a, 2, 4, 5, 6)?;
            a.bind(shaped)?;
            if !tail {
                word(a, 4, PE_FULL + 8 * pe as u32)?;
                word(a, 5, COPY_STRIDE)?;
                word(a, 6, COPY_ROWS)?;
                word(a, 1, Y_ROW)?;
                a.mul_reg64(6, 6, 1)?;
                axis(a, 3, 4, 5, 6)?;
            }
        }
    }
    region_address(a, 22, R_GATHER)?;
    publish_span(a, 22, R_MAIN - R_GATHER)?;
    slots(a, R_GATHER, SL_GATHER, pes, None)?;
    tagged_slots(a, R_OUT, SL_OUT, pes, Some(PE_FULL), 0)?;
    tagged_slots(a, R_OUT_TAIL, SL_OUT_TAIL, pes, Some(PE_TAIL), 1)
}

/// Row copies of the stationary block at X22 (X21 the resident block).
/// Calls whose channels fill more than MAX_SLICES slices per PE, whose rows
/// fit one stationary block, or outside the alignment continue at
/// STATIONARY with X21 and X22 intact.
#[allow(clippy::too_many_arguments)]
pub(super) fn emit(a: &mut RngdAssembler, element: super::ElementSource, pes: usize, fill: Label,
    stationary: Label, done: Label, returned: Label, phases: Option<u64>)
    -> Result<(), String> {
    let reject = a.label();
    let admitted = a.label();
    // Rows beyond one stationary block.
    a.load(Width::Dword, 1, 22, B_SCALARS as u32 + 16)?;
    word(a, 2, ROWS)?;
    a.cmp_reg64(2, 1)?;
    a.b_cond(Condition::Ls, reject)?;
    // S = N / channels per slice at most MAX_SLICES: every PE holds all
    // channels and the PEs split the rows (X5 = 1). Else S = N / (pes ·
    // channels per slice) whole and at most MAX_SLICES: the PEs split the
    // channels (X5 = 0).
    let shared = a.label();
    a.load(Width::Dword, 2, 22, B_SCALARS as u32 + 24)?;
    word(a, 1, OUTPUTS)?;
    a.udiv_reg64(3, 1, 2)?;
    a.mul_reg64(4, 3, 2)?;
    a.cmp_reg64(4, 1)?;
    a.b_cond(Condition::Ne, reject)?;
    a.mov_imm64(5, 1)?;
    a.cmp_imm64(3, MAX_SLICES as u16)?;
    a.b_cond(Condition::Ls, shared)?;
    a.mov_imm64(4, pes as u64)?;
    a.mul_reg64(2, 2, 4)?;
    a.udiv_reg64(3, 1, 2)?;
    a.mul_reg64(4, 3, 2)?;
    a.cmp_reg64(4, 1)?;
    a.b_cond(Condition::Ne, reject)?;
    a.mov_imm64(5, 0)?;
    a.bind(shared)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Eq, reject)?;
    a.cmp_imm64(3, MAX_SLICES as u16)?;
    a.b_cond(Condition::Hi, reject)?;
    for (base, stride) in [(X_BASE, Some(X_STRIDE)), (W_BASE, Some(W_STRIDE)), (Y_BASE, None)] {
        word(a, 1, base)?;
        if let Some(stride) = stride {
            word(a, 2, stride)?;
            a.orr_reg64(1, 1, 2)?;
        }
        a.mov_imm64(2, 31)?;
        a.and_reg64(1, 1, 2)?;
        a.cmp_imm64(1, 0)?;
        a.b_cond(Condition::Ne, reject)?;
    }
    a.b(admitted)?;
    a.bind(reject)?;
    a.b(stationary)?;
    a.bind(admitted)?;
    phase_start(a, phases)?;
    a.store(Width::Dword, 5, 31, PE_ROWS)?;
    a.store(Width::Dword, 3, 31, SLICES)?;
    a.mov_imm64(1, 64)?;
    a.udiv_reg64(1, 1, 3)?;
    a.store(Width::Dword, 1, 31, COPIES)?;
    a.mov_imm64(2, SLICE_STRIDE)?;
    a.mul_reg64(2, 2, 3)?;
    a.store(Width::Dword, 2, 31, COPY_STRIDE)?;
    a.store(Width::Dword, 22, 31, BLOCK)?;
    a.load(Width::Dword, 1, 22, B_SCALARS as u32 + 24)?;
    a.mul_reg64(1, 1, 3)?;
    a.store(Width::Dword, 1, 31, PE_CHANNELS)?;
    a.load(Width::Dword, 1, 22, B_SCALARS as u32)?;
    a.store(Width::Dword, 1, 31, ROW_BYTES)?;
    element.load(a, 1)?;
    a.store(Width::Dword, 1, 31, ELEMENT)?;
    // Channel steps between PEs when they split the channels.
    word(a, 2, PE_CHANNELS)?;
    word(a, 3, PE_ROWS)?;
    a.cmp_imm64(3, 0)?;
    a.csel64(2, 2, 31, Condition::Eq)?;
    a.mul_reg64(4, 2, 1)?;
    a.store(Width::Dword, 4, 31, Y_PE_STEP)?;
    word(a, 4, W_STRIDE)?;
    a.mul_reg64(4, 2, 4)?;
    a.store(Width::Dword, 4, 31, W_PE_STEP)?;
    a.load(Width::Dword, 2, 22, B_SCALARS as u32 + 24)?;
    a.mul_reg64(2, 2, 1)?;
    a.store(Width::Dword, 2, 31, PIECE)?;
    word(a, 3, SLICES)?;
    a.mul_reg64(2, 2, 3)?;
    a.store(Width::Dword, 2, 31, GATHER_ROW)?;
    // Rows per copy: the block's rows within the gather area.
    a.mov_imm64(1, COMMIT - GATHER)?;
    a.udiv_reg64(1, 1, 2)?;
    a.load(Width::Dword, 3, 22, B_SCALARS as u32 + 16)?;
    a.cmp_reg64(1, 3)?;
    a.csel64(1, 1, 3, Condition::Cc)?;
    a.store(Width::Dword, 1, 31, MAX_COPY_ROWS)?;
    word(a, 1, OUTPUTS)?;
    element.load(a, 2)?;
    a.mul_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 31, Y_ROW)?;
    a.add_imm64(1, 31, SCALAR_BYTES as u16)?;
    a.add_imm64(1, 1, 255)?;
    a.lsr_imm64(1, 1, 8)?;
    a.lsl_imm64(1, 1, 8)?;
    a.store(Width::Dword, 1, 31, REGION)?;
    // Main copy for the per-pass row counts.
    region_address(a, 23, R_MAIN)?;
    a.store(Width::Dword, 23, 31, MAIN_COPY)?;
    a.add_imm64(1, 22, B_MAIN as u16)?;
    a.mov_reg64(2, 23)?;
    a.mov_imm64(3, (MAIN_BYTES as u64).div_ceil(8))?;
    let copy = a.label();
    a.bind(copy)?;
    a.load(Width::Dword, 4, 1, 0)?;
    a.store(Width::Dword, 4, 2, 0)?;
    a.add_imm64(1, 1, 8)?;
    a.add_imm64(2, 2, 8)?;
    a.sub_imm64(3, 3, 1)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Ne, copy)?;
    // Fragments: 256 bytes for whole-fragment rows on 256-byte bases.
    for (base, stride, frag) in [(X_BASE, X_STRIDE, FRAG_X), (W_BASE, W_STRIDE, FRAG_W)] {
        word(a, 2, base)?;
        word(a, 3, stride)?;
        a.orr_reg64(2, 2, 3)?;
        word(a, 3, ROW_BYTES)?;
        fragment(a)?;
        a.store(Width::Dword, 1, 31, frag)?;
    }
    // Inputs in lead SCM reach the DMA engines through a cache clean.
    for (base, stride, rows) in [(X_BASE, X_STRIDE, ROWS), (W_BASE, W_STRIDE, OUTPUTS)] {
        let far = a.label();
        word(a, 24, base)?;
        a.mov_imm64(1, SLICE_WINDOW)?;
        a.cmp_reg64(24, 1)?;
        a.b_cond(Condition::Cs, far)?;
        word(a, 1, stride)?;
        word(a, 2, rows)?;
        a.mul_reg64(25, 1, 2)?;
        publish_span_register(a, 24, 25)?;
        a.bind(far)?;
    }
    weight_descriptors(a, pes)?;
    phase_stop(a, phases, 8)?;

    let imm = TucOperand::Immediate;
    let empty = [imm(0); 4];
    let op4 = TucCommand::registers(4, [0; 4], false)?;
    let dma = TucCommand::dma_w([0, 1, 2, 3])?;
    let wait_tag = |tag: u16| (TucCommand::wait(false, 1, tag), empty);
    // Variant v = first pass (weights and TRF) + 2 · short last copy.
    let pass_batch = |variant: usize| -> Vec<(TucCommand, [TucOperand; 4])> {
        let (first, tail) = (variant & 1 != 0, variant & 2 != 0);
        let mut batch = Vec::new();
        if first { batch.push((dma, fused(SL_WEIGHT))); }
        batch.push((dma, fused(SL_IN)));
        if tail { batch.push((dma, fused(SL_IN_TAIL))); }
        if first { batch.push(wait_tag(0)); }
        batch.push(wait_tag(1));
        if tail { batch.push(wait_tag(2)); }
        if first {
            for register in 5..=8 {
                batch.push((op4, [TucOperand::Register(register), imm(0), imm(0), imm(0)]));
            }
            batch.extend([(TucCommand::execute(true, 0, 0x141), empty),
                (TucCommand::wait(true, 0, 0), empty)]);
        }
        batch.extend([
            (op4, [TucOperand::Register(9), imm(0), imm(0), imm(0)]),
            (TucCommand::execute(false, 0, 0x27), empty),
            (TucCommand::wait(false, 0, 0), empty),
            (dma, fused(SL_GATHER)), wait_tag(0),
            (dma, fused(SL_OUT)),
        ]);
        if tail { batch.push((dma, fused(SL_OUT_TAIL))); }
        batch.push(wait_tag(0));
        if tail { batch.push(wait_tag(1)); }
        batch
    };

    let (next_pass, finished) = (a.label(), a.label());
    a.store(Width::Dword, 31, 31, ROW0)?;
    a.bind(next_pass)?;
    word(a, 1, ROW0)?;
    word(a, 2, ROWS)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cs, finished)?;
    phase_start(a, phases)?;
    // Pass rows: min(rows left, copies · block rows); Q = ⌈pass / copies⌉,
    // over the copies of every PE when the PEs split the rows.
    a.sub_reg64(2, 2, 1)?;
    word(a, 3, COPIES)?;
    word(a, 4, PE_ROWS)?;
    a.mov_imm64(5, pes as u64)?;
    a.mul_reg64(5, 3, 5)?;
    a.cmp_imm64(4, 0)?;
    a.csel64(3, 5, 3, Condition::Ne)?;
    word(a, 4, MAX_COPY_ROWS)?;
    a.mul_reg64(4, 3, 4)?;
    a.cmp_reg64(2, 4)?;
    a.csel64(2, 2, 4, Condition::Cc)?;
    // Rows split: a pass of at least one row per copy takes whole copies of
    // equal rows and leaves the remainder to the next pass, whose copies of
    // one row start at the lead. A short last copy would sit on one PE other
    // than the lead, and a batch's WAIT on a transfer with an empty lead slot
    // returns before that PE's rows land (the last row of a 1190-row QK
    // product differed launch to launch,
    // `benchmarks/rngd-matmul-repeat-20261003T065749`).
    let whole = a.label();
    word(a, 6, PE_ROWS)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Eq, whole)?;
    a.udiv_reg64(5, 2, 3)?;
    a.cmp_imm64(5, 0)?;
    a.b_cond(Condition::Eq, whole)?;
    a.mul_reg64(2, 5, 3)?;
    a.bind(whole)?;
    a.store(Width::Dword, 2, 31, PASS_ROWS)?;
    a.add_reg64(4, 2, 3)?;
    a.sub_imm64(4, 4, 1)?;
    a.udiv_reg64(4, 4, 3)?;
    a.store(Width::Dword, 4, 31, COPY_ROWS)?;
    // Full copies ⌊pass / Q⌋ and the short last copy's rows.
    a.udiv_reg64(5, 2, 4)?;
    a.store(Width::Dword, 5, 31, FULL_COPIES)?;
    a.mul_reg64(6, 5, 4)?;
    a.sub_reg64(6, 2, 6)?;
    a.store(Width::Dword, 6, 31, TAIL_ROWS)?;
    // Per PE: full copies and the short copy. Rows split: PE p holds copies
    // p·C .. p·C + C of the pass, its first row p·C·Q; channels split: every
    // PE holds all copies of the pass rows.
    let (split_rows, per_pe) = (a.label(), a.label());
    word(a, 7, PE_ROWS)?;
    a.cmp_imm64(7, 0)?;
    a.b_cond(Condition::Ne, split_rows)?;
    a.store(Width::Dword, 31, 31, ROW_STEP)?;
    a.cmp_imm64(6, 0)?;
    a.mov_imm64(7, 1)?;
    a.csel64(7, 7, 31, Condition::Ne)?;
    for pe in 0..MAX_PES as u32 {
        a.store(Width::Dword, 5, 31, PE_FULL + 8 * pe)?;
        a.store(Width::Dword, 7, 31, PE_TAIL + 8 * pe)?;
    }
    a.b(per_pe)?;
    a.bind(split_rows)?;
    word(a, 8, COPIES)?;
    a.mul_reg64(7, 8, 4)?;
    a.store(Width::Dword, 7, 31, ROW_STEP)?;
    for pe in 0..MAX_PES as u32 {
        // full = min(C, max(0, FULL − p·C)); tail when p·C ≤ FULL < p·C + C.
        a.mov_imm64(9, u64::from(pe))?;
        a.mul_reg64(9, 9, 8)?;
        a.sub_reg64(10, 5, 9)?;
        a.cmp_reg64(5, 9)?;
        a.csel64(10, 10, 31, Condition::Hi)?;
        a.cmp_reg64(10, 8)?;
        a.csel64(11, 10, 8, Condition::Cc)?;
        a.store(Width::Dword, 11, 31, PE_FULL + 8 * pe)?;
        // tail: TAIL > 0 and FULL − p·C in [0, C).
        a.cmp_reg64(5, 9)?;
        a.mov_imm64(11, 0)?;
        a.mov_imm64(12, 1)?;
        a.csel64(11, 12, 11, Condition::Cs)?;
        a.cmp_reg64(10, 8)?;
        a.csel64(11, 11, 31, Condition::Cc)?;
        a.cmp_imm64(6, 0)?;
        a.csel64(11, 11, 31, Condition::Ne)?;
        if pe as usize >= pes {
            a.store(Width::Dword, 31, 31, PE_FULL + 8 * pe)?;
            a.mov_imm64(11, 0)?;
        }
        a.store(Width::Dword, 11, 31, PE_TAIL + 8 * pe)?;
    }
    a.bind(per_pe)?;
    // Main rows: Q per slice.
    word(a, 23, MAIN_COPY)?;
    a.store(Width::Half, 4, 23, FETCH_ROWS)?;
    a.store(Width::Half, 4, 23, ITER_ROWS)?;
    a.store(Width::Half, 4, 23, COMMIT_ROWS)?;
    word(a, 22, BLOCK)?;
    a.load(Width::Dword, 3, 22, B_SCALARS as u32 + 8)?;
    a.mul_reg64(3, 3, 4)?;
    a.store(Width::Word, 3, 23, FETCH_FLITS)?;
    publish_span(a, 23, MAIN_BYTES as u64)?;
    input_descriptors(a, pes)?;
    output_descriptors(a, pes)?;
    a.adr(29, fill)?;
    word(a, 22, BLOCK)?;
    a.add_imm64(28, 22, B_TRF as u16)?;
    word(a, 23, MAIN_COPY)?;
    // Variant: first pass + 2 · short last copy.
    word(a, 1, ROW0)?;
    a.cmp_imm64(1, 0)?;
    a.mov_imm64(2, 1)?;
    a.mov_imm64(3, 0)?;
    a.csel64(1, 2, 3, Condition::Eq)?;
    word(a, 2, TAIL_ROWS)?;
    a.cmp_imm64(2, 0)?;
    a.mov_imm64(2, 2)?;
    a.csel64(2, 2, 3, Condition::Ne)?;
    a.orr_reg64(24, 1, 2)?;
    let submitted = a.label();
    for variant in 0..4_usize {
        let skip = a.label();
        a.cmp_imm64(24, variant as u16)?;
        a.b_cond(Condition::Ne, skip)?;
        let mut batch = preamble()?;
        batch.extend(pass_batch(variant));
        submit(a, &batch, returned)?;
        a.b(submitted)?;
        a.bind(skip)?;
    }
    a.bind(submitted)?;
    phase_stop(a, phases, 10)?;
    word(a, 1, ROW0)?;
    word(a, 2, PASS_ROWS)?;
    a.add_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 31, ROW0)?;
    a.b(next_pass)?;

    a.bind(finished)?;
    // Y in lead SCM: drop stale lines over the DMA-written rows.
    word(a, 24, Y_BASE)?;
    a.mov_imm64(1, SLICE_WINDOW)?;
    a.cmp_reg64(24, 1)?;
    a.b_cond(Condition::Cs, done)?;
    word(a, 1, ROWS)?;
    word(a, 2, Y_ROW)?;
    a.mul_reg64(9, 1, 2)?;
    cache_lines(a, 24, CacheOperation::Invalidate)?;
    a.b(done)
}
