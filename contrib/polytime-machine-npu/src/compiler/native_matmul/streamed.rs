//! Weight-streamed matrix product of one input row.
//!
//! Every slice of a fused PE holds the input row in its TRF. The PE's P
//! output channels spread over S slices, channel `s·R + r` in row r of slice
//! s, so each slice streams its R = P/S weight rows through the DPE. Main0
//! and Main1 take the EXECs in turn, two weight rows each, and SETSFR moves
//! their fetch and commit bases. A product root adds sixteen consecutive K
//! products and the accumulator adds the roots in K order, as the
//! weight-stationary form does, so both forms give the same sums.
//!
//! All weights stay in slice SRAM for the call. They stream in at most
//! eight chunks of CR rows per slice, each on its own DMA tag, and a chunk's
//! EXECs start once its weights land, so the DPE follows the transfer. The
//! sums of a slice lie in consecutive eight-byte cells; one gather moves
//! each slice's R sums as one fragment into lead SCM in channel order, and
//! the core keeps the first value of every cell. S is the smallest divisor
//! of P at which the DPE runs a slice's rows within 60 % of their transfer
//! time, so the input row reaches few slices. BF16 outputs round to nearest
//! even in Commit; Y in HBM takes the packed rows from an SCM copy in one
//! transfer per PE. The core builds the TUC batches at run time.

use crate::compiler::device::NativeGroupedBf16Gemv;
use crate::compiler::isa::{Condition, Label, RngdAssembler, TucCommand, Width};

use super::stationary::{clear_descriptor, destination_stride, fragment, limit, run_fragment,
    source_stride};
use super::{cache_lines, globalize, phase_start, phase_stop, publish_span_register, region_address,
    CacheOperation, FOLD_BYTES, OUTPUTS, OUT_ELEMENT, OUT_K, OUT_KIND, REGION, REGION_BYTES, ROWS,
    SCALAR_BYTES, SLICE_WINDOW, WINDOW, W_BASE, W_STRIDE, X_BASE, Y_BASE};

/// Slice SRAM: the input row, the committed sums and the weight rows.
const INPUT: u64 = 0x0_0000;
const COMMIT: u64 = 0x0_4000;
const WEIGHTS: u64 = 0x0_8000;
const SRAM_END: u64 = 0x8_0000;
const SLICE_STRIDE: u64 = 0x40_0000;
/// Widest K: one input row in the TRF.
pub(super) const MAX_K: u64 = 8192;
/// Rows per slice: their sums (eight bytes each, an odd last row's pair
/// partner included) stay below the weight rows and form one gather
/// fragment of at most 8 KiB.
const MAX_SLICE_ROWS: u16 = 1022;
/// Weight chunks of one call; each carries its own DMA tag.
const MAX_CHUNKS: u64 = 8;
/// Rows of one chunk: its EXECs fit one batch table.
const MAX_CHUNK_ROWS: u16 = 24;
/// Tensor DMA bytes per ns of one PE; one EXEC of two rows takes
/// `EXEC_NS + EXEC_PS_PER_K · K / 1000` ns.
const DMA_BYTES_PER_NS: u64 = 102;
const EXEC_NS: u64 = 250;
const EXEC_PS_PER_K: u64 = 206;
/// SCM past the descriptor region: the gathered sums (eight bytes per
/// channel), then the packed copy of an HBM Y.
const RING_BASE: u64 = (REGION_BYTES as u64).next_multiple_of(256);
const RING_BYTES: u64 = FOLD_BYTES as u64 - 256;
/// Batch table limits: command words and operand cells of one batch.
const BATCH_WORDS: u16 = 60;
const BATCH_CELLS: u16 = 60;

// Region offsets: 256-byte descriptors, four per set (one per fused PE).
const D_IN: u64 = 0x0000;
/// Weight chunk c: set c from D_W.
const D_W: u64 = 0x0400;
const D_G: u64 = 0x2400;
const D_Y: u64 = 0x2800;
/// The batch table: operand cells, then command words.
const T_CELLS: u64 = 0x2c00;
const T_WORDS: u64 = 0x2e00;

// Frame words in the schedule-exclusive scalar area.
/// Text address where a call outside this form continues.
pub(super) const FALLBACK: u32 = 256;
const BLOCK: u32 = 264;
const PE_ROWS: u32 = 272;
const SLICES: u32 = 280;
const SLICE_ROWS: u32 = 288;
const CHUNK_ROWS: u32 = 296;
const CHUNKS: u32 = 304;
const ROW_BYTES: u32 = 312;
const FRAG_X: u32 = 320;
const FRAG_W: u32 = 328;
const STAGE: u32 = 336;
/// Packed rows: Y in lead SCM, or the SCM copy of an HBM Y.
const TARGET: u32 = 352;
const Y_HBM: u32 = 360;
/// The next chunk whose EXECs a batch takes.
const ITER: u32 = 368;
const FRAG_Y: u32 = 408;

// Block data of one K width: FP32 and BF16 Main images, the TRF image and
// the least slice count.
const B_MAIN: u64 = 0;
const B_MAIN_BF16: u64 = 1536;
const B_TRF: u64 = 3072;
const B_SCALARS: u64 = 3328;
const B_BYTES: usize = 3584;

/// DMA tags: the input row, weight chunk c at `TAG_W + c`, the gather and
/// the packed rows.
const TAG_IN: u64 = 0;
const TAG_W: u64 = 1;
const TAG_G: u64 = 13;
const TAG_Y: u64 = 14;
const EMPTY_SLOT: u64 = 0xffff_ffff;

/// K widths of the streamed form.
pub(super) const fn admits(columns: u64) -> bool {
    columns > 0 && columns % 128 == 0 && columns <= MAX_K
}

/// The least slices per PE at which the DPE runs a slice's rows within 60 %
/// of their weight transfer time: R/2 · t_exec ≤ 0.6 · P · 2K / rate.
fn least_slices(columns: u64) -> u64 {
    let exec_ps = 1000 * EXEC_NS + EXEC_PS_PER_K * columns;
    (DMA_BYTES_PER_NS * exec_ps).div_ceil(2400 * columns).clamp(1, 64)
}

/// The Main image (two weight rows per EXEC, sums eight bytes apart), the
/// TRF image (one input row) and the least slice count of K = COLUMNS, or
/// `None` outside the form.
pub(super) fn block(a: &mut RngdAssembler, columns: u64) -> Result<Option<Label>, String> {
    if !admits(columns) { return Ok(None); }
    let gemv = NativeGroupedBf16Gemv::new(columns)?;
    if gemv.input_bytes != 2 * columns { return Ok(None); }
    let configuration = gemv.configuration(0x1000, 0x1_0000_0000, 0x3_0000_0000)?;
    let mut main = configuration.main_sfr.clone();
    main.set_u32(0x18, WEIGHTS as u32)?;
    main.set_u32(0x108, COMMIT as u32)?;
    main.set_i32(0x120, 8)?;
    let mut trf = configuration.trf_sfr;
    let flits = u64::from(gemv.reduction_flits);
    let put16 = |bytes: &mut [u8; 256], at: usize, value: u64| -> Result<(), String> {
        let value = u16::try_from(value).map_err(|_| "streamed TRF field exceeds u16")?;
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
        Ok(())
    };
    put16(&mut trf, 0x10, 4 * flits)?;
    put16(&mut trf, 0x40, flits)?;
    put16(&mut trf, 0x44, 4 * flits)?;
    let geometry = 0x0010_0100_0000_0004_u64 | (flits << 28);
    trf[0x80..0x88].copy_from_slice(&geometry.to_le_bytes());
    let mut data = vec![0_u8; B_BYTES];
    data[B_MAIN as usize..][..main.bytes().len()].copy_from_slice(main.bytes());
    // BF16 sums: Commit rounds each FP32 sum to nearest even.
    let commit_bytes = main.bytes()[0x10c];
    main.set_u8(0x100, 1)?;
    main.set_u8(0x10d, commit_bytes / 2)?;
    data[B_MAIN_BF16 as usize..][..main.bytes().len()].copy_from_slice(main.bytes());
    data[B_TRF as usize..][..256].copy_from_slice(&trf);
    data[B_SCALARS as usize..][..8].copy_from_slice(&least_slices(columns).to_le_bytes());
    let over = a.label();
    a.b(over)?;
    let label = a.append_data_aligned(&data, 256)?;
    a.bind(over)?;
    Ok(Some(label))
}

/// Whether one call takes the streamed form: one row, channels whole per
/// fused PE, a slice count from the width's least count up to 64 dividing
/// a PE's channels, slice rows and their weights within a slice, chunks
/// within a batch table, 32-byte aligned operands with the weights in HBM,
/// the gathered cells within SCM, and each PE's packed run of whole
/// 32-byte units.
#[allow(clippy::too_many_arguments)]
pub(crate) fn accepts(columns: u64, rows: u64, outputs: u64, element: u64, pes: u64, aligned: bool,
    weights_in_hbm: bool, output_in_hbm: bool) -> bool {
    if !admits(columns) || rows != 1 || pes == 0 || outputs % pes != 0 || !aligned || !weights_in_hbm {
        return false;
    }
    let pe_rows = outputs / pes;
    let mut slices = least_slices(columns);
    while slices <= 64 && pe_rows % slices != 0 { slices += 1; }
    if slices > 64 { return false; }
    let slice_rows = pe_rows / slices;
    let chunk_rows = 2 * ((slice_rows + 1) / 2).div_ceil(MAX_CHUNKS);
    let scm = outputs * 8 + if output_in_hbm { outputs * element } else { 0 };
    slice_rows <= u64::from(MAX_SLICE_ROWS) && slice_rows * 2 * columns <= SRAM_END - WEIGHTS
        && chunk_rows <= u64::from(MAX_CHUNK_ROWS) && scm <= RING_BYTES
        && (!output_in_hbm || (pe_rows * element) % 32 == 0)
}

/// The tree depth (`+0xe9`) the width's streamed Main gives its DPE roots.
pub(crate) fn depth(columns: u64) -> Option<u8> {
    let gemv = NativeGroupedBf16Gemv::new(columns).ok()?;
    let configuration = gemv.configuration(0x1000, 0x1_0000_0000, 0x3_0000_0000).ok()?;
    Some(configuration.main_sfr.bytes()[0xe9])
}

/// Branch to REJECT unless frame word WORD has its low five bits clear.
fn aligned(a: &mut RngdAssembler, word: u32, reject: Label) -> Result<(), String> {
    a.load(Width::Dword, 1, 31, word)?;
    a.mov_imm64(2, 31)?;
    a.and_reg64(1, 1, 2)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Ne, reject)
}

/// Chunk J (X14): X12 = its first row r0 = J·CR, X13 = its rows
/// min(CR, R − r0). Uses X9.
fn chunk_rows(a: &mut RngdAssembler) -> Result<(), String> {
    a.load(Width::Dword, 13, 31, CHUNK_ROWS)?;
    a.mul_reg64(12, 14, 13)?;
    a.load(Width::Dword, 9, 31, SLICE_ROWS)?;
    a.sub_reg64(9, 9, 12)?;
    a.cmp_reg64(13, 9)?;
    a.csel64(13, 13, 9, Condition::Cc)
}

/// Clean BYTES of descriptors at X22 for the DMA engines.
fn publish_descriptors(a: &mut RngdAssembler, bytes: u64) -> Result<(), String> {
    a.mov_imm64(9, bytes)?;
    cache_lines(a, 22, CacheOperation::Clean)
}

// The batch table: X24 walks the command words, X25 counts the operand
// cells and X26 holds the first cell.

fn begin_batch(a: &mut RngdAssembler) -> Result<(), String> {
    region_address(a, 24, T_WORDS)?;
    region_address(a, 26, T_CELLS)?;
    a.mov_imm64(25, 0)
}

/// Append the command word in X{register}.
fn push_register(a: &mut RngdAssembler, register: u8) -> Result<(), String> {
    a.emit_word(0xb800_4400 | (24 << 5) | u32::from(register)); // str w, [x24], #4
    Ok(())
}

fn push(a: &mut RngdAssembler, word: u32) -> Result<(), String> {
    a.mov_imm64(1, u64::from(word))?;
    push_register(a, 1)
}

/// Append WORD whose operand slots take the next cells, filled from
/// X{values}. Uses X1..X3.
fn push_cells(a: &mut RngdAssembler, word: u32, values: &[u8]) -> Result<(), String> {
    a.emit_word(0x8b00_0c00 | (25 << 16) | (26 << 5) | 2); // add x2, x26, x25, lsl #3
    a.mov_imm64(1, u64::from(word))?;
    for (slot, &register) in values.iter().enumerate() {
        a.store(Width::Dword, register, 2, 8 * slot as u32)?;
        a.add_imm64(3, 25, slot as u16)?;
        a.lsl_imm64(3, 3, (19 - 6 * slot) as u8)?;
        a.orr_reg64(1, 1, 3)?;
    }
    push_register(a, 1)?;
    a.add_imm64(25, 25, values.len() as u16)
}

/// The IMM2SFR, page-table LOADSFR, IMM2SFR prefix of every batch. Uses
/// X1..X5.
fn push_preamble(a: &mut RngdAssembler, fill: Label) -> Result<(), String> {
    a.mov_imm64(5, 0x0000_0001_00ff_0030)?;
    push_cells(a, TucCommand::imm_to_sfr(0, 1)?.0, &[5])?;
    a.adr(5, fill)?;
    a.mov_imm64(4, 0xff_0200_1000_0000)?;
    a.orr_reg64(5, 5, 4)?;
    push_cells(a, TucCommand::registers(4, [0; 4], false)?.0, &[5])?;
    a.mov_imm64(5, 0x0000_0001_00ff_0200)?;
    push_cells(a, TucCommand::imm_to_sfr(0, 128)?.0, &[5])
}

/// Append a DMA WAIT on the tag in X{tag}. Uses X1.
fn push_dma_wait(a: &mut RngdAssembler, tag: u8) -> Result<(), String> {
    a.mov_imm64(1, u64::from(TucCommand::wait(false, 1, 0).0))?;
    a.orr_reg64(1, 1, tag)?;
    push_register(a, 1)
}

/// Append a fused DMA_W of the descriptor set X{set} (1 KiB apart) at
/// region offset TABLE with the tag in X{tag}. Uses X1..X8, X10.
fn push_dma(a: &mut RngdAssembler, pes: usize, table: u64, set: u8, tag: u8)
    -> Result<(), String> {
    region_address(a, 5, table)?;
    a.lsl_imm64(1, set, 10)?;
    a.add_reg64(5, 5, 1)?;
    a.lsl_imm64(4, tag, 40)?;
    for pe in (0..4_u8).rev() {
        let register = 5 + pe;
        if usize::from(pe) >= pes {
            a.mov_imm64(register, EMPTY_SLOT)?;
            continue;
        }
        if pe > 0 {
            a.add_imm64(register, 5, 256 * u16::from(pe))?;
            a.load(Width::Dword, 1, 31, WINDOW)?;
            a.add_reg64(register, register, 1)?;
        }
        a.orr_reg64(register, register, 4)?;
    }
    push_cells(a, TucCommand::dma_w([0; 4])?.0, &[5, 6, 7, 8])
}

/// Append the DMA_W of weight chunk X14 (set X14, tag TAG_W + X14). Uses
/// X1..X8, X10, X15.
fn push_weights(a: &mut RngdAssembler, pes: usize) -> Result<(), String> {
    a.add_imm64(15, 14, TAG_W as u16)?;
    push_dma(a, pes, D_W, 14, 15)
}

/// Wait until the TUC queue drains. Uses X11..X13, X16.
fn drain(a: &mut RngdAssembler, stalled: Label) -> Result<(), String> {
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(stalled))
}

/// Copy the batch table into a drained queue at its tail and publish the
/// tail; `complete` polls until the batch retires. Uses X1..X5, X10..X16.
fn publish(a: &mut RngdAssembler, complete: bool, stalled: Label) -> Result<(), String> {
    a.mov_imm64(12, 0x0c00_0000)?;
    a.load(Width::Dword, 11, 12, 0x28)?;
    let (cells, cells_done, words, words_done) = (a.label(), a.label(), a.label(), a.label());
    a.mov_reg64(1, 26)?;
    a.add_imm64(2, 12, 0x200)?;
    a.mov_reg64(3, 25)?;
    a.bind(cells)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Eq, cells_done)?;
    a.emit_word(0xf840_8424); // ldr x4, [x1], #8
    a.emit_word(0xf800_8444); // str x4, [x2], #8
    a.sub_imm64(3, 3, 1)?;
    a.b(cells)?;
    a.bind(cells_done)?;
    region_address(a, 1, T_WORDS)?;
    a.bind(words)?;
    a.cmp_reg64(1, 24)?;
    a.b_cond(Condition::Cs, words_done)?;
    a.emit_word(0xb840_4424); // ldr w4, [x1], #4
    a.emit_word(0x9240_1565); // and x5, x11, #63
    a.emit_word(0x8b05_0985); // add x5, x12, x5, lsl #2
    a.store(Width::Word, 4, 5, 0x100)?;
    a.add_imm64(11, 11, 1)?;
    a.b(words)?;
    a.bind(words_done)?;
    a.dsb_sy();
    a.mov_imm64(5, 63)?;
    a.and_reg64(11, 11, 5)?;
    a.store(Width::Dword, 11, 12, 0x28)?;
    if complete { a.drain_tuc_queue_with_timeout(11, 12, 13, 14, Some(stalled))?; }
    Ok(())
}

/// Weight descriptors of chunk X14 (set X14): PE p moves rows
/// `p·P + s·R + r0 .. + CR'` of every slice s into the slice's SRAM at row
/// r0. Uses X1..X9, X12, X13, X22.
fn weight_chunk(a: &mut RngdAssembler, pes: usize) -> Result<(), String> {
    chunk_rows(a)?;
    region_address(a, 22, D_W)?;
    a.lsl_imm64(1, 14, 10)?;
    a.add_reg64(22, 22, 1)?;
    a.load(Width::Dword, 1, 31, FRAG_W)?;
    a.load(Width::Dword, 2, 31, ROW_BYTES)?;
    a.udiv_reg64(3, 2, 1)?;
    a.load(Width::Dword, 4, 31, W_STRIDE)?;
    a.load(Width::Dword, 5, 31, SLICES)?;
    a.load(Width::Dword, 6, 31, SLICE_ROWS)?;
    a.mul_reg64(6, 6, 4)?; // R·W_STRIDE between slices
    // X7 = W_BASE + r0·W_STRIDE, X8 = P·W_STRIDE between PEs.
    a.mul_reg64(7, 12, 4)?;
    a.load(Width::Dword, 8, 31, W_BASE)?;
    a.add_reg64(7, 7, 8)?;
    a.load(Width::Dword, 8, 31, PE_ROWS)?;
    a.mul_reg64(8, 8, 4)?;
    // X9 = SLICE_WINDOW + WEIGHTS + r0·row bytes.
    a.mul_reg64(9, 12, 2)?;
    a.mov_imm64(1, SLICE_WINDOW + WEIGHTS)?;
    a.add_reg64(9, 9, 1)?;
    for pe in 0..pes as u32 {
        if pe > 0 { a.add_imm64(22, 22, 256)?; }
        clear_descriptor(a)?;
        a.store(Width::Dword, 7, 22, 0x10)?;
        a.store(Width::Dword, 9, 22, 0x18)?;
        a.load(Width::Dword, 1, 31, FRAG_W)?;
        limit(a, 1, 3)?;
        for axis in 0..2 {
            source_stride(a, axis, 1)?;
            destination_stride(a, axis, 1)?;
        }
        limit(a, 2, 13)?;
        source_stride(a, 2, 4)?;
        destination_stride(a, 2, 2)?;
        limit(a, 3, 5)?;
        source_stride(a, 3, 6)?;
        a.mov_imm64(1, SLICE_STRIDE)?;
        destination_stride(a, 3, 1)?;
        a.add_reg64(7, 7, 8)?;
    }
    region_address(a, 22, D_W)?;
    a.lsl_imm64(1, 14, 10)?;
    a.add_reg64(22, 22, 1)?;
    publish_descriptors(a, 256 * pes as u64)
}

/// Append chunk X14's block: the wait for its weights and its EXECs, rows
/// 2e, 2e + 1 of the chunk from SRAM row r0 + 2e, sums at COMMIT + 8·row.
/// Uses X1..X3, X5..X9, X12, X13, X15..X18.
fn push_chunk(a: &mut RngdAssembler) -> Result<(), String> {
    a.add_imm64(15, 14, TAG_W as u16)?;
    push_dma_wait(a, 15)?;
    chunk_rows(a)?;
    a.load(Width::Dword, 17, 31, ROW_BYTES)?;
    a.mul_reg64(16, 12, 17)?;
    a.mov_imm64(1, WEIGHTS)?;
    a.add_reg64(16, 16, 1)?; // X16 = fetch base of the pair
    a.lsl_imm64(18, 12, 3)?;
    a.mov_imm64(1, COMMIT)?;
    a.add_reg64(18, 18, 1)?; // X18 = commit base of the pair
    a.add_imm64(13, 13, 1)?;
    a.lsr_imm64(13, 13, 1)?; // X13 = EXECs
    a.mov_imm64(12, 0)?; // X12 = context
    let (exec, execs_done) = (a.label(), a.label());
    a.bind(exec)?;
    a.cmp_imm64(13, 0)?;
    a.b_cond(Condition::Eq, execs_done)?;
    a.mov_reg64(5, 16)?;
    a.mov_reg64(6, 18)?;
    a.lsl_imm64(1, 12, 11)?;
    a.mov_imm64(7, (4 << 32) | 0xff_1018)?;
    a.add_reg64(7, 7, 1)?;
    a.mov_imm64(8, (4 << 32) | 0xff_1108)?;
    a.add_reg64(8, 8, 1)?;
    let set = TucCommand::registers(2, [0; 4], false)?.0;
    push_cells(a, set, &[5, 7])?;
    push_cells(a, set, &[6, 8])?;
    a.lsl_imm64(1, 12, 16)?;
    a.mov_imm64(2, u64::from(TucCommand::execute(false, 0, 0x27).0))?;
    a.orr_reg64(1, 1, 2)?;
    push_register(a, 1)?;
    a.mov_imm64(1, u64::from(TucCommand::wait(false, 0, 0).0))?;
    a.orr_reg64(1, 1, 12)?;
    push_register(a, 1)?;
    a.add_reg64(16, 16, 17)?;
    a.add_reg64(16, 16, 17)?;
    a.add_imm64(18, 18, 16)?;
    a.mov_imm64(1, 1)?;
    a.eor_reg64(12, 12, 1)?;
    a.sub_imm64(13, 13, 1)?;
    a.b(exec)?;
    a.bind(execs_done)
}

/// Append chunk blocks from frame word ITER while they fit the batch table,
/// advancing ITER. Uses X1..X18.
fn push_chunks(a: &mut RngdAssembler) -> Result<(), String> {
    let (next, full) = (a.label(), a.label());
    a.bind(next)?;
    a.load(Width::Dword, 14, 31, ITER)?;
    a.load(Width::Dword, 1, 31, CHUNKS)?;
    a.cmp_reg64(14, 1)?;
    a.b_cond(Condition::Cs, full)?;
    // The block takes 1 + 4E words and 4E cells, E = ceil(CR'/2).
    chunk_rows(a)?;
    a.add_imm64(13, 13, 1)?;
    a.lsr_imm64(13, 13, 1)?;
    a.lsl_imm64(13, 13, 2)?;
    a.add_reg64(1, 25, 13)?;
    a.cmp_imm64(1, BATCH_CELLS)?;
    a.b_cond(Condition::Hi, full)?;
    region_address(a, 1, T_WORDS)?;
    a.sub_reg64(1, 24, 1)?;
    a.lsr_imm64(1, 1, 2)?;
    a.add_reg64(1, 1, 13)?;
    a.add_imm64(1, 1, 1)?;
    a.cmp_imm64(1, BATCH_WORDS)?;
    a.b_cond(Condition::Hi, full)?;
    push_chunk(a)?;
    a.load(Width::Dword, 14, 31, ITER)?;
    a.add_imm64(14, 14, 1)?;
    a.store(Width::Dword, 14, 31, ITER)?;
    a.b(next)?;
    a.bind(full)
}

/// Pack the gathered sums: keep the first value of every eight-byte cell
/// and write N values of the output element into TARGET; an SCM copy bound
/// for HBM leaves the cache. Uses X1..X11, X22.
fn pack(a: &mut RngdAssembler) -> Result<(), String> {
    a.load(Width::Dword, 1, 31, STAGE)?;
    a.load(Width::Dword, 6, 31, TARGET)?;
    a.load(Width::Dword, 3, 31, OUTPUTS)?;
    a.lsr_imm64(7, 3, 3)?;
    let (bf16, f32_loop, bf16_loop, rest, rest_f32, rest_bf16, packed) =
        (a.label(), a.label(), a.label(), a.label(), a.label(), a.label(), a.label());
    a.load(Width::Dword, 4, 31, OUT_KIND)?;
    a.cmp_imm64(4, 0)?;
    a.b_cond(Condition::Ne, bf16)?;
    // FP32: each cell holds two copies of one word.
    a.bind(f32_loop)?;
    a.cmp_imm64(7, 0)?;
    a.b_cond(Condition::Eq, rest)?;
    a.emit_word(0xf981_0020); // prfm pldl1keep, [x1, #512]
    a.emit_word(0x4cdf_8820); // ld2 {v0.4s, v1.4s}, [x1], #32
    a.emit_word(0x4cdf_8822); // ld2 {v2.4s, v3.4s}, [x1], #32
    a.emit_word(0x4c9f_78c0); // st1 {v0.4s}, [x6], #16
    a.emit_word(0x4c9f_78c2); // st1 {v2.4s}, [x6], #16
    a.sub_imm64(7, 7, 1)?;
    a.b(f32_loop)?;
    // BF16: each cell holds four copies of one rounded half-word.
    a.bind(bf16)?;
    a.bind(bf16_loop)?;
    a.cmp_imm64(7, 0)?;
    a.b_cond(Condition::Eq, rest)?;
    a.emit_word(0xf981_0020); // prfm pldl1keep, [x1, #512]
    a.emit_word(0x4cdf_0420); // ld4 {v0.8h-v3.8h}, [x1], #64
    a.emit_word(0x4c9f_74c0); // st1 {v0.8h}, [x6], #16
    a.sub_imm64(7, 7, 1)?;
    a.b(bf16_loop)?;
    // Values past the last group of eight.
    a.bind(rest)?;
    a.mov_imm64(2, 7)?;
    a.and_reg64(7, 3, 2)?;
    a.cmp_imm64(4, 0)?;
    a.b_cond(Condition::Ne, rest_bf16)?;
    a.bind(rest_f32)?;
    a.cmp_imm64(7, 0)?;
    a.b_cond(Condition::Eq, packed)?;
    a.emit_word(0xb840_8424); // ldr w4, [x1], #8
    a.emit_word(0xb800_44c4); // str w4, [x6], #4
    a.sub_imm64(7, 7, 1)?;
    a.b(rest_f32)?;
    a.bind(rest_bf16)?;
    a.cmp_imm64(7, 0)?;
    a.b_cond(Condition::Eq, packed)?;
    a.emit_word(0x7840_8424); // ldrh w4, [x1], #8
    a.emit_word(0x7800_24c4); // strh w4, [x6], #2
    a.sub_imm64(7, 7, 1)?;
    a.b(rest_bf16)?;
    a.bind(packed)?;
    let kept = a.label();
    a.load(Width::Dword, 1, 31, Y_HBM)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, kept)?;
    a.load(Width::Dword, 1, 31, OUTPUTS)?;
    a.load(Width::Dword, 2, 31, OUT_ELEMENT)?;
    a.mul_reg64(9, 1, 2)?;
    a.load(Width::Dword, 22, 31, TARGET)?;
    cache_lines(a, 22, CacheOperation::Clean)?;
    a.bind(kept)
}

/// The streamed body. Entry: X22 names the width's [`block`]; frame word
/// [`FALLBACK`] the text that continues a call outside the form.
pub(super) fn emit(a: &mut RngdAssembler, pes: usize, fill: Label, done: Label, returned: Label,
    phases: Option<u64>) -> Result<(), String> {
    let (reject, admitted) = (a.label(), a.label());
    phase_start(a, phases)?;
    a.store(Width::Dword, 22, 31, BLOCK)?;
    // One input row; P = N / pes rows per fused PE.
    a.load(Width::Dword, 1, 31, ROWS)?;
    a.cmp_imm64(1, 1)?;
    a.b_cond(Condition::Ne, reject)?;
    a.load(Width::Dword, 1, 31, OUTPUTS)?;
    a.mov_imm64(2, pes as u64)?;
    a.udiv_reg64(3, 1, 2)?;
    a.mul_reg64(4, 3, 2)?;
    a.cmp_reg64(4, 1)?;
    a.b_cond(Condition::Ne, reject)?;
    a.store(Width::Dword, 3, 31, PE_ROWS)?;
    // S: the smallest divisor of P from the block's least slice count up to 64.
    a.load(Width::Dword, 5, 22, B_SCALARS as u32)?;
    let (search, found) = (a.label(), a.label());
    a.bind(search)?;
    a.cmp_imm64(5, 64)?;
    a.b_cond(Condition::Hi, reject)?;
    a.udiv_reg64(6, 3, 5)?;
    a.mul_reg64(7, 6, 5)?;
    a.cmp_reg64(7, 3)?;
    a.b_cond(Condition::Eq, found)?;
    a.add_imm64(5, 5, 1)?;
    a.b(search)?;
    a.bind(found)?;
    a.store(Width::Dword, 5, 31, SLICES)?;
    a.store(Width::Dword, 6, 31, SLICE_ROWS)?;
    a.cmp_imm64(6, MAX_SLICE_ROWS)?;
    a.b_cond(Condition::Hi, reject)?;
    a.load(Width::Dword, 1, 31, OUT_K)?;
    a.lsl_imm64(1, 1, 1)?;
    a.store(Width::Dword, 1, 31, ROW_BYTES)?;
    // All of a slice's weight rows fit its SRAM.
    a.mul_reg64(2, 6, 1)?;
    a.mov_imm64(3, SRAM_END - WEIGHTS)?;
    a.cmp_reg64(2, 3)?;
    a.b_cond(Condition::Hi, reject)?;
    // CR: ceil(R/2) EXECs over at most MAX_CHUNKS chunks, two rows each.
    a.add_imm64(3, 6, 1)?;
    a.lsr_imm64(3, 3, 1)?;
    a.add_imm64(3, 3, (MAX_CHUNKS - 1) as u16)?;
    a.mov_imm64(4, MAX_CHUNKS)?;
    a.udiv_reg64(3, 3, 4)?;
    a.lsl_imm64(3, 3, 1)?;
    a.cmp_imm64(3, MAX_CHUNK_ROWS)?;
    a.b_cond(Condition::Hi, reject)?;
    a.store(Width::Dword, 3, 31, CHUNK_ROWS)?;
    a.add_reg64(4, 6, 3)?;
    a.sub_imm64(4, 4, 1)?;
    a.udiv_reg64(4, 4, 3)?;
    a.store(Width::Dword, 4, 31, CHUNKS)?;
    // 32-byte aligned operands; weights in HBM.
    for word in [X_BASE, W_BASE, W_STRIDE, Y_BASE] { aligned(a, word, reject)?; }
    a.load(Width::Dword, 1, 31, W_BASE)?;
    a.mov_imm64(2, SLICE_WINDOW)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cc, reject)?;
    // SCM holds the gathered cells and, for Y in HBM, the packed copy.
    a.load(Width::Dword, 1, 31, OUTPUTS)?;
    a.lsl_imm64(3, 1, 3)?;
    let in_scm = a.label();
    a.load(Width::Dword, 4, 31, Y_BASE)?;
    a.cmp_reg64(4, 2)?;
    a.b_cond(Condition::Cc, in_scm)?;
    a.load(Width::Dword, 4, 31, OUT_ELEMENT)?;
    a.mul_reg64(4, 1, 4)?;
    a.add_reg64(3, 3, 4)?;
    a.bind(in_scm)?;
    a.mov_imm64(4, RING_BYTES)?;
    a.cmp_reg64(3, 4)?;
    a.b_cond(Condition::Hi, reject)?;
    // An HBM Y takes each PE's packed run in whole 32-byte fragments.
    a.load(Width::Dword, 4, 31, Y_BASE)?;
    a.cmp_reg64(4, 2)?;
    a.b_cond(Condition::Cc, admitted)?;
    a.load(Width::Dword, 1, 31, PE_ROWS)?;
    a.load(Width::Dword, 4, 31, OUT_ELEMENT)?;
    a.mul_reg64(1, 1, 4)?;
    a.mov_imm64(4, 31)?;
    a.and_reg64(1, 1, 4)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Ne, reject)?;
    a.b(admitted)?;
    a.bind(reject)?;
    a.load(Width::Dword, 1, 31, FALLBACK)?;
    a.br(1)?;
    a.bind(admitted)?;

    // The region above the scalar words; the gathered cells and the packed
    // copy past it.
    a.add_imm64(1, 31, SCALAR_BYTES as u16)?;
    a.add_imm64(1, 1, 255)?;
    a.lsr_imm64(1, 1, 8)?;
    a.lsl_imm64(1, 1, 8)?;
    a.store(Width::Dword, 1, 31, REGION)?;
    a.mov_imm64(2, RING_BASE)?;
    a.add_reg64(2, 1, 2)?;
    a.store(Width::Dword, 2, 31, STAGE)?;
    a.load(Width::Dword, 3, 31, OUTPUTS)?;
    a.lsl_imm64(3, 3, 3)?;
    a.add_reg64(4, 2, 3)?;
    a.load(Width::Dword, 5, 31, Y_BASE)?;
    a.mov_imm64(6, SLICE_WINDOW)?;
    a.cmp_reg64(5, 6)?;
    a.csel64(4, 5, 4, Condition::Cc)?;
    a.store(Width::Dword, 4, 31, TARGET)?;
    a.mov_imm64(6, 0)?;
    a.mov_imm64(7, 1)?;
    a.csel64(6, 7, 6, Condition::Cs)?;
    a.store(Width::Dword, 6, 31, Y_HBM)?;
    // Fragments of the input row and the weight rows.
    for (base, stride, frag) in [(X_BASE, None, FRAG_X), (W_BASE, Some(W_STRIDE), FRAG_W)] {
        a.load(Width::Dword, 2, 31, base)?;
        if let Some(stride) = stride {
            a.load(Width::Dword, 3, 31, stride)?;
            a.orr_reg64(2, 2, 3)?;
        }
        a.load(Width::Dword, 3, 31, ROW_BYTES)?;
        fragment(a)?;
        a.store(Width::Dword, 1, 31, frag)?;
    }
    // An input row in lead SCM reaches the DMA engines through a clean.
    let far = a.label();
    a.load(Width::Dword, 24, 31, X_BASE)?;
    a.mov_imm64(1, SLICE_WINDOW)?;
    a.cmp_reg64(24, 1)?;
    a.b_cond(Condition::Cs, far)?;
    a.load(Width::Dword, 25, 31, ROW_BYTES)?;
    publish_span_register(a, 24, 25)?;
    a.bind(far)?;
    // Input descriptors: the row into INPUT of the PE's S slices.
    for pe in 0..pes {
        region_address(a, 22, D_IN + 256 * pe as u64)?;
        clear_descriptor(a)?;
        a.load(Width::Dword, 1, 31, X_BASE)?;
        globalize(a, 1, pe)?;
        a.store(Width::Dword, 1, 22, 0x10)?;
        a.mov_imm64(1, SLICE_WINDOW + INPUT)?;
        a.store(Width::Dword, 1, 22, 0x18)?;
        a.load(Width::Dword, 1, 31, FRAG_X)?;
        a.load(Width::Dword, 2, 31, ROW_BYTES)?;
        a.udiv_reg64(3, 2, 1)?;
        limit(a, 1, 3)?;
        for axis in 0..2 {
            source_stride(a, axis, 1)?;
            destination_stride(a, axis, 1)?;
        }
        a.load(Width::Dword, 4, 31, SLICES)?;
        limit(a, 2, 4)?;
        a.mov_imm64(5, SLICE_STRIDE)?;
        destination_stride(a, 2, 5)?;
    }
    region_address(a, 22, D_IN)?;
    publish_descriptors(a, 256 * pes as u64)?;
    // Batch one: the input row and the first weight chunk.
    a.mov_imm64(14, 0)?;
    weight_chunk(a, pes)?;
    drain(a, returned)?;
    begin_batch(a)?;
    push_preamble(a, fill)?;
    a.mov_imm64(14, 0)?;
    a.mov_imm64(15, TAG_IN)?;
    push_dma(a, pes, D_IN, 14, 15)?;
    a.mov_imm64(14, 0)?;
    push_weights(a, pes)?;
    publish(a, false, returned)?;
    phase_stop(a, phases, 20)?;
    phase_start(a, phases)?;
    // The other chunks' descriptors and transfers follow on the queue.
    let (chunk_descriptors, described) = (a.label(), a.label());
    a.mov_imm64(14, 1)?;
    a.bind(chunk_descriptors)?;
    a.load(Width::Dword, 1, 31, CHUNKS)?;
    a.cmp_reg64(14, 1)?;
    a.b_cond(Condition::Cs, described)?;
    weight_chunk(a, pes)?;
    a.add_imm64(14, 14, 1)?;
    a.b(chunk_descriptors)?;
    a.bind(described)?;
    drain(a, returned)?;
    begin_batch(a)?;
    let (post, posted) = (a.label(), a.label());
    a.mov_imm64(14, 1)?;
    a.bind(post)?;
    a.load(Width::Dword, 1, 31, CHUNKS)?;
    a.cmp_reg64(14, 1)?;
    a.b_cond(Condition::Cs, posted)?;
    push_weights(a, pes)?;
    a.add_imm64(14, 14, 1)?;
    a.b(post)?;
    a.bind(posted)?;
    publish(a, false, returned)?;
    // Batch two: the TRF and Main images, the input row into the TRF, then
    // the first chunks' EXECs.
    drain(a, returned)?;
    begin_batch(a)?;
    push_preamble(a, fill)?;
    a.load(Width::Dword, 22, 31, BLOCK)?;
    a.add_imm64(28, 22, B_TRF as u16)?;
    for index in 0..4_u64 {
        a.add_imm64(5, 28, 64 * index as u16)?;
        a.mov_imm64(4, 0xff_0100_0800_0000 + index * 0x40_0000_0000)?;
        a.orr_reg64(5, 5, 4)?;
        push_cells(a, TucCommand::registers(4, [0; 4], false)?.0, &[5])?;
    }
    a.load(Width::Dword, 1, 31, OUT_KIND)?;
    a.mov_imm64(2, B_MAIN_BF16 - B_MAIN)?;
    a.mul_reg64(1, 1, 2)?;
    a.add_reg64(23, 22, 1)?;
    for context in [0x10_u64, 0x18] {
        a.mov_imm64(4, (0xff_u64 << 48) | (context << 40) | 0xa500_0000)?;
        a.orr_reg64(5, 23, 4)?;
        push_cells(a, TucCommand::registers(4, [0; 4], false)?.0, &[5])?;
    }
    push(a, TucCommand::wait(false, 1, TAG_IN as u16).0)?;
    push(a, TucCommand::execute(true, 0, 0x141).0)?;
    push(a, TucCommand::wait(true, 0, 0).0)?;
    a.store(Width::Dword, 31, 31, ITER)?;
    push_chunks(a)?;
    publish(a, false, returned)?;
    phase_stop(a, phases, 21)?;
    phase_start(a, phases)?;
    // While the weights stream: the gather descriptors, and the gathered
    // cells' lines leave the cache before the gather writes them; the core
    // reads them only after it lands.
    // Gather per PE: slice s's R cells as one fragment into the PE's block
    // of the stage, channel order.
    a.load(Width::Dword, 7, 31, SLICE_ROWS)?;
    a.lsl_imm64(7, 7, 3)?;
    a.load(Width::Dword, 8, 31, PE_ROWS)?;
    a.lsl_imm64(8, 8, 3)?;
    for pe in 0..pes {
        region_address(a, 22, D_G + 256 * pe as u64)?;
        clear_descriptor(a)?;
        a.mov_imm64(1, SLICE_WINDOW + COMMIT)?;
        a.store(Width::Dword, 1, 22, 0x10)?;
        a.mov_imm64(1, pe as u64)?;
        a.mul_reg64(1, 1, 8)?;
        a.load(Width::Dword, 2, 31, STAGE)?;
        a.add_reg64(1, 1, 2)?;
        globalize(a, 1, pe)?;
        a.store(Width::Dword, 1, 22, 0x18)?;
        source_stride(a, 0, 7)?;
        destination_stride(a, 0, 7)?;
        a.load(Width::Dword, 4, 31, SLICES)?;
        limit(a, 1, 4)?;
        a.mov_imm64(5, SLICE_STRIDE)?;
        source_stride(a, 1, 5)?;
        destination_stride(a, 1, 7)?;
    }
    region_address(a, 22, D_G)?;
    publish_descriptors(a, 256 * pes as u64)?;
    a.load(Width::Dword, 22, 31, STAGE)?;
    a.load(Width::Dword, 9, 31, OUTPUTS)?;
    a.lsl_imm64(9, 9, 3)?;
    cache_lines(a, 22, CacheOperation::CleanInvalidate)?;
    // Batches of the remaining chunks' EXECs.
    let (more, exec_done) = (a.label(), a.label());
    a.bind(more)?;
    a.load(Width::Dword, 14, 31, ITER)?;
    a.load(Width::Dword, 1, 31, CHUNKS)?;
    a.cmp_reg64(14, 1)?;
    a.b_cond(Condition::Cs, exec_done)?;
    drain(a, returned)?;
    begin_batch(a)?;
    push_preamble(a, fill)?;
    push_chunks(a)?;
    publish(a, false, returned)?;
    a.b(more)?;
    a.bind(exec_done)?;
    phase_stop(a, phases, 23)?;
    phase_start(a, phases)?;
    // The gather once the last EXEC retires, then the packed rows.
    drain(a, returned)?;
    begin_batch(a)?;
    push_preamble(a, fill)?;
    a.mov_imm64(14, 0)?;
    a.mov_imm64(15, TAG_G)?;
    push_dma(a, pes, D_G, 14, 15)?;
    push(a, TucCommand::wait(false, 1, TAG_G as u16).0)?;
    publish(a, true, returned)?;
    phase_stop(a, phases, 24)?;
    phase_start(a, phases)?;
    pack(a)?;
    phase_stop(a, phases, 25)?;
    phase_start(a, phases)?;
    // Y in HBM: per PE one transfer of its packed channels.
    let written = a.label();
    a.load(Width::Dword, 1, 31, Y_HBM)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, written)?;
    a.load(Width::Dword, 1, 31, PE_ROWS)?;
    a.load(Width::Dword, 2, 31, OUT_ELEMENT)?;
    a.mul_reg64(12, 1, 2)?; // X12 = bytes per PE
    // Fragment: the PE's whole run, or the widest dividing it and both bases.
    a.load(Width::Dword, 2, 31, TARGET)?;
    a.load(Width::Dword, 3, 31, Y_BASE)?;
    a.orr_reg64(2, 2, 3)?;
    a.mov_reg64(3, 12)?;
    run_fragment(a)?;
    a.store(Width::Dword, 1, 31, FRAG_Y)?;
    for pe in 0..pes {
        region_address(a, 22, D_Y + 256 * pe as u64)?;
        clear_descriptor(a)?;
        a.mov_imm64(1, pe as u64)?;
        a.mul_reg64(13, 12, 1)?;
        a.load(Width::Dword, 1, 31, TARGET)?;
        a.add_reg64(1, 1, 13)?;
        globalize(a, 1, pe)?;
        a.store(Width::Dword, 1, 22, 0x10)?;
        a.load(Width::Dword, 1, 31, Y_BASE)?;
        a.add_reg64(1, 1, 13)?;
        a.store(Width::Dword, 1, 22, 0x18)?;
        a.load(Width::Dword, 1, 31, FRAG_Y)?;
        a.udiv_reg64(3, 12, 1)?;
        limit(a, 1, 3)?;
        for axis in 0..2 {
            source_stride(a, axis, 1)?;
            destination_stride(a, axis, 1)?;
        }
    }
    region_address(a, 22, D_Y)?;
    publish_descriptors(a, 256 * pes as u64)?;
    begin_batch(a)?;
    push_preamble(a, fill)?;
    a.mov_imm64(14, 0)?;
    a.mov_imm64(15, TAG_Y)?;
    push_dma(a, pes, D_Y, 14, 15)?;
    push(a, TucCommand::wait(false, 1, TAG_Y as u16).0)?;
    publish(a, true, returned)?;
    a.bind(written)?;
    phase_stop(a, phases, 26)?;
    a.b(done)
}
