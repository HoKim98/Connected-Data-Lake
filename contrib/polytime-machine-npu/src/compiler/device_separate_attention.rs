//! PE-core bodies for the source `attention_separate` and `scatter_key_value`.
//!
//! Each body reads the same PolyASM register-file arguments as the source
//! record and writes the same output and KV-cache bytes. X19 holds the
//! register file, X20 the linear-memory base; guest pointers add X20.
//!
//! Attention keeps the source rounding points: an FP32 QK dot in column
//! order, FP32 scale, BF16 score, Bool-mask floor `0xff7f0000`, FP32
//! max/subtract, the binary32 exponential of `native_core::exp8`, FP32 sum
//! in position order, BF16 probability, FP32 PV dot in position order and a
//! BF16 result. Heads of
//! one KV group occupy FP32 lanes, so every lane keeps its own source order.
//! Rows with zero enabled keys take the source's uniform `BF16(1/A)` row.
//! With stage key `tensor_scores`, decode rows take their QK dot products
//! from one tensor-unit batch ([`tensor_scores`]) and, unless the stage sets
//! `tensor_values` false, their PV products from a second one
//! ([`tensor_values`]): the DPE sums 16-product roots in position order in
//! FP32 and the BF16 Commit writes the output row.
//!
//! Work follows the enabled positions: QK, exp and PV run over the positions
//! whose mask byte selects an available key. A masked position contributes
//! its probability `BF16(exp(floor-max)/sum)`; when that probability is +0
//! and the cached value row holds finite BF16 values, its product is ±0 and
//! the FP32 sum keeps its value, so the body adds the enabled positions only.
//! Every other masked probability takes the full position-order sum.

use polytime::RuntimeImage;

use crate::compiler::{
    descriptor::{LeafBody, LeafContext, LeafLowered, LeafLowering},
    device::NativeDeviceTask,
    isa::{Condition, Label, RngdAssembler, TucCommand, TucOperand, Width},
};

/// Native status of a trapped source body.
const TRAPPED: u64 = 1;
const SAVED: u32 = 96;
const LOCALS: u32 = 160;
/// Sixty-four 8-byte locals ([`Local`]) sit between LOCALS and VECTORS.
const VECTORS: u32 = LOCALS + 64 * 8;
const EM: u32 = VECTORS;
const PM: u32 = VECTORS + 32;
const LANES: u32 = VECTORS + 64;
const QT: u32 = VECTORS + 96;
/// Head width limit of the transposed query block and the uniform row.
const WIDTH_LIMIT: u16 = 64;
/// Query heads per KV head held in two FP32 lane vectors.
const GROUP_LIMIT: u16 = 8;
/// Value rows of up to this many PV pairs move to SCM before the products.
const STAGED_ROWS: u64 = 128;
/// Leading slot runs of at least this many entries stage as two spans
/// ahead of the indexed gather of the remaining entries.
const RUN_ROWS: u16 = 32;
const STAGE: u32 = QT + WIDTH_LIMIT as u32 * 32;
/// Enabled-position arrays of up to this many bytes live in the frame's SCM.
const LOCAL_WORK: u32 = 96 * 1024;
const WORK: u32 = STAGE + STAGED_ROWS as u32 * WIDTH_LIMIT as u32 * 2;
/// A batch's current key rows and value rows move to SCM windows of
/// `KV_WINDOW` bytes each; runs of consecutive mask rows and query rows move
/// to windows of `ROW_WINDOW` bytes. The windows start 256-byte aligned above
/// the work area, 1 KiB off each other's data-cache sets.
const KV_WINDOW: u32 = 16 * 1024;
const ROW_WINDOW: u32 = 32 * 1024;
const WINDOWS: u32 = WORK + LOCAL_WORK;
const MASK_WINDOW: u32 = 2 * KV_WINDOW + 1024;
const QUERY_WINDOW: u32 = MASK_WINDOW + ROW_WINDOW + 1024;
/// The tensor-unit score pass ([`tensor_scores`]): its four DMA
/// descriptors and its FP32 output rows sit past the windows.
const TENSOR_REGION: u32 = WINDOWS + 256 + QUERY_WINDOW + ROW_WINDOW;
/// Key rows per slice, positions, head width and KV heads of the pass.
const TENSOR_ROWS: u64 = 32;
const TENSOR_POSITIONS: u16 = 128;
const TENSOR_WIDTH: u16 = 64;
const TENSOR_KV: u16 = 2;
/// One 64-byte output row per position and KV head.
const TENSOR_OUT: u32 = TENSOR_KV as u32 * TENSOR_POSITIONS as u32 * 64;
/// Key rows copied into position order: one cache row (KV heads × head
/// width BF16) per position.
const TENSOR_KEYS: u32 = TENSOR_POSITIONS as u32 * TENSOR_KV as u32 * TENSOR_WIDTH as u32 * 2;
/// Row-path frames without and with the tensor-unit score pass.
const FRAME: u32 = TENSOR_REGION;
const TENSOR_FRAME: u32 = TENSOR_REGION + 256 + 1024 + TENSOR_OUT + TENSOR_KEYS;

fn row_frame(tensor: bool) -> u32 { if tensor { TENSOR_FRAME } else { FRAME } }
/// First of the pass's four DMA tags.
const TENSOR_TAG: u16 = 24;
/// Frame word of the score pass: 1 when its output rows run from the last
/// position (the query-transpose area, free in the pass).
const REVERSED: u32 = QT + 1024;
/// Image offsets in the pass's data block: DPE Main, TRF image, page table.
const TENSOR_TRF: u32 = 1536;
const TENSOR_PAGES: u32 = 1792;
/// The tensor-unit value products ([`tensor_values`]): each KV head's BF16
/// probability rows stream as `VALUE_ROWS` input rows (the group's heads
/// first) against the transposed value rows, the channel rows of
/// `VALUE_SLICES` slices of 16 output columns per KV head.
const VALUE_ROWS: u16 = 8;
const VALUE_SLICES: u64 = 4;
/// Position widths K' of the pass's images: the enabled positions fill the
/// first width that holds them and +0 fills the rest.
const VALUE_WIDTHS: [u64; 2] = [64, 128];
/// Fewest enabled positions of the pass: below them the core's value
/// products take less time than the transposition and the batch (17
/// positions: 26.4 µs core, 28.7 µs pass; 49 positions: 44.8 µs core, 41.3
/// µs pass, `benchmarks/rngd-attention-values-*`).
const VALUE_MIN: u16 = 32;
/// The pass's image blocks in the data block, one per width: the BF16-Commit
/// Main, then its TRF image at `TENSOR_TRF`; the page table is the score
/// pass's.
const VALUE_IMAGES: u32 = 2048;
const VALUE_BLOCK: u32 = 2048;
/// Areas past `PassBase`, the staging area's first 256-byte boundary: the
/// probability rows `[KV][VALUE_ROWS][K']` at 0, one +0 value row, and the
/// descriptors of the value rows' moves into the transposing slice.
const VALUE_ZERO: u32 = 4096;
const VALUE_DESCRIPTORS: u32 = 8192;
/// The vector unit's transposition of the value rows: rows of
/// `TRANSPOSE_ROW` bytes (two KV heads of head width 64) enter lead slice
/// `TRANSPOSE_SLICE` at `TRANSPOSE_IN`; its transpose engine writes
/// `Vᵀ[c][i]` at `TRANSPOSE_OUT`, rows of 2K' bytes. Its Main images (one
/// per width) follow the value pass's blocks in the data block.
const TRANSPOSE_SLICE: u64 = 63;
const TRANSPOSE_ROW: u64 = 256;
const TRANSPOSE_IN: u32 = 0x4_0000;
const TRANSPOSE_OUT: u32 = 0x5_0000;
const TRANSPOSE_IMAGES: u32 = VALUE_IMAGES + 2 * VALUE_BLOCK;
const TRANSPOSE_STEP: u32 = 1536;
/// The vector unit's probabilities of the value pass: each group's score
/// rows ([`score_rows`], `VALUE_ROWS` rows of K' BF16 positions) enter lead
/// slice g at `SOFT_AREA`; the maximum, exponential-sum and probability
/// Mains of `native_softmax` leave `bf16(exp(x - max) / sum)` in place, and
/// the value pass reads them from there. Their images (one block per width)
/// follow the transposition images in the data block.
const SOFT_AREA: u32 = 0x6_0000;
const SOFT_IMAGES: u32 = TRANSPOSE_IMAGES + 2 * TRANSPOSE_STEP;
const SOFT_STEP: u32 = crate::compiler::native_softmax::DECODE_IMAGE_BYTES as u32;
const SCATTER_FRAME: u32 = SAVED;
const BF16_FLOOR: u64 = 0xff7f_0000;
/// Exponential registers: constants and temporaries outside the score
/// vectors v0/v1 and the lane maxima v20/v21.
const EXP_REGISTERS: crate::compiler::native_core::ExpRegisters = crate::compiler::native_core::ExpRegisters {
    constants: [22, 23, 24, 25, 26, 27, 28],
    temporaries: [[5, 6, 7, 16], [17, 18, 19, 29]],
};
const NEGATIVE_INFINITY: u64 = 0xff80_0000;

#[derive(Clone, Copy)]
enum Local {
    Query, CurrentKey, CurrentValue, KeyGather, ValueGather, KeyCache, ValueCache,
    Mask, Output, Workspace, Batch, Queries, Attention, Prefix, QueryHeads, KvHeads,
    HeadWidth, Group, Scale, RowBytes, QueryRowBytes, HeadBytes, GroupBytes, Blocks,
    Memo, List, Scores, Pairs, BatchIndex, Token, KvIndex, TokenRow, Enabled, Masked,
    PairCount, KeyGatherRow, ValueGatherRow, CurrentKeyRow, CurrentValueRow,
    QueryRow, OutputRow, KvOffset, PhaseStart, KeyWindow, WindowEnd, MaskRow, QueryBase,
    MaskFirst, MaskEnd, QueryFirst, QueryEnd, Staging, StagingEnd, CacheStage,
    TensorOut, TensorPitch, PassMode, ValueWidth, PassBase, TucTail, KeptOut, KeptEnd,
    ValueSpan, RunRows,
}

/// Base address of the telemetry `{count, ticks}` pairs of a profiled
/// compile's attention bodies, phases 0..19; X9..X12 are free at every
/// phase boundary.
fn phase_base() -> Option<u64> {
    crate::compiler::telemetry::counters("attention", 20)
}

fn phase_start(a: &mut RngdAssembler) -> Result<(), String> {
    if phase_base().is_none() { return Ok(()); }
    a.emit_word(0xd53b_e049); // mrs x9, cntvct_el0
    put(a, 9, Local::PhaseStart)
}

fn phase_stop(a: &mut RngdAssembler, index: u64) -> Result<(), String> {
    let Some(base) = phase_base() else { return Ok(()) };
    a.emit_word(0xd53b_e049); // mrs x9, cntvct_el0
    get(a, 10, Local::PhaseStart)?;
    a.sub_reg64(9, 9, 10)?;
    a.mov_imm64(10, base + 16 * index)?;
    a.emit_word(0xa940_314b); // ldp x11, x12, [x10]
    a.emit_word(0x9100_056b); // add x11, x11, #1
    a.emit_word(0x8b09_018c); // add x12, x12, x9
    a.emit_word(0xa900_314b); // stp x11, x12, [x10]
    a.dc_civac(10)?;
    a.emit_word(0xd53b_e049); // mrs x9, cntvct_el0
    put(a, 9, Local::PhaseStart)
}

fn slot(local: Local) -> u32 { LOCALS + 8 * local as u32 }

fn get(a: &mut RngdAssembler, register: u8, local: Local) -> Result<(), String> {
    a.load(Width::Dword, register, 31, slot(local))
}

fn put(a: &mut RngdAssembler, register: u8, local: Local) -> Result<(), String> {
    a.store(Width::Dword, register, 31, slot(local))
}

fn put_zero(a: &mut RngdAssembler, local: Local) -> Result<(), String> {
    a.store(Width::Dword, 31, 31, slot(local))
}

fn increment(a: &mut RngdAssembler, local: Local) -> Result<(), String> {
    get(a, 9, local)?;
    a.add_imm64(9, 9, 1)?;
    put(a, 9, local)
}

fn three(base: u32, d: u8, n: u8, m: u8) -> u32 {
    base | (u32::from(m) << 16) | (u32::from(n) << 5) | u32::from(d)
}

fn fadd4(a: &mut RngdAssembler, d: u8, n: u8, m: u8) { a.emit_word(three(0x4e20_d400, d, n, m)) }
fn fsub4(a: &mut RngdAssembler, d: u8, n: u8, m: u8) { a.emit_word(three(0x4ea0_d400, d, n, m)) }
fn fmul4(a: &mut RngdAssembler, d: u8, n: u8, m: u8) { a.emit_word(three(0x6e20_dc00, d, n, m)) }
fn fdiv4(a: &mut RngdAssembler, d: u8, n: u8, m: u8) { a.emit_word(three(0x6e20_fc00, d, n, m)) }
fn fcmgt4(a: &mut RngdAssembler, d: u8, n: u8, m: u8) { a.emit_word(three(0x6ea0_e400, d, n, m)) }
/// `Vd` takes the bits of `Vn` where `Vm` is set.
fn insert_bits(a: &mut RngdAssembler, d: u8, n: u8, m: u8) { a.emit_word(three(0x6ea0_1c00, d, n, m)) }
fn and16(a: &mut RngdAssembler, d: u8, n: u8, m: u8) { a.emit_word(three(0x4e20_1c00, d, n, m)) }
fn orr16(a: &mut RngdAssembler, d: u8, n: u8, m: u8) { a.emit_word(three(0x4ea0_1c00, d, n, m)) }
fn add4(a: &mut RngdAssembler, d: u8, n: u8, m: u8) { a.emit_word(three(0x4ea0_8400, d, n, m)) }
fn ushr16(a: &mut RngdAssembler, d: u8, n: u8) { a.emit_word(three(0x6f30_0400, d, n, 0)) }
fn narrow_low(a: &mut RngdAssembler, d: u8, n: u8) { a.emit_word(three(0x0f10_8400, d, n, 0)) }
fn narrow_high(a: &mut RngdAssembler, d: u8, n: u8) { a.emit_word(three(0x4f10_8400, d, n, 0)) }
fn widen_low(a: &mut RngdAssembler, d: u8, n: u8) { a.emit_word(three(0x2e61_3800, d, n, 0)) }
fn widen_high(a: &mut RngdAssembler, d: u8, n: u8) { a.emit_word(three(0x6e61_3800, d, n, 0)) }
fn zero(a: &mut RngdAssembler, d: u8) { a.emit_word(0x6f00_e400 | u32::from(d)) }
fn splat(a: &mut RngdAssembler, d: u8, n: u8) { a.emit_word(three(0x4e04_0c00, d, n, 0)) }

fn splat_bits(a: &mut RngdAssembler, d: u8, bits: u64) -> Result<(), String> {
    a.mov_imm64(9, bits)?;
    splat(a, d, 9);
    Ok(())
}

/// `fmul Vd.4s, Vn.4s, Vm.s[lane]`.
fn fmul_lane(a: &mut RngdAssembler, d: u8, n: u8, m: u8, lane: u8) {
    let (m, lane) = (u32::from(m), u32::from(lane));
    a.emit_word(0x4f80_9000 | ((lane & 1) << 21) | (((m >> 4) & 1) << 20)
        | ((m & 15) << 16) | (((lane >> 1) & 1) << 11) | (u32::from(n) << 5) | u32::from(d));
}

/// `fmla Vd.4s, Vn.4s, Vm.s[lane]`: one rounding per product and sum.
fn fmla_lane(a: &mut RngdAssembler, d: u8, n: u8, m: u8, lane: u8) {
    let (m, lane) = (u32::from(m), u32::from(lane));
    a.emit_word(0x4f80_1000 | ((lane & 1) << 21) | (((m >> 4) & 1) << 20)
        | ((m & 15) << 16) | (((lane >> 1) & 1) << 11) | (u32::from(n) << 5) | u32::from(d));
}

/// `st1 {Vt.s}[lane], [Xn], Xm`.
fn store_lane_post(a: &mut RngdAssembler, t: u8, lane: u8, n: u8, m: u8) {
    let lane = u32::from(lane);
    a.emit_word(0x0d80_8000 | ((lane >> 1) << 30) | (u32::from(m) << 16)
        | ((lane & 1) << 12) | (u32::from(n) << 5) | u32::from(t));
}

fn fmov_x_from_d(a: &mut RngdAssembler, d: u8, n: u8) { a.emit_word(three(0x9e66_0000, d, n, 0)) }
fn umov_x_high(a: &mut RngdAssembler, d: u8, n: u8) { a.emit_word(three(0x4e18_3c00, d, n, 0)) }
fn ucvtf_s_from_x(a: &mut RngdAssembler, d: u8, n: u8) { a.emit_word(three(0x9e23_0000, d, n, 0)) }

fn post(base: u32, t: u8, n: u8, bytes: i32) -> u32 {
    base | (((bytes as u32) & 0x1ff) << 12) | (u32::from(n) << 5) | u32::from(t)
}

fn load_q_post(a: &mut RngdAssembler, t: u8, n: u8, bytes: i32) { a.emit_word(post(0x3cc0_0400, t, n, bytes)) }
fn store_q_post(a: &mut RngdAssembler, t: u8, n: u8, bytes: i32) { a.emit_word(post(0x3c80_0400, t, n, bytes)) }

/// `ldr Qt, [Xn, Xm]`.
fn load_q_index(a: &mut RngdAssembler, t: u8, n: u8, m: u8) { a.emit_word(three(0x3ce0_6800, t, n, m)) }

fn load_q(a: &mut RngdAssembler, t: u8, n: u8, offset: u32) -> Result<(), String> {
    if offset % 16 != 0 || offset / 16 > 4095 { return Err(format!("Q offset {offset}")); }
    a.emit_word(0x3dc0_0000 | ((offset / 16) << 10) | (u32::from(n) << 5) | u32::from(t));
    Ok(())
}

fn store_q(a: &mut RngdAssembler, t: u8, n: u8, offset: u32) -> Result<(), String> {
    if offset % 16 != 0 || offset / 16 > 4095 { return Err(format!("Q offset {offset}")); }
    a.emit_word(0x3d80_0000 | ((offset / 16) << 10) | (u32::from(n) << 5) | u32::from(t));
    Ok(())
}

fn pair(base: u32, t: u8, t2: u8, n: u8, bytes: i32, scale: i32) -> Result<u32, String> {
    if bytes % scale != 0 || !(-64..=63).contains(&(bytes / scale)) {
        return Err(format!("pair offset {bytes}"));
    }
    Ok(base | ((((bytes / scale) as u32) & 0x7f) << 15) | (u32::from(t2) << 10)
        | (u32::from(n) << 5) | u32::from(t))
}

fn load_qq(a: &mut RngdAssembler, t: u8, t2: u8, n: u8, bytes: i32) -> Result<(), String> {
    a.emit_word(pair(0xad40_0000, t, t2, n, bytes, 16)?); Ok(())
}
fn store_qq(a: &mut RngdAssembler, t: u8, t2: u8, n: u8, bytes: i32) -> Result<(), String> {
    a.emit_word(pair(0xad00_0000, t, t2, n, bytes, 16)?); Ok(())
}
fn load_qq_post(a: &mut RngdAssembler, t: u8, t2: u8, n: u8, bytes: i32) -> Result<(), String> {
    a.emit_word(pair(0xacc0_0000, t, t2, n, bytes, 16)?); Ok(())
}
fn store_qq_post(a: &mut RngdAssembler, t: u8, t2: u8, n: u8, bytes: i32) -> Result<(), String> {
    a.emit_word(pair(0xac80_0000, t, t2, n, bytes, 16)?); Ok(())
}
fn load_xx(a: &mut RngdAssembler, t: u8, t2: u8, n: u8, bytes: i32) -> Result<(), String> {
    a.emit_word(pair(0xa940_0000, t, t2, n, bytes, 8)?); Ok(())
}
fn store_xx(a: &mut RngdAssembler, t: u8, t2: u8, n: u8, bytes: i32) -> Result<(), String> {
    a.emit_word(pair(0xa900_0000, t, t2, n, bytes, 8)?); Ok(())
}
fn load_xx_post(a: &mut RngdAssembler, t: u8, t2: u8, n: u8, bytes: i32) -> Result<(), String> {
    a.emit_word(pair(0xa8c0_0000, t, t2, n, bytes, 8)?); Ok(())
}
fn store_xx_post(a: &mut RngdAssembler, t: u8, t2: u8, n: u8, bytes: i32) -> Result<(), String> {
    a.emit_word(pair(0xa880_0000, t, t2, n, bytes, 8)?); Ok(())
}

/// `ldrsw Xt, [Xn, Xm, lsl #2]`.
fn load_index(a: &mut RngdAssembler, t: u8, n: u8, m: u8) { a.emit_word(three(0xb8a0_7800, t, n, m)) }
/// `ldr Xt, [Xn, Xm, lsl #3]`.
fn load_word_index(a: &mut RngdAssembler, t: u8, n: u8, m: u8) { a.emit_word(three(0xf860_7800, t, n, m)) }

fn align(a: &mut RngdAssembler, register: u8, bits: u8) -> Result<(), String> {
    a.add_imm64(register, register, (1_u16 << bits) - 1)?;
    a.lsr_imm64(register, register, bits)?;
    a.lsl_imm64(register, register, bits)
}

fn branch_zero(a: &mut RngdAssembler, register: u8, target: Label) -> Result<(), String> {
    a.cmp_imm64(register, 0)?;
    a.b_cond(Condition::Eq, target)
}

fn branch_nonzero(a: &mut RngdAssembler, register: u8, target: Label) -> Result<(), String> {
    a.cmp_imm64(register, 0)?;
    a.b_cond(Condition::Ne, target)
}

fn count_down(a: &mut RngdAssembler, register: u8, target: Label) -> Result<(), String> {
    a.sub_imm64(register, register, 1)?;
    branch_nonzero(a, register, target)
}

/// Save X19..X30 and, with `vectors`, D8..D15 below a fresh frame.
fn enter(a: &mut RngdAssembler, frame: u32, vectors: bool) -> Result<(), String> {
    a.reserve_stack(frame)?;
    for (index, first) in [19_u8, 21, 23, 25, 27, 29].into_iter().enumerate() {
        store_xx(a, first, first + 1, 31, index as i32 * 16)?;
    }
    if vectors {
        for (index, first) in [8_u8, 10, 12, 14].into_iter().enumerate() {
            a.emit_word(pair(0x6d00_0000, first, first + 1, 31, SAVED as i32 + index as i32 * 16, 8)?);
        }
    }
    Ok(())
}

fn leave(a: &mut RngdAssembler, frame: u32, vectors: bool) -> Result<(), String> {
    if vectors {
        for (index, first) in [8_u8, 10, 12, 14].into_iter().enumerate() {
            a.emit_word(pair(0x6d40_0000, first, first + 1, 31, SAVED as i32 + index as i32 * 16, 8)?);
        }
    }
    for (index, first) in [19_u8, 21, 23, 25, 27, 29].into_iter().enumerate() {
        load_xx(a, first, first + 1, 31, index as i32 * 16)?;
    }
    a.release_stack(frame)?;
    a.ret(30)
}

/// Round FP32 lanes to BF16 nearest-even and keep them as FP32 bits.
/// `one`, `bias` and `high` hold 1, 0x7fff and 0xffff0000 per lane.
fn round_lanes(a: &mut RngdAssembler, value: u8, scratch: u8, one: u8, bias: u8, high: u8) {
    ushr16(a, scratch, value);
    and16(a, scratch, scratch, one);
    add4(a, value, value, scratch);
    add4(a, value, value, bias);
    and16(a, value, value, high);
}

fn arguments(a: &mut RngdAssembler, trap: Label) -> Result<(), String> {
    use Local::*;
    for (register, local) in [(0_u32, Query), (1, CurrentKey), (2, CurrentValue),
        (3, KeyGather), (4, ValueGather), (5, KeyCache), (6, ValueCache), (7, Mask),
        (8, Output), (9, Workspace)] {
        a.load(Width::Dword, 9, 19, register * 8)?;
        a.add_reg64(9, 20, 9)?;
        put(a, 9, local)?;
    }
    for (register, local) in [(10_u32, Batch), (11, Queries), (12, Attention), (13, Prefix)] {
        a.load(Width::Dword, 9, 19, register * 8)?;
        put(a, 9, local)?;
    }
    // Arguments past the fourteenth register sit in the caller's block.
    a.load(Width::Dword, 9, 19, 14 * 8)?;
    a.add_reg64(9, 20, 9)?;
    for (offset, local) in [(0_u32, QueryHeads), (8, KvHeads), (16, HeadWidth)] {
        a.load(Width::Dword, 10, 9, offset)?;
        put(a, 10, local)?;
    }
    a.load(Width::Word, 10, 9, 24)?;
    put(a, 10, Scale)?;

    get(a, 10, KvHeads)?;
    branch_zero(a, 10, trap)?;
    get(a, 11, QueryHeads)?;
    a.udiv_reg64(12, 11, 10)?;
    put(a, 12, Group)?;
    branch_zero(a, 12, trap)?;
    a.cmp_imm64(12, GROUP_LIMIT)?;
    a.b_cond(Condition::Hi, trap)?;
    get(a, 13, HeadWidth)?;
    branch_zero(a, 13, trap)?;
    a.cmp_imm64(13, WIDTH_LIMIT)?;
    a.b_cond(Condition::Hi, trap)?;
    a.lsr_imm64(14, 13, 3)?;
    a.lsl_imm64(15, 14, 3)?;
    a.cmp_reg64(15, 13)?;
    a.b_cond(Condition::Ne, trap)?;
    put(a, 14, Blocks)?;
    a.lsl_imm64(15, 13, 1)?;
    put(a, 15, HeadBytes)?;
    a.mul_reg64(16, 10, 15)?;
    put(a, 16, RowBytes)?;
    a.mul_reg64(16, 11, 15)?;
    put(a, 16, QueryRowBytes)?;
    a.mul_reg64(16, 12, 15)?;
    put(a, 16, GroupBytes)?;

    // Vector rows use 16-byte accesses on the device mapping.
    a.mov_imm64(17, 0)?;
    for local in [Query, CurrentKey, CurrentValue, KeyCache, ValueCache, Output, Workspace] {
        get(a, 16, local)?;
        a.orr_reg64(17, 17, 16)?;
    }
    a.lsl_imm64(17, 17, 60)?;
    branch_nonzero(a, 17, trap)?;

    // The source workspace extent bounds the enabled-position arrays.
    get(a, 9, Attention)?;
    a.mul_reg64(16, 12, 9)?;
    a.lsl_imm64(17, 16, 2)?;
    align(a, 17, 6)?;
    a.mul_reg64(14, 9, 13)?;
    a.lsl_imm64(14, 14, 1)?;
    a.add_reg64(17, 17, 14)?;
    align(a, 17, 6)?;
    a.add_reg64(17, 17, 14)?;
    align(a, 17, 6)?;
    a.lsl_imm64(15, 16, 1)?;
    a.add_reg64(17, 17, 15)?;
    align(a, 17, 6)?;
    a.add_reg64(17, 17, 16)?;
    align(a, 17, 6)?;
    a.lsl_imm64(15, 10, 3)?;
    align(a, 15, 4)?;
    a.mov_imm64(14, 80)?;
    a.mul_reg64(14, 9, 14)?;
    a.add_reg64(14, 14, 15)?;
    a.cmp_reg64(14, 17)?;
    a.b_cond(Condition::Hi, trap)?;
    // Arrays that fit the frame's SCM area stay there; wider ones use the
    // source workspace.
    let (source_work, work_ready) = (a.label(), a.label());
    a.mov_imm64(16, u64::from(LOCAL_WORK))?;
    a.cmp_reg64(14, 16)?;
    a.b_cond(Condition::Hi, source_work)?;
    a.add_imm64(16, 31, 0)?;
    a.mov_imm64(17, u64::from(WORK))?;
    a.add_reg64(16, 16, 17)?;
    a.add_imm64(13, 16, 0)?;
    a.mov_imm64(17, u64::from(LOCAL_WORK))?;
    a.add_reg64(17, 16, 17)?;
    a.b(work_ready)?;
    a.bind(source_work)?;
    get(a, 16, Workspace)?;
    a.mov_imm64(13, 0)?;
    a.bind(work_ready)?;
    put(a, 16, Memo)?;
    a.add_reg64(16, 16, 15)?;
    put(a, 16, List)?;
    a.lsl_imm64(14, 9, 5)?;
    a.add_reg64(16, 16, 14)?;
    put(a, 16, Scores)?;
    a.add_reg64(16, 16, 14)?;
    put(a, 16, Pairs)?;
    // The SCM work area past the pairs stages gather rows and cache rows.
    let (unstaged, staging_ready) = (a.label(), a.label());
    branch_zero(a, 13, unstaged)?;
    a.lsl_imm64(14, 9, 4)?;
    a.add_reg64(13, 16, 14)?;
    align(a, 13, 8)?;
    put(a, 17, StagingEnd)?;
    a.b(staging_ready)?;
    a.bind(unstaged)?;
    put_zero(a, StagingEnd)?;
    a.bind(staging_ready)?;
    put(a, 13, Staging)?;

    a.mov_imm64(13, 0xffff_ffff)?;
    for lane in 0..8_u64 {
        a.mov_imm64(14, lane)?;
        a.cmp_reg64(14, 12)?;
        a.csel64(15, 13, 31, Condition::Cc)?;
        a.store(Width::Word, 15, 31, LANES + 4 * lane as u32)?;
    }
    Ok(())
}

/// Collect the enabled positions of one query row: mask byte set and both
/// gathered indices non-negative. Entries are 32 bytes: position, key row,
/// value row (KV head 0 addresses).
fn scan(a: &mut RngdAssembler) -> Result<(), String> {
    use Local::*;
    get(a, 21, MaskRow)?;
    get(a, 22, Attention)?;
    a.mov_imm64(23, 0)?;
    get(a, 24, List)?;
    get(a, 25, Prefix)?;
    get(a, 26, KeyGatherRow)?;
    get(a, 27, ValueGatherRow)?;
    get(a, 28, CurrentKeyRow)?;
    get(a, 29, CurrentValueRow)?;
    get(a, 19, RowBytes)?;
    get(a, 20, KeyCache)?;
    get(a, 13, ValueCache)?;
    a.mov_imm64(14, 0)?;
    a.mov_imm64(17, 0xff)?;
    let (fast, inspect, bytewise, bytewise_next, handle, current, append, done_handle, done) =
        (a.label(), a.label(), a.label(), a.label(), a.label(), a.label(), a.label(),
            a.label(), a.label());
    a.orr_reg64(9, 21, 22)?;
    a.lsl_imm64(9, 9, 60)?;
    branch_nonzero(a, 9, bytewise)?;

    a.bind(fast)?;
    a.cmp_reg64(14, 22)?;
    a.b_cond(Condition::Cs, done)?;
    load_xx(a, 9, 10, 21, 0)?;
    a.add_imm64(21, 21, 16)?;
    a.orr_reg64(11, 9, 10)?;
    branch_nonzero(a, 11, inspect)?;
    a.add_imm64(14, 14, 16)?;
    a.b(fast)?;
    a.bind(inspect)?;
    for half in [9_u8, 10] {
        let byte = a.label();
        let skip = a.label();
        a.mov_reg64(15, half)?;
        a.mov_imm64(12, 8)?;
        a.bind(byte)?;
        a.and_reg64(11, 15, 17)?;
        branch_zero(a, 11, skip)?;
        a.bl(handle)?;
        a.bind(skip)?;
        a.lsr_imm64(15, 15, 8)?;
        a.add_imm64(14, 14, 1)?;
        count_down(a, 12, byte)?;
    }
    a.b(fast)?;

    a.bind(bytewise)?;
    a.cmp_reg64(14, 22)?;
    a.b_cond(Condition::Cs, done)?;
    a.load(Width::Byte, 11, 21, 0)?;
    a.add_imm64(21, 21, 1)?;
    branch_zero(a, 11, bytewise_next)?;
    a.bl(handle)?;
    a.bind(bytewise_next)?;
    a.add_imm64(14, 14, 1)?;
    a.b(bytewise)?;

    a.bind(handle)?;
    a.cmp_reg64(14, 25)?;
    a.b_cond(Condition::Cs, current)?;
    load_index(a, 1, 26, 14);
    load_index(a, 2, 27, 14);
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Lt, done_handle)?;
    a.cmp_imm64(2, 0)?;
    a.b_cond(Condition::Lt, done_handle)?;
    a.mul_reg64(3, 1, 19)?;
    a.add_reg64(3, 3, 20)?;
    a.mul_reg64(4, 2, 19)?;
    a.add_reg64(4, 4, 13)?;
    a.b(append)?;
    // Current rows inside the batch's windows name their SCM copies.
    let direct = a.label();
    a.bind(current)?;
    get(a, 5, WindowEnd)?;
    a.cmp_reg64(14, 5)?;
    a.b_cond(Condition::Cs, direct)?;
    a.sub_reg64(6, 14, 25)?;
    a.mul_reg64(6, 6, 19)?;
    get(a, 7, KeyWindow)?;
    a.add_reg64(3, 7, 6)?;
    a.mov_imm64(8, u64::from(KV_WINDOW))?;
    a.add_reg64(4, 3, 8)?;
    a.b(append)?;
    a.bind(direct)?;
    a.mul_reg64(3, 14, 19)?;
    a.add_reg64(4, 3, 29)?;
    a.add_reg64(3, 3, 28)?;
    a.bind(append)?;
    store_xx(a, 14, 3, 24, 0)?;
    a.store(Width::Dword, 4, 24, 16)?;
    a.add_imm64(24, 24, 32)?;
    a.add_imm64(23, 23, 1)?;
    a.bind(done_handle)?;
    a.ret(30)?;

    a.bind(done)?;
    put(a, 23, Enabled)?;
    a.sub_reg64(9, 22, 23)?;
    put(a, 9, Masked)
}

/// One query row and KV head with at least one enabled key. With `pass`
/// (the value pass's restart label), a nonzero `PassMode` ends the head at
/// its probabilities: they become the head's input rows of
/// [`tensor_values`] when the masked positions' probability is +0, and
/// otherwise `PassMode` clears and the heads restart from `pass` on the core.
fn keyed(a: &mut RngdAssembler, pass: Option<Label>) -> Result<(), String> {
    use Local::*;
    let finished = a.label();
    let maxed = a.label();
    // Dot products from the tensor-unit pass ([`tensor_scores`]): each
    // position's row of group heads (channels 0..8 of its output row) takes
    // the scale and the BF16 rounding.
    let (core_scores, scored) = (a.label(), a.label());
    get(a, 9, TensorOut)?;
    branch_zero(a, 9, core_scores)?;
    // Bit 0 of TensorOut marks output rows that run from the last position:
    // X14 = the row step, +64 or -64 from the last position's row.
    a.mov_imm64(12, 1)?;
    a.and_reg64(12, 9, 12)?;
    a.sub_reg64(9, 9, 12)?;
    get(a, 10, TensorPitch)?;
    get(a, 11, KvIndex)?;
    a.mul_reg64(10, 10, 11)?;
    a.add_reg64(10, 9, 10)?;
    a.mov_imm64(14, 64)?;
    let forward = a.label();
    branch_zero(a, 12, forward)?;
    get(a, 13, Enabled)?;
    a.sub_imm64(13, 13, 1)?;
    a.lsl_imm64(13, 13, 6)?;
    a.add_reg64(10, 10, 13)?;
    a.mov_imm64(14, (-64_i64) as u64)?;
    a.bind(forward)?;
    get(a, 9, Scale)?;
    splat(a, 28, 9);
    splat_bits(a, 29, 0xffff_0000)?;
    splat_bits(a, 30, 1)?;
    splat_bits(a, 31, 0x7fff)?;
    // V24/V25: all-ones lanes for the group's heads, zero lanes past it
    // (the channel rows past the group read other rows), staged through the
    // query-transpose area.
    get(a, 9, Group)?;
    a.mov_imm64(13, 0xffff_ffff)?;
    for lane in 0..GROUP_LIMIT {
        a.cmp_imm64(9, lane)?;
        a.csel64(12, 13, 31, Condition::Hi)?;
        a.store(Width::Word, 12, 31, QT + 4 * u32::from(lane))?;
    }
    load_qq(a, 24, 25, 31, QT as i32)?;
    // V20/V21: the lane maxima in position order, as the core path's
    // maximum pass forms them.
    splat_bits(a, 20, NEGATIVE_INFINITY)?;
    splat_bits(a, 21, NEGATIVE_INFINITY)?;
    get(a, 20, Scores)?;
    get(a, 21, Enabled)?;
    // Two positions a step while two remain, their independent chains
    // interleaved (V16/V17 and V18/V19, rounding scratch V26, V27, V22,
    // V23); the maxima still take position order.
    let (tensor_pair, tensor_row, tensor_rows_done) = (a.label(), a.label(), a.label());
    a.bind(tensor_pair)?;
    a.cmp_imm64(21, 2)?;
    a.b_cond(Condition::Cc, tensor_row)?;
    load_qq(a, 16, 17, 10, 0)?;
    a.add_reg64(10, 10, 14)?;
    load_qq(a, 18, 19, 10, 0)?;
    a.add_reg64(10, 10, 14)?;
    for value in [16_u8, 18, 17, 19] { fmul4(a, value, value, 28); }
    let lanes = [(16_u8, 26_u8), (18, 27), (17, 22), (19, 23)];
    for &(value, scratch) in &lanes { ushr16(a, scratch, value); }
    for &(_, scratch) in &lanes { and16(a, scratch, scratch, 30); }
    for &(value, scratch) in &lanes { add4(a, value, value, scratch); }
    for &(value, _) in &lanes { add4(a, value, value, 31); }
    for &(value, _) in &lanes { and16(a, value, value, 29); }
    for (value, mask) in [(16_u8, 24_u8), (18, 24), (17, 25), (19, 25)] {
        and16(a, value, value, mask);
    }
    store_qq_post(a, 16, 17, 20, 32)?;
    store_qq_post(a, 18, 19, 20, 32)?;
    for (low, high) in [(16_u8, 17_u8), (18, 19)] {
        fcmgt4(a, 2, low, 20);
        insert_bits(a, 20, low, 2);
        fcmgt4(a, 3, high, 21);
        insert_bits(a, 21, high, 3);
    }
    a.sub_imm64(21, 21, 2)?;
    a.b(tensor_pair)?;
    a.bind(tensor_row)?;
    branch_zero(a, 21, tensor_rows_done)?;
    load_qq(a, 16, 17, 10, 0)?;
    a.add_reg64(10, 10, 14)?;
    fmul4(a, 16, 16, 28);
    fmul4(a, 17, 17, 28);
    round_lanes(a, 16, 26, 30, 31, 29);
    round_lanes(a, 17, 26, 30, 31, 29);
    and16(a, 16, 16, 24);
    and16(a, 17, 17, 25);
    store_qq_post(a, 16, 17, 20, 32)?;
    fcmgt4(a, 2, 16, 20);
    insert_bits(a, 20, 16, 2);
    fcmgt4(a, 3, 17, 21);
    insert_bits(a, 21, 17, 3);
    a.bind(tensor_rows_done)?;
    // A value pass (PassMode = K') takes the probabilities on the vector
    // unit ([`tensor_values`]): the group's BF16 score rows become its
    // probability rows, the BF16 floor past n.
    if pass.is_some() {
        let core = a.label();
        get(a, 9, PassMode)?;
        branch_zero(a, 9, core)?;
        score_rows(a)?;
        phase_stop(a, 1)?;
        a.b(finished)?;
        a.bind(core)?;
    }
    phase_stop(a, 1)?;
    a.b(maxed)?;
    a.bind(core_scores)?;
    // Query heads of the group, transposed to [column][lane] FP32 on the stack.
    let clear = a.label();
    a.add_imm64(9, 31, QT as u16)?;
    zero(a, 0);
    get(a, 10, HeadWidth)?;
    a.bind(clear)?;
    store_qq_post(a, 0, 0, 9, 32)?;
    count_down(a, 10, clear)?;
    get(a, 11, QueryRow)?;
    get(a, 12, Group)?;
    get(a, 13, HeadBytes)?;
    a.mov_imm64(14, 32)?;
    let transposed = a.label();
    for lane in 0..GROUP_LIMIT {
        let block = a.label();
        a.cmp_imm64(12, lane)?;
        a.b_cond(Condition::Ls, transposed)?;
        a.mov_reg64(15, 11)?;
        a.add_imm64(16, 31, QT as u16 + 4 * lane)?;
        get(a, 17, Blocks)?;
        a.bind(block)?;
        load_q_post(a, 0, 15, 16);
        widen_low(a, 1, 0);
        widen_high(a, 2, 0);
        for source in [1_u8, 2] {
            for element in 0..4 { store_lane_post(a, source, element, 16, 14); }
        }
        count_down(a, 17, block)?;
        a.add_reg64(11, 11, 13)?;
    }
    a.bind(transposed)?;
    phase_stop(a, 7)?;

    // QK dot, scale and BF16 score per enabled position.
    get(a, 9, Scale)?;
    splat(a, 28, 9);
    splat_bits(a, 29, 0xffff_0000)?;
    splat_bits(a, 30, 1)?;
    splat_bits(a, 31, 0x7fff)?;
    get(a, 19, List)?;
    get(a, 20, Scores)?;
    get(a, 21, Enabled)?;
    get(a, 22, KvOffset)?;
    get(a, 23, Blocks)?;
    // Four positions per pass when the key width is whole 16-column blocks,
    // then two, then one: the passes' accumulation chains are independent
    // and share each query column load; every position keeps its column
    // order. Keys widen into v0..v15, accumulators are v16..v23.
    let (two, one, positions_done) = (a.label(), a.label(), a.label());
    let (two_pairs, two_block, two_done) = (a.label(), a.label(), a.label());
    let (four, four_pairs) = (a.label(), a.label());
    a.bind(four)?;
    a.cmp_imm64(21, 4)?;
    a.b_cond(Condition::Cc, two)?;
    a.mov_imm64(12, 1)?;
    a.and_reg64(12, 23, 12)?;
    branch_nonzero(a, 12, two)?;
    let keys = [9_u8, 24, 25, 26];
    for (index, &register) in keys.iter().enumerate() {
        a.load(Width::Dword, register, 19, 8 + 32 * index as u32)?;
        a.add_reg64(register, register, 22)?;
    }
    a.add_imm64(19, 19, 128)?;
    for register in 16..24 { zero(a, register); }
    a.add_imm64(10, 31, QT as u16)?;
    a.lsr_imm64(11, 23, 1)?;
    a.bind(four_pairs)?;
    for (index, &register) in keys.iter().enumerate() {
        let base = 4 * index as u8;
        load_qq_post(a, 24, 25, register, 32)?;
        widen_low(a, base, 24);
        widen_high(a, base + 1, 24);
        widen_low(a, base + 2, 25);
        widen_high(a, base + 3, 25);
    }
    // Query columns alternate between v26/v27 and v24/v25 (free once the
    // keys widen): each column's load issues ahead of the previous column's
    // products.
    load_qq_post(a, 26, 27, 10, 32)?;
    for column in 0..16_u8 {
        let (query, next) = if column % 2 == 0 { (26_u8, 24_u8) } else { (24, 26) };
        if column < 15 { load_qq_post(a, next, next + 1, 10, 32)?; }
        for index in 0..4_u8 {
            let key = 4 * index + column / 4;
            fmla_lane(a, 16 + 2 * index, query, key, column % 4);
            fmla_lane(a, 17 + 2 * index, query + 1, key, column % 4);
        }
    }
    count_down(a, 11, four_pairs)?;
    for register in 16..24 { fmul4(a, register, register, 28); }
    for register in 16..24 { round_lanes(a, register, 26, 30, 31, 29); }
    for first in [16_u8, 18, 20, 22] { store_qq_post(a, first, first + 1, 20, 32)?; }
    a.sub_imm64(21, 21, 4)?;
    a.b(four)?;
    a.bind(two)?;
    a.cmp_imm64(21, 2)?;
    a.b_cond(Condition::Cc, one)?;
    a.load(Width::Dword, 9, 19, 8)?;
    a.add_reg64(9, 9, 22)?;
    a.load(Width::Dword, 24, 19, 40)?;
    a.add_reg64(24, 24, 22)?;
    a.add_imm64(19, 19, 64)?;
    for register in 16..20 { zero(a, register); }
    a.add_imm64(10, 31, QT as u16)?;
    a.mov_reg64(11, 23)?;
    a.mov_imm64(12, 1)?;
    a.and_reg64(12, 23, 12)?;
    branch_nonzero(a, 12, two_block)?;
    a.lsr_imm64(11, 23, 1)?;
    a.bind(two_pairs)?;
    load_qq_post(a, 0, 7, 9, 32)?;
    load_qq_post(a, 10, 11, 24, 32)?;
    widen_low(a, 1, 0);
    widen_high(a, 2, 0);
    widen_low(a, 8, 7);
    widen_high(a, 9, 7);
    widen_low(a, 12, 10);
    widen_high(a, 13, 10);
    widen_low(a, 14, 11);
    widen_high(a, 15, 11);
    for column in 0..16_u8 {
        load_qq_post(a, 3, 4, 10, 32)?;
        let first = [1, 2, 8, 9][usize::from(column / 4)];
        let second = [12, 13, 14, 15][usize::from(column / 4)];
        fmla_lane(a, 16, 3, first, column % 4);
        fmla_lane(a, 17, 4, first, column % 4);
        fmla_lane(a, 18, 3, second, column % 4);
        fmla_lane(a, 19, 4, second, column % 4);
    }
    count_down(a, 11, two_pairs)?;
    a.b(two_done)?;
    a.bind(two_block)?;
    load_q_post(a, 0, 9, 16);
    load_q_post(a, 10, 24, 16);
    widen_low(a, 1, 0);
    widen_high(a, 2, 0);
    widen_low(a, 12, 10);
    widen_high(a, 13, 10);
    for column in 0..8_u8 {
        load_qq_post(a, 3, 4, 10, 32)?;
        let first = if column < 4 { 1 } else { 2 };
        let second = if column < 4 { 12 } else { 13 };
        fmla_lane(a, 16, 3, first, column % 4);
        fmla_lane(a, 17, 4, first, column % 4);
        fmla_lane(a, 18, 3, second, column % 4);
        fmla_lane(a, 19, 4, second, column % 4);
    }
    count_down(a, 11, two_block)?;
    a.bind(two_done)?;
    for register in 16..20 { fmul4(a, register, register, 28); }
    for register in 16..20 { round_lanes(a, register, 26, 30, 31, 29); }
    store_qq_post(a, 16, 17, 20, 32)?;
    store_qq_post(a, 18, 19, 20, 32)?;
    a.sub_imm64(21, 21, 2)?;
    a.b(two)?;

    a.bind(one)?;
    branch_zero(a, 21, positions_done)?;
    let (position, block, pair_blocks, blocks_done) = (a.label(), a.label(), a.label(), a.label());
    a.bind(position)?;
    a.load(Width::Dword, 9, 19, 8)?;
    a.add_reg64(9, 9, 22)?;
    a.add_imm64(19, 19, 32)?;
    zero(a, 16);
    zero(a, 17);
    a.add_imm64(10, 31, QT as u16)?;
    a.mov_reg64(11, 23)?;
    // An even block count reads a key 32 bytes per load, columns in order.
    a.mov_imm64(12, 1)?;
    a.and_reg64(12, 23, 12)?;
    branch_nonzero(a, 12, block)?;
    a.lsr_imm64(11, 23, 1)?;
    a.bind(pair_blocks)?;
    load_qq_post(a, 0, 7, 9, 32)?;
    widen_low(a, 1, 0);
    widen_high(a, 2, 0);
    widen_low(a, 8, 7);
    widen_high(a, 9, 7);
    for column in 0..16_u8 {
        load_qq_post(a, 3, 4, 10, 32)?;
        let key = [1, 2, 8, 9][usize::from(column / 4)];
        fmla_lane(a, 16, 3, key, column % 4);
        fmla_lane(a, 17, 4, key, column % 4);
    }
    count_down(a, 11, pair_blocks)?;
    a.b(blocks_done)?;
    a.bind(block)?;
    load_q_post(a, 0, 9, 16);
    widen_low(a, 1, 0);
    widen_high(a, 2, 0);
    for column in 0..8_u8 {
        load_qq_post(a, 3, 4, 10, 32)?;
        let key = if column < 4 { 1 } else { 2 };
        fmla_lane(a, 16, 3, key, column % 4);
        fmla_lane(a, 17, 4, key, column % 4);
    }
    count_down(a, 11, block)?;
    a.bind(blocks_done)?;
    fmul4(a, 16, 16, 28);
    fmul4(a, 17, 17, 28);
    round_lanes(a, 16, 18, 30, 31, 29);
    round_lanes(a, 17, 18, 30, 31, 29);
    store_qq_post(a, 16, 17, 20, 32)?;
    count_down(a, 21, position)?;
    a.bind(positions_done)?;
    a.bind(scored)?;

    phase_stop(a, 1)?;
    // Lane maxima in position order, then the mask floor.
    get(a, 20, Scores)?;
    get(a, 21, Enabled)?;
    splat_bits(a, 20, NEGATIVE_INFINITY)?;
    splat_bits(a, 21, NEGATIVE_INFINITY)?;
    let (maximum, floored) = (a.label(), a.label());
    a.bind(maximum)?;
    load_qq_post(a, 0, 1, 20, 32)?;
    fcmgt4(a, 2, 0, 20);
    insert_bits(a, 20, 0, 2);
    fcmgt4(a, 3, 1, 21);
    insert_bits(a, 21, 1, 3);
    count_down(a, 21, maximum)?;
    a.bind(maxed)?;
    get(a, 9, Masked)?;
    branch_zero(a, 9, floored)?;
    splat_bits(a, 4, BF16_FLOOR)?;
    fcmgt4(a, 2, 4, 20);
    insert_bits(a, 20, 4, 2);
    fcmgt4(a, 3, 4, 21);
    insert_bits(a, 21, 4, 3);
    a.bind(floored)?;
    // Lanes whose maximum stays at -inf subtract +0.
    splat_bits(a, 5, NEGATIVE_INFINITY)?;
    fcmgt4(a, 2, 20, 5);
    and16(a, 20, 20, 2);
    fcmgt4(a, 3, 21, 5);
    and16(a, 21, 21, 3);

    // exp(score - maximum) over both lane vectors. Lanes past the group
    // carry values that no later step reads into an output.
    crate::compiler::native_core::exp_constants(a, &EXP_REGISTERS, 9)?;
    get(a, 20, Scores)?;
    get(a, 21, Enabled)?;
    // Two positions a step while two remain: four vectors' chains interleave
    // (v2/v3 and temporaries v8..v15, free once QK ends).
    // V30/V31: the enabled positions' exponentials summed in position
    // order, the denominator when no masked position adds a term.
    zero(a, 30);
    zero(a, 31);
    let (exponential, pairs, paired) = (a.label(), a.label(), a.label());
    a.bind(pairs)?;
    a.cmp_imm64(21, 2)?;
    a.b_cond(Condition::Cc, paired)?;
    load_qq(a, 0, 1, 20, 0)?;
    load_qq(a, 2, 3, 20, 32)?;
    fsub4(a, 0, 0, 20);
    fsub4(a, 1, 1, 21);
    fsub4(a, 2, 2, 20);
    fsub4(a, 3, 3, 21);
    let [first, second] = EXP_REGISTERS.temporaries;
    crate::compiler::native_core::exp_lanes(a, EXP_REGISTERS.constants, &[0, 1, 2, 3],
        &[first, second, [8, 9, 10, 11], [12, 13, 14, 15]]);
    store_qq_post(a, 0, 1, 20, 32)?;
    store_qq_post(a, 2, 3, 20, 32)?;
    fadd4(a, 30, 30, 0);
    fadd4(a, 31, 31, 1);
    fadd4(a, 30, 30, 2);
    fadd4(a, 31, 31, 3);
    a.sub_imm64(21, 21, 2)?;
    a.b(pairs)?;
    a.bind(paired)?;
    branch_zero(a, 21, exponential)?;
    load_qq(a, 0, 1, 20, 0)?;
    fsub4(a, 0, 0, 20);
    fsub4(a, 1, 1, 21);
    crate::compiler::native_core::exp8(a, &EXP_REGISTERS, [0, 1]);
    store_qq_post(a, 0, 1, 20, 32)?;
    fadd4(a, 30, 30, 0);
    fadd4(a, 31, 31, 1);
    a.bind(exponential)?;
    // Every masked position takes one exp(floor - maximum); lanes past the
    // group hold +0.
    zero(a, 0);
    zero(a, 1);
    let masked_done = a.label();
    get(a, 9, Masked)?;
    branch_zero(a, 9, masked_done)?;
    splat_bits(a, 4, BF16_FLOOR)?;
    fsub4(a, 0, 4, 20);
    fsub4(a, 1, 4, 21);
    crate::compiler::native_core::exp8(a, &EXP_REGISTERS, [0, 1]);
    load_qq(a, 2, 3, 31, LANES as i32)?;
    and16(a, 0, 0, 2);
    and16(a, 1, 1, 3);
    a.bind(masked_done)?;
    store_qq(a, 0, 1, 31, EM as i32)?;

    phase_stop(a, 2)?;
    // Denominator in position order.
    zero(a, 22);
    zero(a, 23);
    load_qq(a, 4, 5, 31, EM as i32)?;
    orr16(a, 6, 4, 5);
    fmov_x_from_d(a, 9, 6);
    umov_x_high(a, 10, 6);
    a.orr_reg64(9, 9, 10)?;
    let (ordered, summed) = (a.label(), a.label());
    branch_nonzero(a, 9, ordered)?;
    orr16(a, 22, 30, 30);
    orr16(a, 23, 31, 31);
    a.b(summed)?;
    a.bind(ordered)?;
    get(a, 19, List)?;
    get(a, 20, Scores)?;
    get(a, 21, Enabled)?;
    get(a, 22, Attention)?;
    a.mov_imm64(14, 0)?;
    let (sequence, floor_term, next) = (a.label(), a.label(), a.label());
    a.bind(sequence)?;
    a.cmp_reg64(14, 22)?;
    a.b_cond(Condition::Cs, summed)?;
    branch_zero(a, 21, floor_term)?;
    a.load(Width::Dword, 9, 19, 0)?;
    a.cmp_reg64(9, 14)?;
    a.b_cond(Condition::Ne, floor_term)?;
    load_qq_post(a, 0, 1, 20, 32)?;
    a.add_imm64(19, 19, 32)?;
    a.sub_imm64(21, 21, 1)?;
    fadd4(a, 22, 22, 0);
    fadd4(a, 23, 23, 1);
    a.b(next)?;
    a.bind(floor_term)?;
    fadd4(a, 22, 22, 4);
    fadd4(a, 23, 23, 5);
    a.bind(next)?;
    a.add_imm64(14, 14, 1)?;
    a.b(sequence)?;
    a.bind(summed)?;

    // BF16 probability; lanes whose denominator is zero or below take +0.
    splat_bits(a, 29, 0xffff_0000)?;
    splat_bits(a, 30, 1)?;
    splat_bits(a, 31, 0x7fff)?;
    zero(a, 7);
    fcmgt4(a, 24, 22, 7);
    fcmgt4(a, 25, 23, 7);
    get(a, 20, Scores)?;
    get(a, 21, Enabled)?;
    let divide = a.label();
    a.bind(divide)?;
    load_qq(a, 0, 1, 20, 0)?;
    fdiv4(a, 0, 0, 22);
    fdiv4(a, 1, 1, 23);
    round_lanes(a, 0, 2, 30, 31, 29);
    round_lanes(a, 1, 2, 30, 31, 29);
    and16(a, 0, 0, 24);
    and16(a, 1, 1, 25);
    store_qq_post(a, 0, 1, 20, 32)?;
    count_down(a, 21, divide)?;
    load_qq(a, 0, 1, 31, EM as i32)?;
    fdiv4(a, 0, 0, 22);
    fdiv4(a, 1, 1, 23);
    round_lanes(a, 0, 2, 30, 31, 29);
    round_lanes(a, 1, 2, 30, 31, 29);
    and16(a, 0, 0, 24);
    and16(a, 1, 1, 25);
    load_qq(a, 2, 3, 31, LANES as i32)?;
    and16(a, 0, 0, 2);
    and16(a, 1, 1, 3);
    store_qq(a, 0, 1, 31, PM as i32)?;

    phase_stop(a, 3)?;
    if let Some(restart) = pass {
        let (core, rows) = (a.label(), a.label());
        get(a, 9, PassMode)?;
        branch_zero(a, 9, core)?;
        orr16(a, 2, 0, 1);
        fmov_x_from_d(a, 9, 2);
        umov_x_high(a, 10, 2);
        a.orr_reg64(9, 9, 10)?;
        branch_zero(a, 9, rows)?;
        put_zero(a, PassMode)?;
        a.b(restart)?;
        a.bind(rows)?;
        probability_rows(a)?;
        phase_stop(a, 18)?;
        a.b(finished)?;
        a.bind(core)?;
    }
    // PV pairs: value row address and probability address, position order.
    orr16(a, 2, 0, 1);
    fmov_x_from_d(a, 9, 2);
    umov_x_high(a, 10, 2);
    a.orr_reg64(9, 9, 10)?;
    let (every, listed, enabled_pairs) = (a.label(), a.label(), a.label());
    branch_nonzero(a, 9, every)?;
    get(a, 19, List)?;
    get(a, 20, Scores)?;
    get(a, 21, Enabled)?;
    get(a, 23, Pairs)?;
    get(a, 22, KvOffset)?;
    put(a, 21, PairCount)?;
    a.bind(enabled_pairs)?;
    a.load(Width::Dword, 9, 19, 16)?;
    a.add_reg64(9, 9, 22)?;
    store_xx_post(a, 9, 20, 23, 16)?;
    a.add_imm64(19, 19, 32)?;
    a.add_imm64(20, 20, 32)?;
    count_down(a, 21, enabled_pairs)?;
    a.b(listed)?;
    a.bind(every)?;
    get(a, 19, List)?;
    get(a, 20, Scores)?;
    get(a, 21, Enabled)?;
    get(a, 23, Pairs)?;
    get(a, 22, KvOffset)?;
    get(a, 24, Attention)?;
    put(a, 24, PairCount)?;
    get(a, 25, Prefix)?;
    get(a, 26, ValueGatherRow)?;
    get(a, 13, ValueCache)?;
    get(a, 27, RowBytes)?;
    get(a, 28, CurrentValueRow)?;
    a.add_imm64(12, 31, PM as u16)?;
    a.mov_imm64(14, 0)?;
    let (walk, floor_pair, pair_next, current_pair, zero_pair, pair_store) =
        (a.label(), a.label(), a.label(), a.label(), a.label(), a.label());
    a.bind(walk)?;
    a.cmp_reg64(14, 24)?;
    a.b_cond(Condition::Cs, listed)?;
    branch_zero(a, 21, floor_pair)?;
    a.load(Width::Dword, 9, 19, 0)?;
    a.cmp_reg64(9, 14)?;
    a.b_cond(Condition::Ne, floor_pair)?;
    a.load(Width::Dword, 9, 19, 16)?;
    a.add_reg64(9, 9, 22)?;
    store_xx_post(a, 9, 20, 23, 16)?;
    a.add_imm64(19, 19, 32)?;
    a.add_imm64(20, 20, 32)?;
    a.sub_imm64(21, 21, 1)?;
    a.b(pair_next)?;
    a.bind(floor_pair)?;
    a.cmp_reg64(14, 25)?;
    a.b_cond(Condition::Cs, current_pair)?;
    load_index(a, 9, 26, 14);
    a.cmp_imm64(9, 0)?;
    a.b_cond(Condition::Lt, zero_pair)?;
    a.mul_reg64(9, 9, 27)?;
    a.add_reg64(9, 9, 13)?;
    a.add_reg64(9, 9, 22)?;
    a.b(pair_store)?;
    a.bind(zero_pair)?;
    a.mov_imm64(9, 0)?;
    a.b(pair_store)?;
    a.bind(current_pair)?;
    a.mul_reg64(9, 14, 27)?;
    a.add_reg64(9, 9, 28)?;
    a.add_reg64(9, 9, 22)?;
    a.bind(pair_store)?;
    store_xx_post(a, 9, 12, 23, 16)?;
    a.bind(pair_next)?;
    a.add_imm64(14, 14, 1)?;
    a.b(walk)?;
    a.bind(listed)?;

    // Up to STAGED_ROWS value rows whose width is whole 32-byte pieces move
    // to SCM, 32 bytes per HBM load, and their pair entries name the copy.
    // Rows that the cache staging already placed in SCM stay where they are.
    let staged = a.label();
    get(a, 21, PairCount)?;
    a.cmp_imm64(21, STAGED_ROWS as u16)?;
    a.b_cond(Condition::Hi, staged)?;
    get(a, 13, HeadBytes)?;
    a.mov_imm64(12, 31)?;
    a.and_reg64(12, 13, 12)?;
    branch_nonzero(a, 12, staged)?;
    get(a, 22, Pairs)?;
    a.add_imm64(24, 31, 0)?;
    a.mov_imm64(12, u64::from(STAGE))?;
    a.add_reg64(24, 24, 12)?;
    let (stage_row, stage_next, copy_piece) = (a.label(), a.label(), a.label());
    a.bind(stage_row)?;
    branch_zero(a, 21, staged)?;
    a.load(Width::Dword, 9, 22, 0)?;
    branch_zero(a, 9, stage_next)?;
    a.mov_imm64(10, 0x1000_0000)?;
    a.cmp_reg64(9, 10)?;
    a.b_cond(Condition::Cc, stage_next)?;
    a.mov_reg64(10, 24)?;
    a.lsr_imm64(11, 13, 5)?;
    a.bind(copy_piece)?;
    load_qq_post(a, 0, 1, 9, 32)?;
    store_qq_post(a, 0, 1, 10, 32)?;
    count_down(a, 11, copy_piece)?;
    a.store(Width::Dword, 24, 22, 0)?;
    a.add_reg64(24, 24, 13)?;
    a.bind(stage_next)?;
    a.add_imm64(22, 22, 16)?;
    a.sub_imm64(21, 21, 1)?;
    a.b(stage_row)?;
    a.bind(staged)?;

    phase_stop(a, 4)?;
    // PV per eight-channel block; head g accumulates in V(16+2g), V(17+2g).
    splat_bits(a, 8, 0x7fff)?;
    splat_bits(a, 9, 1)?;
    get(a, 19, OutputRow)?;
    a.mov_imm64(20, 0)?;
    get(a, 21, Blocks)?;
    get(a, 12, Group)?;
    get(a, 13, HeadBytes)?;
    let (channels, products_done) = (a.label(), a.label());
    a.bind(channels)?;
    for register in 16..32 { zero(a, register); }
    get(a, 22, Pairs)?;
    get(a, 23, PairCount)?;
    // Each position loads its probabilities and value row first, then the
    // next pair's addresses, ahead of the widening and the products.
    branch_zero(a, 23, products_done)?;
    load_xx_post(a, 9, 10, 22, 16)?;
    // The pass carries the group's heads: 4, 7 or GROUP_LIMIT accumulator
    // pairs, the fewest covering the group. Heads past the group stay out
    // of every output, so their products drop out.
    let variants = [4_u8, 7, GROUP_LIMIT as u8];
    let entries: Vec<Label> = variants.iter().map(|_| a.label()).collect();
    for (&heads, &entry) in variants.iter().zip(&entries).take(variants.len() - 1) {
        a.cmp_imm64(12, u16::from(heads))?;
        a.b_cond(Condition::Ls, entry)?;
    }
    a.b(entries[variants.len() - 1])?;
    for (&heads, &entry) in variants.iter().zip(&entries) {
        let (product, zero_row, loaded, last) = (a.label(), a.label(), a.label(), a.label());
        a.bind(entry)?;
        a.bind(product)?;
        if heads > 4 { load_qq(a, 3, 4, 10, 0)?; } else { load_q(a, 3, 10, 0)?; }
        branch_zero(a, 9, zero_row)?;
        load_q_index(a, 0, 9, 20);
        a.b(loaded)?;
        a.bind(zero_row)?;
        zero(a, 0);
        a.bind(loaded)?;
        a.sub_imm64(23, 23, 1)?;
        branch_zero(a, 23, last)?;
        load_xx_post(a, 9, 10, 22, 16)?;
        a.bind(last)?;
        widen_low(a, 1, 0);
        widen_high(a, 2, 0);
        // Each accumulator keeps its position order with fused products.
        for head in 0..heads {
            let probability = if head < 4 { 3 } else { 4 };
            let low = 16 + 2 * head;
            fmla_lane(a, low, 1, probability, head % 4);
            fmla_lane(a, low + 1, 2, probability, head % 4);
        }
        branch_nonzero(a, 23, product)?;
        a.b(products_done)?;
    }
    a.bind(products_done)?;
    a.add_reg64(24, 19, 20)?;
    let stored = a.label();
    for head in 0..GROUP_LIMIT as u8 {
        let low = 16 + 2 * head;
        a.cmp_imm64(12, u16::from(head))?;
        a.b_cond(Condition::Ls, stored)?;
        for accumulator in [low, low + 1] {
            ushr16(a, 5, accumulator);
            and16(a, 5, 5, 9);
            add4(a, accumulator, accumulator, 5);
            add4(a, accumulator, accumulator, 8);
        }
        narrow_low(a, 7, low);
        narrow_high(a, 7, low + 1);
        store_q(a, 7, 24, 0)?;
        a.add_reg64(24, 24, 13)?;
    }
    a.bind(stored)?;
    a.add_imm64(20, 20, 16)?;
    count_down(a, 21, channels)?;
    a.bind(finished)
}

/// One query row and KV head with zero enabled keys: every group head takes
/// the source's uniform row `BF16(Σ BF16(1/A)·V)`, computed once per batch
/// row and KV head.
fn uniform(a: &mut RngdAssembler, copy: Label) -> Result<(), String> {
    use Local::*;
    let (compute, done, copy_row, copy_block) = (a.label(), a.label(), a.label(), a.label());
    get(a, 9, KvIndex)?;
    get(a, 10, Memo)?;
    load_word_index(a, 11, 10, 9);
    branch_zero(a, 11, compute)?;
    get(a, 12, Group)?;
    get(a, 13, OutputRow)?;
    a.bind(copy_row)?;
    a.mov_reg64(14, 11)?;
    get(a, 15, Blocks)?;
    a.bind(copy_block)?;
    load_q_post(a, 0, 14, 16);
    store_q_post(a, 0, 13, 16);
    count_down(a, 15, copy_block)?;
    count_down(a, 12, copy_row)?;
    a.b(done)?;

    a.bind(compute)?;
    get(a, 9, Attention)?;
    ucvtf_s_from_x(a, 0, 9);
    a.mov_imm64(10, u64::from(1.0_f32.to_bits()))?;
    a.fmov_s_from_w(1, 10)?;
    a.fdiv_s(2, 1, 0)?;
    a.fmov_w_from_s(11, 2)?;
    a.lsr_imm64(12, 11, 16)?;
    a.mov_imm64(13, 1)?;
    a.and_reg64(12, 12, 13)?;
    a.add_reg64(11, 11, 12)?;
    a.mov_imm64(13, 0x7fff)?;
    a.add_reg64(11, 11, 13)?;
    a.lsr_imm64(11, 11, 16)?;
    a.mov_imm64(13, 0xffff)?;
    a.and_reg64(11, 11, 13)?;
    a.lsl_imm64(11, 11, 16)?;
    splat(a, 8, 11);
    for register in 16..32 { zero(a, register); }
    a.mov_imm64(19, 1)?;
    a.mov_imm64(14, 0)?;
    get(a, 22, Attention)?;
    get(a, 25, Prefix)?;
    get(a, 26, ValueGatherRow)?;
    get(a, 13, ValueCache)?;
    get(a, 27, RowBytes)?;
    get(a, 28, CurrentValueRow)?;
    get(a, 24, KvOffset)?;
    get(a, 21, Blocks)?;
    // X16..X17: the staged chunk of current rows in STAGE; X23 its base.
    a.mov_imm64(16, 0)?;
    a.mov_imm64(17, 0)?;
    a.add_imm64(23, 31, 0)?;
    a.mov_imm64(9, u64::from(STAGE) + 255)?;
    a.add_reg64(23, 23, 9)?;
    a.lsr_imm64(23, 23, 8)?;
    a.lsl_imm64(23, 23, 8)?;
    let (walk, current, have, accumulate, next, summed) =
        (a.label(), a.label(), a.label(), a.label(), a.label(), a.label());
    a.bind(walk)?;
    a.cmp_reg64(14, 22)?;
    a.b_cond(Condition::Cs, summed)?;
    a.cmp_reg64(14, 25)?;
    a.b_cond(Condition::Cs, current)?;
    load_index(a, 9, 26, 14);
    // A zero value row adds BF16(1/A)·0 = +0.
    a.cmp_imm64(9, 0)?;
    a.b_cond(Condition::Lt, next)?;
    a.mul_reg64(9, 9, 27)?;
    a.add_reg64(9, 9, 13)?;
    a.add_reg64(9, 9, 24)?;
    a.b(have)?;
    // Current rows: the batch's value window, else STAGE chunks of the rows
    // that follow, else the rows in place.
    let (chunk, chunked, direct) = (a.label(), a.label(), a.label());
    a.bind(current)?;
    get(a, 15, WindowEnd)?;
    a.cmp_reg64(14, 15)?;
    a.b_cond(Condition::Cs, chunk)?;
    a.sub_reg64(9, 14, 25)?;
    a.mul_reg64(9, 9, 27)?;
    get(a, 15, KeyWindow)?;
    a.add_reg64(9, 9, 15)?;
    a.mov_imm64(15, u64::from(KV_WINDOW))?;
    a.add_reg64(9, 9, 15)?;
    a.add_reg64(9, 9, 24)?;
    a.b(have)?;
    a.bind(chunk)?;
    a.cmp_reg64(14, 17)?;
    a.b_cond(Condition::Cc, chunked)?;
    // Stage rows [p, p + min(rows that fit, A - p)); a misaligned span or a
    // row wider than the area leaves the chunk empty.
    a.mov_reg64(16, 14)?;
    a.mov_reg64(17, 14)?;
    a.mov_imm64(15, STAGED_ROWS * u64::from(WIDTH_LIMIT) * 2 - 256)?;
    a.udiv_reg64(15, 15, 27)?;
    a.sub_reg64(9, 22, 14)?;
    a.cmp_reg64(9, 15)?;
    a.csel64(15, 9, 15, Condition::Cc)?;
    branch_zero(a, 15, direct)?;
    a.mul_reg64(10, 14, 27)?;
    a.add_reg64(10, 10, 28)?;
    a.orr_reg64(9, 10, 23)?;
    a.mov_imm64(11, 31)?;
    a.and_reg64(9, 9, 11)?;
    branch_nonzero(a, 9, direct)?;
    a.mov_reg64(9, 23)?;
    a.mul_reg64(11, 15, 27)?;
    crate::compiler::native_core::call_copy(a, copy)?;
    a.add_reg64(17, 16, 15)?;
    // A new chunk reuses STAGE addresses: the loaded-row memo restarts.
    a.mov_imm64(19, 1)?;
    a.bind(chunked)?;
    a.sub_reg64(9, 14, 16)?;
    a.mul_reg64(9, 9, 27)?;
    a.add_reg64(9, 9, 23)?;
    a.add_reg64(9, 9, 24)?;
    a.b(have)?;
    a.bind(direct)?;
    a.mul_reg64(9, 14, 27)?;
    a.add_reg64(9, 9, 28)?;
    a.add_reg64(9, 9, 24)?;
    a.bind(have)?;
    a.cmp_reg64(9, 19)?;
    a.b_cond(Condition::Eq, accumulate)?;
    a.mov_reg64(19, 9)?;
    let loaded = a.label();
    for block in 0..8_u8 {
        a.cmp_imm64(21, u16::from(block))?;
        a.b_cond(Condition::Ls, loaded)?;
        load_q(a, block, 9, 16 * u32::from(block))?;
    }
    a.bind(loaded)?;
    a.bind(accumulate)?;
    let accumulated = a.label();
    for block in 0..8_u8 {
        let low = 16 + 2 * block;
        a.cmp_imm64(21, u16::from(block))?;
        a.b_cond(Condition::Ls, accumulated)?;
        widen_low(a, 9, block);
        widen_high(a, 10, block);
        fmul_lane(a, 9, 9, 8, 0);
        fmul_lane(a, 10, 10, 8, 0);
        fadd4(a, low, low, 9);
        fadd4(a, low + 1, low + 1, 10);
    }
    a.bind(accumulated)?;
    a.bind(next)?;
    a.add_imm64(14, 14, 1)?;
    a.b(walk)?;

    a.bind(summed)?;
    splat_bits(a, 8, 0x7fff)?;
    splat_bits(a, 9, 1)?;
    let rounded = a.label();
    for block in 0..8_u8 {
        let low = 16 + 2 * block;
        a.cmp_imm64(21, u16::from(block))?;
        a.b_cond(Condition::Ls, rounded)?;
        for accumulator in [low, low + 1] {
            ushr16(a, 10, accumulator);
            and16(a, 10, 10, 9);
            add4(a, accumulator, accumulator, 10);
            add4(a, accumulator, accumulator, 8);
        }
        narrow_low(a, block, low);
        narrow_high(a, block, low + 1);
    }
    a.bind(rounded)?;
    get(a, 12, Group)?;
    get(a, 13, OutputRow)?;
    get(a, 15, HeadBytes)?;
    let (rows, row_done) = (a.label(), a.label());
    a.bind(rows)?;
    for block in 0..8_u8 {
        a.cmp_imm64(21, u16::from(block))?;
        a.b_cond(Condition::Ls, row_done)?;
        store_q(a, block, 13, 16 * u32::from(block))?;
    }
    a.bind(row_done)?;
    a.add_reg64(13, 13, 15)?;
    count_down(a, 12, rows)?;
    get(a, 9, KvIndex)?;
    get(a, 10, Memo)?;
    get(a, 11, OutputRow)?;
    a.lsl_imm64(9, 9, 3)?;
    a.add_reg64(10, 10, 9)?;
    a.store(Width::Dword, 11, 10, 0)?;
    a.bind(done)
}

/// Body replacing `attention_separate(query, current_key, current_value,
/// k_gather, v_gather, k_cache, v_cache, mask, output, workspace, batch,
/// query_size, attention_size, prefix, query_heads, kv_heads, head_width,
/// scale)`. With `dense`, a call with prefix 0 or a full gathered prefix
/// whose shapes the tensor-unit path holds takes it ([`dense_dispatch`]);
/// every other call takes the row path on the core lanes.
fn emit_attention(dense: Option<u64>, tensor: bool, values: bool)
    -> Result<NativeDeviceTask, String> {
    use Local::*;
    let mut assembler = RngdAssembler::new();
    let a = &mut assembler;
    let (trap, restore, finished) = (a.label(), a.label(), a.label());
    let (copy, indexed) = (a.label(), a.label());
    let tensor_data = if tensor {
        crate::compiler::native_matmul::stationary_pass_images(u64::from(TENSOR_WIDTH), TENSOR_ROWS as u16)?
    } else { None };
    let tensor_images = tensor_data.as_ref().map(|_| a.label());
    // With `values`, the score pass's rows also take their value products
    // on the tensor unit ([`tensor_values`]): BF16-Commit images per width.
    let value_data = match (&tensor_data, values) {
        (Some(_), true) => VALUE_WIDTHS.iter().map(|&width| {
            crate::compiler::native_matmul::stationary_pass_images_as(width, VALUE_ROWS,
                crate::compiler::native_matmul::MatrixOutput::Bf16)
                .map(|images| images.map(|(main, trf, _)| (main, trf)))
        }).collect::<Result<Option<Vec<_>>, String>>()?,
        _ => None,
    };
    let transpose = value_data.as_ref().map(|_| a.label());
    let restart = a.label();
    let pass = value_data.as_ref().map(|_| restart);
    let dense_labels = match dense {
        Some(_) => {
            let (row, entry, matmul, softmax) = (a.label(), a.label(), a.label(), a.label());
            dense_dispatch(a, row, entry)?;
            a.bind(row)?;
            Some((entry, matmul, softmax))
        }
        None => None,
    };
    enter(a, row_frame(tensor), true)?;
    arguments(a, trap)?;
    a.add_imm64(9, 31, 0)?;
    a.mov_imm64(10, u64::from(WINDOWS) + 255)?;
    a.add_reg64(9, 9, 10)?;
    a.lsr_imm64(9, 9, 8)?;
    a.lsl_imm64(9, 9, 8)?;
    put(a, 9, KeyWindow)?;
    for staged in [MaskFirst, MaskEnd, QueryFirst, QueryEnd] { put_zero(a, staged)?; }

    let (batches, tokens, heads, keyless, head_next, token_next, batch_next) =
        (a.label(), a.label(), a.label(), a.label(), a.label(), a.label(), a.label());
    put_zero(a, BatchIndex)?;
    a.bind(batches)?;
    get(a, 9, BatchIndex)?;
    get(a, 10, Batch)?;
    a.cmp_reg64(9, 10)?;
    a.b_cond(Condition::Cs, finished)?;
    let (clear, cleared) = (a.label(), a.label());
    get(a, 11, Memo)?;
    get(a, 12, KvHeads)?;
    a.bind(clear)?;
    branch_zero(a, 12, cleared)?;
    a.store(Width::Dword, 31, 11, 0)?;
    a.add_imm64(11, 11, 8)?;
    a.sub_imm64(12, 12, 1)?;
    a.b(clear)?;
    a.bind(cleared)?;
    get(a, 13, Prefix)?;
    a.mul_reg64(14, 9, 13)?;
    a.lsl_imm64(14, 14, 2)?;
    for (base, row) in [(KeyGather, KeyGatherRow), (ValueGather, ValueGatherRow)] {
        get(a, 15, base)?;
        a.add_reg64(15, 15, 14)?;
        put(a, 15, row)?;
    }
    get(a, 16, Queries)?;
    a.mul_reg64(16, 9, 16)?;
    a.sub_reg64(16, 16, 13)?;
    get(a, 17, RowBytes)?;
    a.mul_reg64(16, 16, 17)?;
    for (base, row) in [(CurrentKey, CurrentKeyRow), (CurrentValue, CurrentValueRow)] {
        get(a, 15, base)?;
        a.add_reg64(15, 15, 16)?;
        put(a, 15, row)?;
    }
    phase_start(a)?;
    let gathered = a.label();
    if tensor { stage_decode(a, gathered)?; }
    stage_gathers(a, copy)?;
    a.bind(gathered)?;
    stage_windows(a, copy)?;
    phase_stop(a, 10)?;
    put_zero(a, Token)?;
    a.bind(tokens)?;
    get(a, 9, Token)?;
    get(a, 10, Queries)?;
    a.cmp_reg64(9, 10)?;
    a.b_cond(Condition::Cs, batch_next)?;
    get(a, 11, BatchIndex)?;
    a.mul_reg64(11, 11, 10)?;
    a.add_reg64(11, 11, 9)?;
    put(a, 11, TokenRow)?;
    phase_start(a)?;
    stage_rows(a, copy)?;
    phase_stop(a, 8)?;
    scan(a)?;
    stage_cache(a, copy, indexed, tensor, pass.is_some())?;
    phase_stop(a, 9)?;
    match tensor_images {
        Some(images) => tensor_scores(a, images, transpose)?,
        None => put_zero(a, Local::TensorOut)?,
    }
    phase_stop(a, 11)?;
    let heads_done = a.label();
    if pass.is_some() {
        // PassMode = K' when the score pass ran, the value rows stand
        // transposed and the token's output row sits on a 32-byte boundary.
        get(a, 9, TensorOut)?;
        get(a, 10, ValueWidth)?;
        a.cmp_imm64(9, 0)?;
        a.csel64(10, 10, 31, Condition::Ne)?;
        get(a, 11, TokenRow)?;
        get(a, 12, QueryRowBytes)?;
        a.mul_reg64(11, 11, 12)?;
        get(a, 12, Output)?;
        a.add_reg64(11, 11, 12)?;
        a.mov_imm64(12, 31)?;
        a.and_reg64(11, 11, 12)?;
        a.cmp_imm64(11, 0)?;
        a.csel64(10, 10, 31, Condition::Eq)?;
        put(a, 10, PassMode)?;
    }
    if let (Some(images), Some(_)) = (tensor_images, pass) {
        value_prelude(a, images)?;
    }
    a.bind(restart)?;
    put_zero(a, KvIndex)?;
    a.bind(heads)?;
    get(a, 9, KvIndex)?;
    get(a, 10, KvHeads)?;
    a.cmp_reg64(9, 10)?;
    a.b_cond(Condition::Cs, heads_done)?;
    get(a, 11, HeadBytes)?;
    a.mul_reg64(12, 9, 11)?;
    put(a, 12, KvOffset)?;
    get(a, 13, GroupBytes)?;
    a.mul_reg64(13, 9, 13)?;
    get(a, 14, TokenRow)?;
    get(a, 15, QueryRowBytes)?;
    a.mul_reg64(14, 14, 15)?;
    a.add_reg64(14, 14, 13)?;
    get(a, 15, Output)?;
    a.add_reg64(15, 15, 14)?;
    put(a, 15, OutputRow)?;
    get(a, 15, QueryBase)?;
    a.add_reg64(15, 15, 13)?;
    put(a, 15, QueryRow)?;
    get(a, 9, Enabled)?;
    branch_zero(a, 9, keyless)?;
    phase_start(a)?;
    keyed(a, pass)?;
    phase_stop(a, 5)?;
    a.b(head_next)?;
    a.bind(keyless)?;
    phase_start(a)?;
    uniform(a, copy)?;
    phase_stop(a, 6)?;
    a.bind(head_next)?;
    increment(a, KvIndex)?;
    a.b(heads)?;
    a.bind(heads_done)?;
    if let (Some(images), Some(restart)) = (tensor_images, pass) {
        get(a, 9, PassMode)?;
        branch_zero(a, 9, token_next)?;
        phase_start(a)?;
        tensor_values(a, images, restart)?;
        phase_stop(a, 20)?;
    }
    a.bind(token_next)?;
    increment(a, Token)?;
    a.b(tokens)?;
    a.bind(batch_next)?;
    increment(a, BatchIndex)?;
    a.b(batches)?;

    a.bind(finished)?;
    a.dsb_sy();
    a.mov_imm64(0, 0)?;
    a.b(restore)?;
    a.bind(trap)?;
    a.mov_imm64(0, TRAPPED)?;
    a.bind(restore)?;
    leave(a, row_frame(tensor), true)?;
    if let (Some(workspace), Some((entry, matmul, softmax))) = (dense, dense_labels) {
        let stage_images = a.label();
        a.bind(entry)?;
        dense_body(a, workspace, copy, indexed, matmul, softmax, stage_images)?;
        crate::compiler::native_core::append_copy(a, copy)?;
        crate::compiler::native_core::append_indexed_rows(a, indexed)?;
        append_body(a, matmul, &crate::compiler::native_matmul::emit_callable_shared(&DENSE_WIDTHS,
            crate::compiler::native_matmul::MatmulPlan::default())?)?;
        append_body(a, softmax, &crate::compiler::native_softmax::emit_dense_probabilities()?)?;
        // The staging batch's SRAM page table and transposition Mains.
        while a.word_count() % 16 != 0 { a.emit_word(0); }
        a.bind(stage_images)?;
        let mut data = crate::compiler::device::sram_page_table().to_vec();
        for &width in &VALUE_WIDTHS {
            data.resize(STAGE_MAINS + STAGE_MAIN_STEP * (width / VALUE_WIDTHS[0] - 1) as usize, 0);
            data.extend_from_slice(transpose_main(width)?.bytes());
        }
        for word in data.chunks(4) {
            let mut bytes = [0_u8; 4];
            bytes[..word.len()].copy_from_slice(word);
            a.emit_word(u32::from_le_bytes(bytes));
        }
    } else {
        crate::compiler::native_core::append_copy(a, copy)?;
        crate::compiler::native_core::append_indexed_rows(a, indexed)?;
    }
    if let Some(label) = transpose {
        a.bind(label)?;
        values_transpose(a)?;
    }
    if let (Some((main, trf, pages)), Some(label)) = (&tensor_data, tensor_images) {
        let mut data = vec![0_u8; TENSOR_PAGES as usize + pages.len()];
        data[..main.len()].copy_from_slice(main);
        data[TENSOR_TRF as usize..][..trf.len()].copy_from_slice(trf);
        data[TENSOR_PAGES as usize..].copy_from_slice(pages);
        if let Some(blocks) = &value_data {
            data.resize((TRANSPOSE_IMAGES + TRANSPOSE_STEP * VALUE_WIDTHS.len() as u32) as usize, 0);
            for (index, (main, trf)) in blocks.iter().enumerate() {
                let at = (VALUE_IMAGES + VALUE_BLOCK * index as u32) as usize;
                data[at..][..main.len()].copy_from_slice(main);
                data[at + TENSOR_TRF as usize..][..trf.len()].copy_from_slice(trf);
            }
            for (index, &width) in VALUE_WIDTHS.iter().enumerate() {
                let at = (TRANSPOSE_IMAGES + TRANSPOSE_STEP * index as u32) as usize;
                let main = transpose_main(width)?;
                data[at..][..main.bytes().len()].copy_from_slice(main.bytes());
            }
            data.resize((SOFT_IMAGES + SOFT_STEP * VALUE_WIDTHS.len() as u32) as usize, 0);
            for (index, &width) in VALUE_WIDTHS.iter().enumerate() {
                let at = (SOFT_IMAGES + SOFT_STEP * index as u32) as usize;
                let block = crate::compiler::native_softmax::decode_probability_images(
                    u64::from(VALUE_ROWS), width, SOFT_AREA)?;
                data[at..][..block.len()].copy_from_slice(&block);
            }
        }
        while a.word_count() % 64 != 0 { a.emit_word(0); }
        a.bind(label)?;
        for word in data.chunks(4) {
            a.emit_word(u32::from_le_bytes([word[0], word[1], word[2], word[3]]));
        }
    }
    Ok(NativeDeviceTask { bytes: assembler.finish()?, required_load_alignment: 256 })
}

/// A decode row (batch 1, one query, one gather list for keys and values,
/// a 32-byte aligned mask row and query row) stages its gather list, mask
/// row and query row in one TUC batch of three transfers of 32-byte
/// fragments: the gather list's 32-byte cover into the staging area (the
/// row locals name the copy and `CacheStage` follows it, as
/// [`stage_gathers`] leaves them) and the mask and query rows into their
/// windows as the staged run of token 0 ([`stage_rows`] then names them).
/// It then branches to `staged`; every other call, and a device wait that
/// expires, falls through. Tensor frames only: the descriptors sit in the
/// score pass's region. Uses X1..X27.
fn stage_decode(a: &mut RngdAssembler, staged: Label) -> Result<(), String> {
    use Local::*;
    let (fallback, expired) = (a.label(), a.label());
    get(a, 9, Batch)?;
    a.cmp_imm64(9, 1)?;
    a.b_cond(Condition::Ne, fallback)?;
    get(a, 9, Queries)?;
    a.cmp_imm64(9, 1)?;
    a.b_cond(Condition::Ne, fallback)?;
    get(a, 13, Prefix)?;
    branch_zero(a, 13, fallback)?;
    get(a, 19, Staging)?;
    branch_zero(a, 19, fallback)?;
    get(a, 10, KeyGatherRow)?;
    get(a, 11, ValueGatherRow)?;
    a.cmp_reg64(10, 11)?;
    a.b_cond(Condition::Ne, fallback)?;
    get(a, 12, Mask)?;
    get(a, 14, Query)?;
    a.orr_reg64(9, 12, 14)?;
    a.mov_imm64(15, 31)?;
    a.and_reg64(9, 9, 15)?;
    branch_nonzero(a, 9, fallback)?;
    // X5/X6: the mask and query rows' 32-byte covers within their windows.
    get(a, 5, Attention)?;
    align(a, 5, 5)?;
    get(a, 6, QueryRowBytes)?;
    align(a, 6, 5)?;
    a.mov_imm64(9, u64::from(ROW_WINDOW))?;
    a.cmp_reg64(5, 9)?;
    a.b_cond(Condition::Hi, fallback)?;
    a.cmp_reg64(6, 9)?;
    a.b_cond(Condition::Hi, fallback)?;
    // X7: the list's offset below 32 bytes, X10 its cover's start, X8 the
    // cover's bytes, X20 the cover's end in the staging area.
    a.lsl_imm64(13, 13, 2)?;
    a.and_reg64(7, 10, 15)?;
    a.sub_reg64(10, 10, 7)?;
    a.add_reg64(8, 7, 13)?;
    align(a, 8, 5)?;
    a.add_reg64(20, 19, 8)?;
    get(a, 9, StagingEnd)?;
    a.cmp_reg64(20, 9)?;
    a.b_cond(Condition::Hi, fallback)?;
    // X23/X24: the mask and query windows.
    get(a, 23, KeyWindow)?;
    a.mov_imm64(9, u64::from(QUERY_WINDOW))?;
    a.add_reg64(24, 23, 9)?;
    a.mov_imm64(9, u64::from(MASK_WINDOW))?;
    a.add_reg64(23, 23, 9)?;
    // Three one-axis descriptors of 32-byte fragments at X22.
    a.mov_sp(22)?;
    a.mov_imm64(9, u64::from(TENSOR_REGION) + 255)?;
    a.add_reg64(22, 22, 9)?;
    a.align_down_256(22, 22)?;
    a.mov_reg64(9, 22)?;
    for _ in 0..48 {
        a.emit_word(0xa881_7c1f | (9 << 5)); // stp xzr, xzr, [x9], #16
    }
    a.mov_imm64(16, 1)?;
    a.mov_imm64(17, 0)?;
    a.mov_imm64(21, 32)?;
    for (descriptor, source, destination, bytes) in [(0_u32, 10_u8, 19_u8, 8_u8),
        (256, 12, 23, 5), (512, 14, 24, 6)] {
        a.store(Width::Dword, source, 22, descriptor + 0x10)?;
        a.store(Width::Dword, destination, 22, descriptor + 0x18)?;
        a.lsr_imm64(25, bytes, 5)?;
        endpoint(a, descriptor, 0x20, [25, 16, 16], [21, 21, 17, 17])?;
        endpoint(a, descriptor, 0x50, [25, 16, 16], [21, 21, 17, 17])?;
    }
    // Descriptors leave the cache; the destinations' lines go before the
    // transfers and drop after them.
    a.dsb_sy();
    a.add_imm64(25, 22, 768)?;
    lines(a, 22, 25, RngdAssembler::dc_cvac)?;
    for (start, bytes) in [(19_u8, 8_u8), (23, 5), (24, 6)] {
        a.add_reg64(25, start, bytes)?;
        lines(a, start, 25, RngdAssembler::dc_civac)?;
    }
    a.dsb_sy();
    for (register, offset, tag) in [(1_u8, 0_u16, TENSOR_TAG), (2, 256, TENSOR_TAG + 1),
        (3, 512, TENSOR_TAG + 2)] {
        a.add_imm64(register, 22, offset)?;
        a.mov_imm64(26, u64::from(tag) << 40)?;
        a.orr_reg64(register, register, 26)?;
    }
    let imm = TucOperand::Immediate;
    let empty = [imm(0); 4];
    let none = imm(0xffff_ffff);
    let dma = TucCommand::dma_w([0, 1, 2, 3])?;
    let batch = vec![
        (dma, [TucOperand::Register(1), none, none, none]),
        (dma, [TucOperand::Register(2), none, none, none]),
        (dma, [TucOperand::Register(3), none, none, none]),
        (TucCommand::wait(false, 1, TENSOR_TAG), empty),
        (TucCommand::wait(false, 1, TENSOR_TAG + 1), empty),
        (TucCommand::wait(false, 1, TENSOR_TAG + 2), empty),
    ];
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(expired))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(&batch, 11, [12, 13, 14, 15], Some(expired))?;
    for (start, bytes) in [(19_u8, 8_u8), (23, 5), (24, 6)] {
        a.add_reg64(25, start, bytes)?;
        lines(a, start, 25, RngdAssembler::dc_ivac)?;
    }
    a.dsb_sy();
    a.add_reg64(9, 19, 7)?;
    put(a, 9, KeyGatherRow)?;
    put(a, 9, ValueGatherRow)?;
    put(a, 20, CacheStage)?;
    put_zero(a, MaskFirst)?;
    put_zero(a, QueryFirst)?;
    a.mov_imm64(9, 1)?;
    put(a, 9, MaskEnd)?;
    put(a, 9, QueryEnd)?;
    a.b(staged)?;
    a.bind(expired)?;
    a.bind(fallback)
}

/// Copy the batch's key and value gather rows into the SCM staging area
/// when they fit: each row moves as its 32-byte aligned superset with one
/// copy and its row local names the copy. `CacheStage` follows the copies,
/// or holds 0 without a staging area. Uses X9..X17.
fn stage_gathers(a: &mut RngdAssembler, copy: Label) -> Result<(), String> {
    use Local::*;
    let done = a.label();
    get(a, 16, Staging)?;
    branch_zero(a, 16, done)?;
    get(a, 13, Prefix)?;
    branch_zero(a, 13, done)?;
    a.lsl_imm64(13, 13, 2)?;
    get(a, 17, StagingEnd)?;
    // One gather list for keys and values (the same row address) moves
    // once, and both row locals name its copy.
    let (separate, shared) = (a.label(), a.label());
    get(a, 10, KeyGatherRow)?;
    get(a, 11, ValueGatherRow)?;
    a.cmp_reg64(10, 11)?;
    a.b_cond(Condition::Ne, separate)?;
    a.mov_imm64(14, 31)?;
    a.and_reg64(14, 10, 14)?;
    a.sub_reg64(10, 10, 14)?;
    a.add_reg64(11, 14, 13)?;
    align(a, 11, 5)?;
    a.add_reg64(15, 16, 11)?;
    a.cmp_reg64(15, 17)?;
    a.b_cond(Condition::Hi, done)?;
    a.add_reg64(12, 16, 14)?;
    put(a, 12, KeyGatherRow)?;
    put(a, 12, ValueGatherRow)?;
    a.mov_reg64(9, 16)?;
    crate::compiler::native_core::call_copy(a, copy)?;
    a.mov_reg64(16, 15)?;
    a.b(shared)?;
    a.bind(separate)?;
    for row in [KeyGatherRow, ValueGatherRow] {
        get(a, 10, row)?;
        a.mov_imm64(14, 31)?;
        a.and_reg64(14, 10, 14)?;
        a.sub_reg64(10, 10, 14)?;
        a.add_reg64(11, 14, 13)?;
        align(a, 11, 5)?;
        a.add_reg64(15, 16, 11)?;
        a.cmp_reg64(15, 17)?;
        a.b_cond(Condition::Hi, done)?;
        a.add_reg64(12, 16, 14)?;
        put(a, 12, row)?;
        a.mov_reg64(9, 16)?;
        crate::compiler::native_core::call_copy(a, copy)?;
        a.mov_reg64(16, 15)?;
    }
    a.bind(shared)?;
    a.bind(done)?;
    put(a, 16, CacheStage)
}

/// Copy the token's cache key rows and value rows into the SCM staging area
/// after the gather rows when they fit, and point the list entries at the
/// copies. Rows of one run (each entry's key and value rows one row past,
/// or one row before, the previous entry's) move as the spans between
/// their lowest and highest rows, one copy each; with `tensor`, a run of
/// cache rows in the score pass's shape moves its value span alone and the
/// pass reads the key rows in place. Cache rows outside one run (repeated
/// or scattered slots) gather into position order through source-indirect
/// transfers of up to 32 rows (`indexed`,
/// [`crate::compiler::native_copy::emit_indexed_rows`]) when every entry is a cache
/// row and the row width is a power of two, so the score pass and the value
/// products read them as one ascending run; a transfer the routine returns
/// takes the span copies. `CacheStage` 0 or a span past the area leaves the
/// rows in place. With the tensor value pass (`values`), an ascending run
/// keeps its value rows in place too, and a leading run of RUN_ROWS or more
/// entries keeps its whole score slices in place (`RunRows`). Uses X0..X28.
fn stage_cache(a: &mut RngdAssembler, copy: Label, indexed: Label, tensor: bool, values: bool)
    -> Result<(), String> {
    use Local::*;
    let done = a.label();
    let spans = a.label();
    put_zero(a, RunRows)?;
    get(a, 16, CacheStage)?;
    branch_zero(a, 16, done)?;
    get(a, 1, Enabled)?;
    branch_zero(a, 1, done)?;
    get(a, 0, List)?;
    get(a, 2, Prefix)?;
    get(a, 13, RowBytes)?;
    a.mov_imm64(3, u64::MAX)?;
    a.mov_imm64(4, 0)?;
    a.mov_imm64(5, u64::MAX)?;
    a.mov_imm64(6, 0)?;
    // X18/X27: 1 while the entries form one ascending/descending run of
    // cache rows; X21: 1 while every entry is a cache row; X19/X20: the
    // previous entry's rows plus one row, 0 before the first entry; X12:
    // two rows.
    a.mov_imm64(18, 1)?;
    a.mov_imm64(27, 1)?;
    a.mov_imm64(21, 1)?;
    a.mov_imm64(19, 0)?;
    a.mov_imm64(20, 0)?;
    a.add_reg64(12, 13, 13)?;
    let (bounds, bounded, current, first) = (a.label(), a.label(), a.label(), a.label());
    a.bind(bounds)?;
    a.load(Width::Dword, 7, 0, 0)?;
    a.cmp_reg64(7, 2)?;
    a.b_cond(Condition::Cs, current)?;
    a.load(Width::Dword, 7, 0, 8)?;
    a.cmp_reg64(7, 3)?;
    a.csel64(3, 7, 3, Condition::Cc)?;
    a.cmp_reg64(7, 4)?;
    a.csel64(4, 7, 4, Condition::Hi)?;
    a.load(Width::Dword, 8, 0, 16)?;
    a.cmp_reg64(8, 5)?;
    a.csel64(5, 8, 5, Condition::Cc)?;
    a.cmp_reg64(8, 6)?;
    a.csel64(6, 8, 6, Condition::Hi)?;
    branch_zero(a, 19, first)?;
    a.cmp_reg64(7, 19)?;
    a.csel64(18, 18, 31, Condition::Eq)?;
    a.cmp_reg64(8, 20)?;
    a.csel64(18, 18, 31, Condition::Eq)?;
    a.sub_reg64(9, 19, 12)?;
    a.cmp_reg64(7, 9)?;
    a.csel64(27, 27, 31, Condition::Eq)?;
    a.sub_reg64(9, 20, 12)?;
    a.cmp_reg64(8, 9)?;
    a.csel64(27, 27, 31, Condition::Eq)?;
    a.bind(first)?;
    a.add_reg64(19, 7, 13)?;
    a.add_reg64(20, 8, 13)?;
    a.b(bounded)?;
    a.bind(current)?;
    a.mov_imm64(21, 0)?;
    a.bind(bounded)?;
    a.add_imm64(0, 0, 32)?;
    count_down(a, 1, bounds)?;
    branch_zero(a, 4, done)?;
    // X19: one ascending run of cache rows; X18: one run, either direction.
    a.and_reg64(19, 18, 21)?;
    a.orr_reg64(18, 18, 27)?;
    a.and_reg64(18, 18, 21)?;
    // The position-ordered gather: entries outside one run, every entry a
    // cache row, a power-of-two row width (X15 = its log2).
    branch_nonzero(a, 18, spans)?;
    branch_zero(a, 21, spans)?;
    a.sub_imm64(9, 13, 1)?;
    a.and_reg64(9, 9, 13)?;
    branch_nonzero(a, 9, spans)?;
    a.emit_word(0xdac0_1000 | (13 << 5) | 15); // clz x15, x13
    a.mov_imm64(9, 63)?;
    a.sub_reg64(15, 9, 15)?;
    // X16: key rows from the area's next 256-byte boundary; X7: value rows
    // past them on a 256-byte boundary; their end within the area.
    get(a, 17, StagingEnd)?;
    align(a, 16, 8)?;
    get(a, 1, Enabled)?;
    a.mul_reg64(7, 1, 13)?;
    align(a, 7, 8)?;
    a.add_reg64(7, 16, 7)?;
    a.mul_reg64(12, 1, 13)?;
    a.add_reg64(12, 7, 12)?;
    a.cmp_reg64(12, 17)?;
    a.b_cond(Condition::Hi, spans)?;
    // Slot lists in the score area: keys at X22, values at X23.
    get(a, 22, Scores)?;
    a.lsl_imm64(23, 1, 2)?;
    align(a, 23, 5)?;
    a.add_reg64(23, 22, 23)?;
    get(a, 0, List)?;
    get(a, 10, KeyCache)?;
    get(a, 11, ValueCache)?;
    a.mov_reg64(24, 22)?;
    a.mov_reg64(25, 23)?;
    let (slots, listed) = (a.label(), a.label());
    a.mov_reg64(14, 1)?;
    a.bind(slots)?;
    branch_zero(a, 14, listed)?;
    a.load(Width::Dword, 8, 0, 8)?;
    a.sub_reg64(8, 8, 10)?;
    a.emit_word(0x9ac0_2400 | (15 << 16) | (8 << 5) | 8); // lsr x8, x8, x15
    a.store(Width::Word, 8, 24, 0)?;
    a.add_imm64(24, 24, 4)?;
    a.load(Width::Dword, 8, 0, 16)?;
    a.sub_reg64(8, 8, 11)?;
    a.emit_word(0x9ac0_2400 | (15 << 16) | (8 << 5) | 8); // lsr x8, x8, x15
    a.store(Width::Word, 8, 25, 0)?;
    a.add_imm64(25, 25, 4)?;
    a.add_imm64(0, 0, 32)?;
    a.sub_imm64(14, 14, 1)?;
    a.b(slots)?;
    a.bind(listed)?;
    // X14 = the leading run: entries 0..X14 whose key and value rows follow
    // the first entry's at one row step. A run of RUN_ROWS entries or more
    // moves as one key span and one value span; the gather takes the
    // entries past it.
    let (run, run_end, gather) = (a.label(), a.label(), a.label());
    get(a, 0, List)?;
    get(a, 1, Enabled)?;
    a.load(Width::Dword, 8, 0, 8)?;
    a.load(Width::Dword, 9, 0, 16)?;
    a.mov_imm64(14, 0)?;
    a.bind(run)?;
    a.cmp_reg64(14, 1)?;
    a.b_cond(Condition::Cs, run_end)?;
    a.load(Width::Dword, 10, 0, 8)?;
    a.cmp_reg64(10, 8)?;
    a.b_cond(Condition::Ne, run_end)?;
    a.load(Width::Dword, 10, 0, 16)?;
    a.cmp_reg64(10, 9)?;
    a.b_cond(Condition::Ne, run_end)?;
    a.add_reg64(8, 8, 13)?;
    a.add_reg64(9, 9, 13)?;
    a.add_imm64(0, 0, 32)?;
    a.add_imm64(14, 14, 1)?;
    a.b(run)?;
    a.bind(run_end)?;
    a.cmp_imm64(14, RUN_ROWS)?;
    a.csel64(14, 14, 31, Condition::Cs)?;
    // With the tensor passes, the run's whole 32-row score slices stay in
    // place (`RunRows` entries): the score and value batches read them from
    // the cache, and only the entries past them stage.
    if tensor && values {
        passes_in_place(a, 11)?;
        a.mov_imm64(12, !(TENSOR_ROWS - 1))?;
        a.and_reg64(12, 14, 12)?;
        a.cmp_imm64(11, 0)?;
        a.csel64(11, 12, 31, Condition::Ne)?;
        get(a, 0, List)?;
        a.load(Width::Dword, 9, 0, 8)?;
        a.load(Width::Dword, 10, 0, 16)?;
        a.orr_reg64(9, 9, 10)?;
        a.mov_imm64(10, 255)?;
        a.and_reg64(9, 9, 10)?;
        a.cmp_imm64(9, 0)?;
        a.csel64(11, 11, 31, Condition::Eq)?;
        put(a, 11, RunRows)?;
    }
    branch_zero(a, 14, gather)?;
    // The run's rows past `RunRows` move as one key span and one value span.
    get(a, 12, RunRows)?;
    a.cmp_reg64(14, 12)?;
    a.b_cond(Condition::Eq, gather)?;
    for (destination, offset) in [(16_u8, 8_u32), (7, 16)] {
        get(a, 12, RunRows)?;
        a.mul_reg64(9, 12, 13)?;
        a.add_reg64(9, destination, 9)?;
        get(a, 0, List)?;
        a.lsl_imm64(10, 12, 5)?;
        a.add_reg64(10, 0, 10)?;
        a.load(Width::Dword, 10, 10, offset)?;
        a.sub_reg64(11, 14, 12)?;
        a.mul_reg64(11, 11, 13)?;
        crate::compiler::native_core::call_copy(a, copy)?;
    }
    a.bind(gather)?;
    // Up to 32 rows per transfer. The routine keeps X0..X8 and X12..X30 and
    // returns X11 = 0 once its rows land.
    for (destination, cache, list) in [(16_u8, KeyCache, 22_u8), (7, ValueCache, 23)] {
        let (chunk, chunked) = (a.label(), a.label());
        a.mul_reg64(24, 14, 13)?;
        a.add_reg64(24, destination, 24)?;
        a.lsl_imm64(25, 14, 2)?;
        a.add_reg64(25, list, 25)?;
        get(a, 26, Enabled)?;
        a.sub_reg64(26, 26, 14)?;
        a.bind(chunk)?;
        branch_zero(a, 26, chunked)?;
        a.mov_imm64(9, 32)?;
        a.cmp_reg64(26, 9)?;
        a.csel64(27, 26, 9, Condition::Ls)?;
        a.mov_reg64(9, 24)?;
        get(a, 10, cache)?;
        a.mov_reg64(11, 27)?;
        a.mov_reg64(12, 13)?;
        a.mov_reg64(28, 13)?;
        a.mov_reg64(13, 25)?;
        a.bl(indexed)?;
        a.mov_reg64(13, 28)?;
        branch_nonzero(a, 11, spans)?;
        a.mul_reg64(9, 27, 13)?;
        a.add_reg64(24, 24, 9)?;
        a.lsl_imm64(9, 27, 2)?;
        a.add_reg64(25, 25, 9)?;
        a.sub_reg64(26, 26, 27)?;
        a.b(chunk)?;
        a.bind(chunked)?;
    }
    // Entries from `RunRows` on name their staged rows.
    get(a, 12, RunRows)?;
    get(a, 0, List)?;
    a.lsl_imm64(9, 12, 5)?;
    a.add_reg64(0, 0, 9)?;
    get(a, 1, Enabled)?;
    a.sub_reg64(1, 1, 12)?;
    a.mul_reg64(12, 12, 13)?;
    a.add_reg64(9, 16, 12)?;
    a.add_reg64(10, 7, 12)?;
    let ordered = a.label();
    a.bind(ordered)?;
    a.store(Width::Dword, 9, 0, 8)?;
    a.store(Width::Dword, 10, 0, 16)?;
    a.add_reg64(9, 9, 13)?;
    a.add_reg64(10, 10, 13)?;
    a.add_imm64(0, 0, 32)?;
    count_down(a, 1, ordered)?;
    a.b(done)?;
    a.bind(spans)?;
    put_zero(a, RunRows)?;
    get(a, 13, RowBytes)?;
    get(a, 17, StagingEnd)?;
    // X18: 1 when the cache rows form one run (either direction) in the
    // score pass's shape ([`tensor_scores`]): its DMA reads the key rows
    // where they lie, and only the value span moves.
    if tensor {
        get(a, 9, Enabled)?;
        a.cmp_imm64(9, TENSOR_POSITIONS)?;
        a.csel64(18, 18, 31, Condition::Ls)?;
        get(a, 9, HeadWidth)?;
        a.cmp_imm64(9, TENSOR_WIDTH)?;
        a.csel64(18, 18, 31, Condition::Eq)?;
        get(a, 9, KvHeads)?;
        a.cmp_imm64(9, TENSOR_KV)?;
        a.csel64(18, 18, 31, Condition::Ls)?;
        // X19: an ascending run whose value rows the value pass reads in
        // place (256-byte aligned rows), so its value span stays.
        if values {
            passes_in_place(a, 20)?;
            a.and_reg64(19, 19, 20)?;
            a.and_reg64(19, 19, 18)?;
            a.mov_imm64(20, 255)?;
            a.and_reg64(20, 5, 20)?;
            a.cmp_imm64(20, 0)?;
            a.csel64(19, 19, 31, Condition::Eq)?;
        } else {
            a.mov_imm64(19, 0)?;
        }
    } else {
        a.mov_imm64(18, 0)?;
        a.mov_imm64(19, 0)?;
    }
    // X14/X15: key and value offsets below 256-byte alignment; X11/X6: the
    // spans' whole 256-byte lengths; X10/X8: the aligned span starts; X16:
    // the staging area from its next 256-byte boundary. The copies then move
    // 256-byte fragments: a span staged at 32-byte alignment moved 32-byte
    // fragments, 28-37 µs for 30-35 KiB against 9-14 µs
    // (`benchmarks/rngd-attention-repeat-20261003T060555`, row path).
    align(a, 16, 8)?;
    a.mov_imm64(12, 255)?;
    a.and_reg64(14, 3, 12)?;
    a.sub_reg64(10, 3, 14)?;
    a.sub_reg64(11, 4, 3)?;
    a.add_reg64(11, 11, 13)?;
    a.add_reg64(11, 11, 14)?;
    align(a, 11, 8)?;
    a.cmp_imm64(18, 0)?;
    a.csel64(11, 11, 31, Condition::Eq)?;
    a.and_reg64(15, 5, 12)?;
    a.sub_reg64(8, 5, 15)?;
    a.sub_reg64(6, 6, 5)?;
    a.add_reg64(6, 6, 13)?;
    a.add_reg64(6, 6, 15)?;
    align(a, 6, 8)?;
    a.add_reg64(7, 16, 11)?;
    a.add_reg64(12, 7, 6)?;
    a.cmp_reg64(12, 17)?;
    a.b_cond(Condition::Hi, done)?;
    // X3/X5: the distance from each cache row to its copy (0 for key rows
    // that stay).
    a.add_reg64(9, 16, 14)?;
    a.sub_reg64(3, 9, 3)?;
    a.cmp_imm64(18, 0)?;
    a.csel64(3, 3, 31, Condition::Eq)?;
    a.add_reg64(9, 7, 15)?;
    a.sub_reg64(5, 9, 5)?;
    a.cmp_imm64(19, 0)?;
    a.csel64(5, 5, 31, Condition::Eq)?;
    let (kept, values_kept) = (a.label(), a.label());
    branch_nonzero(a, 18, kept)?;
    a.mov_reg64(9, 16)?;
    crate::compiler::native_core::call_copy(a, copy)?;
    a.bind(kept)?;
    branch_nonzero(a, 19, values_kept)?;
    a.mov_reg64(9, 7)?;
    a.mov_reg64(10, 8)?;
    a.mov_reg64(11, 6)?;
    crate::compiler::native_core::call_copy(a, copy)?;
    a.bind(values_kept)?;
    get(a, 0, List)?;
    get(a, 1, Enabled)?;
    let (rename, renamed) = (a.label(), a.label());
    a.bind(rename)?;
    a.load(Width::Dword, 7, 0, 0)?;
    a.cmp_reg64(7, 2)?;
    a.b_cond(Condition::Cs, renamed)?;
    a.load(Width::Dword, 7, 0, 8)?;
    a.add_reg64(7, 7, 3)?;
    a.store(Width::Dword, 7, 0, 8)?;
    a.load(Width::Dword, 8, 0, 16)?;
    a.add_reg64(8, 8, 5)?;
    a.store(Width::Dword, 8, 0, 16)?;
    a.bind(renamed)?;
    a.add_imm64(0, 0, 32)?;
    count_down(a, 1, rename)?;
    a.bind(done)
}

/// X`out` = 1 when the token's tensor score and value passes take their
/// cache rows in place: VALUE_MIN..=TENSOR_POSITIONS enabled positions,
/// head width TENSOR_WIDTH, at most TENSOR_KV KV heads, rows of
/// TRANSPOSE_ROW bytes and every position a cache row (Prefix = Attention
/// ≥ 16). Uses X9, X10.
fn passes_in_place(a: &mut RngdAssembler, out: u8) -> Result<(), String> {
    use Local::*;
    a.mov_imm64(out, 1)?;
    get(a, 9, Enabled)?;
    a.cmp_imm64(9, VALUE_MIN)?;
    a.csel64(out, out, 31, Condition::Cs)?;
    a.cmp_imm64(9, TENSOR_POSITIONS)?;
    a.csel64(out, out, 31, Condition::Ls)?;
    for (local, value, condition) in [(HeadWidth, TENSOR_WIDTH, Condition::Eq),
        (KvHeads, TENSOR_KV, Condition::Ls), (RowBytes, TRANSPOSE_ROW as u16, Condition::Eq),
        (Attention, 16, Condition::Cs)] {
        get(a, 9, local)?;
        a.cmp_imm64(9, value)?;
        a.csel64(out, out, 31, condition)?;
    }
    get(a, 10, Prefix)?;
    a.cmp_reg64(9, 10)?;
    a.csel64(out, out, 31, Condition::Eq)
}

/// Raw query·key dot products of the token's enabled positions on the
/// tensor unit, for every KV head in one TUC batch: slice `c·g + j` of the
/// lead PE holds the group's query rows as its 16 channel rows and key
/// rows `32j..32j + 32` of KV head g as its input rows (c = ⌈n/32⌉ slices
/// per head), and its Commit rows (channels 0..8, then 8..16, FP32) land
/// in the frame's output rows, position i of head g at
/// `TensorOut + g·TensorPitch + 64·i`. The pass takes n ≤
/// [`TENSOR_POSITIONS`] positions of head width [`TENSOR_WIDTH`], at most
/// [`TENSOR_KV`] KV heads and key rows at one row stride (consecutive cache
/// slots) on 32-byte boundaries; `TensorOut` holds 0 for every other call
/// and for a device wait that expires. Uses X1..X30.
fn tensor_scores(a: &mut RngdAssembler, images: Label, overlap: Option<Label>)
    -> Result<(), String> {
    use Local::*;
    let done = a.label();
    put_zero(a, TensorOut)?;
    put_zero(a, ValueWidth)?;
    get(a, 1, Enabled)?;
    branch_zero(a, 1, done)?;
    a.cmp_imm64(1, TENSOR_POSITIONS)?;
    a.b_cond(Condition::Hi, done)?;
    get(a, 2, HeadWidth)?;
    a.cmp_imm64(2, TENSOR_WIDTH)?;
    a.b_cond(Condition::Ne, done)?;
    get(a, 2, KvHeads)?;
    a.cmp_imm64(2, TENSOR_KV)?;
    a.b_cond(Condition::Hi, done)?;
    // X4 = group bytes, X5 = head bytes, X6 = entry 0's key row, X7 = row
    // stride, X8 = query row: all on 32-byte boundaries.
    get(a, 3, List)?;
    a.load(Width::Dword, 6, 3, 8)?;
    get(a, 7, RowBytes)?;
    get(a, 8, QueryBase)?;
    get(a, 4, GroupBytes)?;
    get(a, 5, HeadBytes)?;
    a.orr_reg64(9, 6, 7)?;
    a.orr_reg64(9, 9, 8)?;
    a.orr_reg64(9, 9, 4)?;
    a.orr_reg64(9, 9, 5)?;
    a.lsl_imm64(9, 9, 59)?;
    branch_nonzero(a, 9, done)?;
    // X22: four 256-byte descriptors; X23: the output rows; X26: the
    // position-ordered key rows.
    a.mov_sp(22)?;
    a.mov_imm64(9, u64::from(TENSOR_REGION) + 255)?;
    a.add_reg64(22, 22, 9)?;
    a.align_down_256(22, 22)?;
    a.add_imm64(23, 22, 1024)?;
    a.mov_imm64(9, u64::from(TENSOR_OUT))?;
    a.add_reg64(26, 23, 9)?;
    a.store(Width::Dword, 31, 31, REVERSED)?;
    // Key rows at one ascending row stride move straight from the list's
    // rows; rows at one descending stride move straight from the last
    // entry's row, so the output rows run from the last position (REVERSED
    // 1); others in SCM first gather into position order at X26.
    let (uniform, checked, gather, gathered, descending) =
        (a.label(), a.label(), a.label(), a.label(), a.label());
    // A leading run kept in place ([`stage_cache`], `RunRows` entries) and
    // the staged rows past it: each at one ascending row stride, X2 = the
    // first staged row.
    let (plain, segment, rebased) = (a.label(), a.label(), a.label());
    get(a, 13, RunRows)?;
    branch_zero(a, 13, plain)?;
    a.sub_reg64(13, 1, 13)?;
    a.mov_reg64(9, 6)?;
    a.sub_imm64(10, 1, 1)?;
    a.mov_reg64(11, 3)?;
    a.bind(segment)?;
    branch_zero(a, 10, checked)?;
    a.add_imm64(11, 11, 32)?;
    a.add_reg64(9, 9, 7)?;
    a.load(Width::Dword, 12, 11, 8)?;
    a.cmp_reg64(10, 13)?;
    a.b_cond(Condition::Ne, rebased)?;
    a.mov_reg64(9, 12)?;
    a.mov_reg64(2, 12)?;
    a.lsl_imm64(14, 12, 59)?;
    branch_nonzero(a, 14, done)?;
    a.bind(rebased)?;
    a.cmp_reg64(12, 9)?;
    a.b_cond(Condition::Ne, done)?;
    a.sub_imm64(10, 10, 1)?;
    a.b(segment)?;
    a.bind(plain)?;
    a.mov_reg64(9, 6)?;
    a.sub_imm64(10, 1, 1)?;
    a.mov_reg64(11, 3)?;
    a.bind(uniform)?;
    branch_zero(a, 10, checked)?;
    a.add_imm64(11, 11, 32)?;
    a.add_reg64(9, 9, 7)?;
    a.load(Width::Dword, 12, 11, 8)?;
    a.cmp_reg64(12, 9)?;
    a.b_cond(Condition::Ne, descending)?;
    a.sub_imm64(10, 10, 1)?;
    a.b(uniform)?;
    a.bind(descending)?;
    a.mov_reg64(9, 6)?;
    a.sub_imm64(10, 1, 1)?;
    a.mov_reg64(11, 3)?;
    let downward = a.label();
    a.bind(downward)?;
    branch_zero(a, 10, gathered)?;
    a.add_imm64(11, 11, 32)?;
    a.sub_reg64(9, 9, 7)?;
    a.load(Width::Dword, 12, 11, 8)?;
    a.cmp_reg64(12, 9)?;
    a.b_cond(Condition::Ne, gather)?;
    a.sub_imm64(10, 10, 1)?;
    a.b(downward)?;
    a.bind(gather)?;
    // X11: list entry, X12: destination row, X13: positions left, X15:
    // 32-byte pieces per row.
    let (row, piece) = (a.label(), a.label());
    a.mov_reg64(11, 3)?;
    a.mov_reg64(12, 26)?;
    a.mov_reg64(13, 1)?;
    a.bind(row)?;
    a.load(Width::Dword, 14, 11, 8)?;
    a.mov_imm64(9, 0x1000_0000)?;
    a.cmp_reg64(14, 9)?;
    a.b_cond(Condition::Cs, done)?;
    a.lsr_imm64(15, 7, 5)?;
    a.bind(piece)?;
    load_qq_post(a, 0, 1, 14, 32)?;
    store_qq_post(a, 0, 1, 12, 32)?;
    count_down(a, 15, piece)?;
    a.add_imm64(11, 11, 32)?;
    count_down(a, 13, row)?;
    // The gathered rows leave the cache for the DMA reads.
    a.dsb_sy();
    let (lines, cleaned) = (a.label(), a.label());
    a.mov_reg64(9, 26)?;
    a.bind(lines)?;
    a.cmp_reg64(9, 12)?;
    a.b_cond(Condition::Cs, cleaned)?;
    a.dc_cvac(9)?;
    a.add_imm64(9, 9, 64)?;
    a.b(lines)?;
    a.bind(cleaned)?;
    a.dsb_sy();
    a.mov_reg64(6, 26)?;
    a.b(checked)?;
    // One descending run: X9 holds the last entry's row, the batch base.
    a.bind(gathered)?;
    a.mov_reg64(6, 9)?;
    a.mov_imm64(9, 1)?;
    a.store(Width::Dword, 9, 31, REVERSED)?;
    a.bind(checked)?;
    // X2 = the staged rows' base with a kept run, else X6.
    get(a, 9, RunRows)?;
    a.cmp_imm64(9, 0)?;
    a.csel64(2, 2, 6, Condition::Ne)?;
    // X10 = c, X12 = whole slices, X13 = rows of a partial last slice,
    // X18 = slice stride, X14 = c · slice stride, X15 = KV heads, X16 = 1,
    // X17 = 0, X19 = rows per slice, X20 = 32 · row stride.
    a.add_imm64(10, 1, (TENSOR_ROWS - 1) as u16)?;
    a.lsr_imm64(10, 10, 5)?;
    a.lsr_imm64(12, 1, 5)?;
    a.mov_imm64(13, TENSOR_ROWS - 1)?;
    a.and_reg64(13, 1, 13)?;
    a.mov_imm64(18, crate::compiler::native_matmul::PASS_SLICE_STRIDE)?;
    a.mul_reg64(14, 10, 18)?;
    get(a, 15, KvHeads)?;
    a.mov_imm64(16, 1)?;
    a.mov_imm64(17, 0)?;
    a.mov_imm64(19, TENSOR_ROWS)?;
    a.mul_reg64(20, 7, 19)?;
    a.mov_reg64(9, 22)?;
    for _ in 0..64 {
        a.emit_word(0xa881_7c1f | (9 << 5)); // stp xzr, xzr, [x9], #16
    }
    // One endpoint of descriptor DESCRIPTOR: limits [1, l1, l2, l3, 1, ..]
    // at LIMITS and byte strides [s0, s1, s2, s3] after them.
    let endpoint = |a: &mut RngdAssembler, descriptor: u32, limits: u32,
        values: [u8; 3], strides: [u8; 4]| -> Result<(), String> {
        a.store(Width::Half, 16, 22, descriptor + limits)?;
        for (axis, &register) in values.iter().enumerate() {
            a.store(Width::Half, register, 22, descriptor + limits + 2 + 2 * axis as u32)?;
        }
        for axis in 4..8 {
            a.store(Width::Half, 16, 22, descriptor + limits + 2 * axis)?;
        }
        for (axis, &register) in strides.iter().enumerate() {
            a.store(Width::Word, register, 22, descriptor + limits + 16 + 4 * axis as u32)?;
        }
        Ok(())
    };
    let window = |a: &mut RngdAssembler, register: u8, area: u32| -> Result<(), String> {
        a.mov_imm64(register, crate::compiler::native_matmul::PASS_SLICE_WINDOW + u64::from(area))
    };
    // Query rows: group g's rows into the channel rows of its c slices.
    a.store(Width::Dword, 8, 22, 0x10)?;
    window(a, 9, crate::compiler::native_matmul::PASS_CHANNELS)?;
    a.store(Width::Dword, 9, 22, 0x18)?;
    endpoint(a, 0, 0x20, [10, 15, 16], [4, 17, 4, 17])?;
    endpoint(a, 0, 0x50, [10, 15, 16], [4, 18, 14, 17])?;
    // Key rows of whole slices: [head bytes, 32 rows, slices, KV heads];
    // the kept run's X11 slices come from X6 (at X26), the X24 slices past
    // them from X2.
    get(a, 11, RunRows)?;
    a.lsr_imm64(11, 11, 5)?;
    a.sub_reg64(24, 12, 11)?;
    a.store(Width::Dword, 2, 22, 256 + 0x10)?;
    window(a, 9, crate::compiler::native_matmul::PASS_INPUT)?;
    a.mul_reg64(21, 11, 18)?;
    a.add_reg64(21, 9, 21)?;
    a.store(Width::Dword, 21, 22, 256 + 0x18)?;
    endpoint(a, 256, 0x20, [19, 24, 15], [5, 7, 20, 5])?;
    endpoint(a, 256, 0x50, [19, 24, 15], [5, 5, 18, 14])?;
    let no_run = a.label();
    branch_zero(a, 11, no_run)?;
    a.mov_reg64(21, 26)?;
    for _ in 0..16 {
        a.emit_word(0xa881_7c1f | (21 << 5)); // stp xzr, xzr, [x21], #16
    }
    a.store(Width::Dword, 6, 26, 0x10)?;
    a.store(Width::Dword, 9, 26, 0x18)?;
    endpoint_at(a, 26, 0, 0x20, [19, 11, 15], [5, 7, 20, 5])?;
    endpoint_at(a, 26, 0, 0x50, [19, 11, 15], [5, 5, 18, 14])?;
    a.bind(no_run)?;
    // Key rows of the partial last slice: [head bytes, rows, 1, KV heads].
    a.mul_reg64(21, 24, 20)?;
    a.add_reg64(21, 2, 21)?;
    a.store(Width::Dword, 21, 22, 512 + 0x10)?;
    a.mul_reg64(21, 12, 18)?;
    a.add_reg64(21, 9, 21)?;
    a.store(Width::Dword, 21, 22, 512 + 0x18)?;
    endpoint(a, 512, 0x20, [13, 16, 15], [5, 7, 17, 5])?;
    endpoint(a, 512, 0x50, [13, 16, 15], [5, 5, 17, 14])?;
    // Commit rows of the pass slices into the output rows, KV head g at
    // g · pitch (X21 = 64 · 32 rows, X24 = pitch = c · X21).
    window(a, 9, crate::compiler::native_matmul::PASS_COMMIT)?;
    a.store(Width::Dword, 9, 22, 768 + 0x10)?;
    a.store(Width::Dword, 23, 22, 768 + 0x18)?;
    a.mov_imm64(21, TENSOR_ROWS * 64)?;
    a.mul_reg64(24, 10, 21)?;
    endpoint(a, 768, 0x20, [10, 15, 16], [21, 18, 14, 17])?;
    endpoint(a, 768, 0x50, [10, 15, 16], [21, 21, 24, 17])?;
    put(a, 24, TensorPitch)?;
    // Descriptors leave the cache; the output rows' lines drop before the
    // gather writes them. X27 = the output rows' end.
    a.dsb_sy();
    for line in (0..1024_u16).step_by(64) {
        a.add_imm64(9, 22, line)?;
        a.dc_cvac(9)?;
    }
    let run_clean = a.label();
    branch_zero(a, 11, run_clean)?;
    for line in (0..256_u16).step_by(64) {
        a.add_imm64(9, 26, line)?;
        a.dc_cvac(9)?;
    }
    a.bind(run_clean)?;
    a.mov_imm64(28, u64::from(TENSOR_TAG + 4) << 40)?;
    a.orr_reg64(28, 26, 28)?;
    a.mul_reg64(27, 24, 15)?;
    a.add_reg64(27, 23, 27)?;
    let (lines, cleaned) = (a.label(), a.label());
    a.mov_reg64(9, 23)?;
    a.bind(lines)?;
    a.cmp_reg64(9, 27)?;
    a.b_cond(Condition::Cs, cleaned)?;
    a.dc_civac(9)?;
    a.add_imm64(9, 9, 64)?;
    a.b(lines)?;
    a.bind(cleaned)?;
    a.dsb_sy();
    // DMA operands: descriptor | tag << 40 in X17..X20, on tags of their
    // own, so each WAIT ends on this batch's transfer.
    for (register, offset, tag) in [(17_u8, 0_u16, TENSOR_TAG), (18, 256, TENSOR_TAG + 1),
        (19, 512, TENSOR_TAG + 2), (20, 768, TENSOR_TAG + 3)] {
        a.add_imm64(register, 22, offset)?;
        a.mov_imm64(26, u64::from(tag) << 40)?;
        a.orr_reg64(register, register, 26)?;
    }
    // X3: 1 when a kept run's slices exist, X21: 1 when whole slices
    // past them do, X25: 1 when a partial one does.
    a.cmp_imm64(11, 0)?;
    a.mov_imm64(3, 1)?;
    a.csel64(3, 3, 31, Condition::Ne)?;
    a.sub_reg64(21, 12, 11)?;
    a.cmp_imm64(21, 0)?;
    a.mov_imm64(21, 1)?;
    a.csel64(21, 21, 31, Condition::Ne)?;
    a.cmp_imm64(13, 0)?;
    a.mov_imm64(25, 1)?;
    a.csel64(25, 25, 31, Condition::Ne)?;
    // Absent transfers take the empty slot; their WAITs pass at once.
    a.mov_imm64(26, 0xffff_ffff)?;
    for (flag, register) in [(3_u8, 28_u8), (21, 18), (25, 19)] {
        a.cmp_imm64(flag, 0)?;
        a.csel64(register, register, 26, Condition::Ne)?;
    }
    // LOADSFR operands: X4 page table, X5..X8 TRF image, X9 DPE Main.
    a.adr(24, images)?;
    a.add_imm64(26, 24, TENSOR_PAGES as u16)?;
    a.mov_imm64(4, 0xff_0200_1000_0000)?;
    a.orr_reg64(4, 26, 4)?;
    for index in 0..4_u8 {
        a.add_imm64(5 + index, 24, TENSOR_TRF as u16 + u16::from(index) * 64)?;
        a.mov_imm64(26, 0xff_0100_0800_0000 + u64::from(index) * 0x40_0000_0000)?;
        a.orr_reg64(5 + index, 5 + index, 26)?;
    }
    a.mov_imm64(26, 0xff_1000_a500_0000)?;
    a.orr_reg64(9, 24, 26)?;
    let imm = TucOperand::Immediate;
    let empty = [imm(0); 4];
    let none = imm(0xffff_ffff);
    let op4 = TucCommand::registers(4, [0; 4], false)?;
    let dma = TucCommand::dma_w([0, 1, 2, 3])?;
    let mut batch = vec![
        (TucCommand::imm_to_sfr(0, 1)?, [imm(0x0000_0001_00ff_0030), imm(0), imm(0), imm(0)]),
        (op4, [TucOperand::Register(4), imm(0), imm(0), imm(0)]),
        (TucCommand::imm_to_sfr(0, 128)?, [imm(0x0000_0001_00ff_0200), imm(0), imm(0), imm(0)]),
    ];
    for register in [17_u8, 28, 18, 19] {
        batch.push((dma, [TucOperand::Register(register), none, none, none]));
    }
    for register in 5..=8 {
        batch.push((op4, [TucOperand::Register(register), imm(0), imm(0), imm(0)]));
    }
    batch.extend([
        (TucCommand::wait(false, 1, TENSOR_TAG), empty),
        (TucCommand::execute(true, 0, 0x141), empty),
        (TucCommand::wait(true, 0, 0), empty),
        (op4, [TucOperand::Register(9), imm(0), imm(0), imm(0)]),
    ]);
    for tag in [TENSOR_TAG + 4, TENSOR_TAG + 1, TENSOR_TAG + 2] {
        batch.push((TucCommand::wait(false, 1, tag), empty));
    }
    batch.extend([
        (TucCommand::execute(false, 0, 0x27), empty),
        (TucCommand::wait(false, 0, 0), empty),
        (dma, [TucOperand::Register(20), none, none, none]),
        (TucCommand::wait(false, 1, TENSOR_TAG + 3), empty),
    ]);
    let (expired, submitted) = (a.label(), a.label());
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(expired))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_timeout(&batch, 11, [12, 13, 14, 15], Some(expired))?;
    // While the batch runs, `overlap` (entered by `bl`) prepares the value
    // pass; the queue tail and the output span wait in the frame.
    if let Some(routine) = overlap {
        put(a, 11, TucTail)?;
        put(a, 23, KeptOut)?;
        put(a, 27, KeptEnd)?;
        a.bl(routine)?;
        get(a, 11, TucTail)?;
        get(a, 23, KeptOut)?;
        get(a, 27, KeptEnd)?;
    }
    a.drain_tuc_queue_with_timeout(11, 12, 13, 14, Some(expired))?;
    a.bind(submitted)?;
    // The core reads the output rows after the gather wrote them.
    let (drops, dropped) = (a.label(), a.label());
    a.mov_reg64(9, 23)?;
    a.bind(drops)?;
    a.cmp_reg64(9, 27)?;
    a.b_cond(Condition::Cs, dropped)?;
    a.dc_ivac(9)?;
    a.add_imm64(9, 9, 64)?;
    a.b(drops)?;
    a.bind(dropped)?;
    a.dsb_sy();
    a.load(Width::Dword, 9, 31, REVERSED)?;
    a.orr_reg64(23, 23, 9)?;
    put(a, 23, TensorOut)?;
    a.b(done)?;
    a.bind(expired)?;
    put_zero(a, TensorOut)?;
    a.bind(done)
}

/// `st1 {vT.16b}, [xN], xM`: one 16-byte store, then xN advances by xM.
fn st1_post(a: &mut RngdAssembler, t: u8, n: u8, m: u8) { a.emit_word(three(0x4c80_7000, t, n, m)) }

/// Transpose the 8×8 block of 16-bit elements in v0..v7 (row r in vr):
/// column c lands in vc. Uses v16..v31.
fn transpose8(a: &mut RngdAssembler) {
    for pair in 0..4_u8 {
        let (x, y) = (2 * pair, 2 * pair + 1);
        a.emit_word(three(0x4e40_2800, 16 + x, x, y)); // trn1 .8h
        a.emit_word(three(0x4e40_6800, 16 + y, x, y)); // trn2 .8h
    }
    for (t0, t2, u0, u2) in [(16_u8, 18, 24, 26), (17, 19, 25, 27), (20, 22, 28, 30), (21, 23, 29, 31)] {
        a.emit_word(three(0x4e80_2800, u0, t0, t2)); // trn1 .4s
        a.emit_word(three(0x4e80_6800, u2, t0, t2)); // trn2 .4s
    }
    for (u, v, low, high) in [(24_u8, 28, 0_u8, 4), (25, 29, 1, 5), (26, 30, 2, 6), (27, 31, 3, 7)] {
        a.emit_word(three(0x4ec0_2800, low, u, v)); // trn1 .2d
        a.emit_word(three(0x4ec0_6800, high, u, v)); // trn2 .2d
    }
}

/// +0 over the BF16 columns X`first`..K' of X`rows` rows from X`base`,
/// X`pitch` = 2K' bytes apart, in 16-byte stores (X`first` and K' whole
/// multiples of 8). Counts X`rows` down; uses X15, X16, X24, X25 and v31.
fn pad_columns(a: &mut RngdAssembler, base: u8, pitch: u8, first: u8, rows: u8)
    -> Result<(), String> {
    let (row, store, done) = (a.label(), a.label(), a.label());
    a.lsl_imm64(25, first, 1)?;
    a.sub_reg64(25, pitch, 25)?;
    a.lsr_imm64(25, 25, 4)?;
    branch_zero(a, 25, done)?;
    zero(a, 31);
    a.add_reg64(24, base, first)?;
    a.add_reg64(24, 24, first)?;
    a.bind(row)?;
    branch_zero(a, rows, done)?;
    a.mov_reg64(16, 24)?;
    a.mov_reg64(15, 25)?;
    a.bind(store)?;
    store_q_post(a, 31, 16, 16);
    count_down(a, 15, store)?;
    a.add_reg64(24, 24, pitch)?;
    a.sub_imm64(rows, rows, 1)?;
    a.b(row)?;
    a.bind(done)
}

/// The group's BF16 scores as its rows for the vector unit's probabilities
/// ([`tensor_values`]): lane h of enabled position i (BF16-exact FP32 lanes
/// in the score area) goes to column i of row `PassBase + (g·VALUE_ROWS +
/// h)·2K'`, and the BF16 floor fills columns n..K', where the exponential
/// is +0. Uses X9..X16, X24, X25 and V0..V31.
fn score_rows(a: &mut RngdAssembler) -> Result<(), String> {
    use Local::*;
    get(a, 9, PassBase)?;
    get(a, 10, PassMode)?;
    a.lsl_imm64(10, 10, 1)?;
    get(a, 11, KvIndex)?;
    a.mov_imm64(12, u64::from(VALUE_ROWS))?;
    a.mul_reg64(11, 11, 12)?;
    a.mul_reg64(11, 11, 10)?;
    a.add_reg64(9, 9, 11)?;
    get(a, 12, Scores)?;
    get(a, 13, Enabled)?;
    a.mov_imm64(14, 0)?;
    a.mov_imm64(15, BF16_FLOOR >> 16)?;
    a.emit_word(0x4e02_0c00 | (15 << 5) | 8); // dup v8.8h, w15
    let (block, blocks_done) = (a.label(), a.label());
    a.bind(block)?;
    a.cmp_reg64(14, 13)?;
    a.b_cond(Condition::Cs, blocks_done)?;
    for j in 0..8_u8 {
        load_qq(a, 16, 17, 12, 32 * i32::from(j))?;
        a.emit_word(three(0x4e40_5800, j, 16, 17)); // uzp2 vj.8h
    }
    a.sub_reg64(15, 13, 14)?;
    for j in 1..8_u8 {
        let kept = a.label();
        a.cmp_imm64(15, u16::from(j))?;
        a.b_cond(Condition::Hi, kept)?;
        orr16(a, j, 8, 8);
        a.bind(kept)?;
    }
    transpose8(a);
    a.add_reg64(16, 9, 14)?;
    a.add_reg64(16, 16, 14)?;
    for head in 0..8_u8 { st1_post(a, head, 16, 10); }
    a.add_imm64(12, 12, 256)?;
    a.add_imm64(14, 14, 8)?;
    a.b(block)?;
    a.bind(blocks_done)?;
    a.mov_imm64(13, u64::from(VALUE_ROWS))?;
    fill_columns(a, 9, 10, 14, 13, BF16_FLOOR >> 16)
}

/// [`pad_columns`] with the BF16 bits `bits` in place of +0. Uses X15,
/// X16, X24, X25 and v31.
fn fill_columns(a: &mut RngdAssembler, base: u8, pitch: u8, first: u8, rows: u8, bits: u64)
    -> Result<(), String> {
    let (row, store, done) = (a.label(), a.label(), a.label());
    a.lsl_imm64(25, first, 1)?;
    a.sub_reg64(25, pitch, 25)?;
    a.lsr_imm64(25, 25, 4)?;
    branch_zero(a, 25, done)?;
    a.mov_imm64(15, bits)?;
    a.emit_word(0x4e02_0c00 | (15 << 5) | 31); // dup v31.8h, w15
    a.add_reg64(24, base, first)?;
    a.add_reg64(24, 24, first)?;
    a.bind(row)?;
    branch_zero(a, rows, done)?;
    a.mov_reg64(16, 24)?;
    a.mov_reg64(15, 25)?;
    a.bind(store)?;
    store_q_post(a, 31, 16, 16);
    count_down(a, 15, store)?;
    a.add_reg64(24, 24, pitch)?;
    a.sub_imm64(rows, rows, 1)?;
    a.b(row)?;
    a.bind(done)
}

/// One cache-line operation (`DC CVAC`, `DC CIVAC` or `DC IVAC` by `op`)
/// over [X`start`, X`end`) in 64-byte steps. Uses X9.
fn lines(a: &mut RngdAssembler, start: u8, end: u8, op: fn(&mut RngdAssembler, u8)
    -> Result<(), String>) -> Result<(), String> {
    let (line, done) = (a.label(), a.label());
    a.mov_reg64(9, start)?;
    a.bind(line)?;
    a.cmp_reg64(9, end)?;
    a.b_cond(Condition::Cs, done)?;
    op(a, 9)?;
    a.add_imm64(9, 9, 64)?;
    a.b(line)?;
    a.bind(done)
}

/// The head group's probabilities as its [`tensor_values`] input rows: lane
/// h of enabled position i (BF16-rounded FP32 lanes in the score area)
/// goes to column i of row `PassBase + (g·VALUE_ROWS + h)·2K'`, and +0
/// fills columns n..K'. Uses X9..X16, X24, X25 and V0..V31.
fn probability_rows(a: &mut RngdAssembler) -> Result<(), String> {
    use Local::*;
    get(a, 9, PassBase)?;
    get(a, 10, PassMode)?;
    a.lsl_imm64(10, 10, 1)?;
    get(a, 11, KvIndex)?;
    a.mov_imm64(12, u64::from(VALUE_ROWS))?;
    a.mul_reg64(11, 11, 12)?;
    a.mul_reg64(11, 11, 10)?;
    a.add_reg64(9, 9, 11)?;
    get(a, 12, Scores)?;
    get(a, 13, Enabled)?;
    a.mov_imm64(14, 0)?;
    let (block, blocks_done) = (a.label(), a.label());
    a.bind(block)?;
    a.cmp_reg64(14, 13)?;
    a.b_cond(Condition::Cs, blocks_done)?;
    // Position j of the block: the BF16 halves of its eight lanes in vj;
    // positions past the enabled count take +0.
    for j in 0..8_u8 {
        load_qq(a, 16, 17, 12, 32 * i32::from(j))?;
        a.emit_word(three(0x4e40_5800, j, 16, 17)); // uzp2 vj.8h
    }
    a.sub_reg64(15, 13, 14)?;
    for j in 1..8_u8 {
        let kept = a.label();
        a.cmp_imm64(15, u16::from(j))?;
        a.b_cond(Condition::Hi, kept)?;
        zero(a, j);
        a.bind(kept)?;
    }
    transpose8(a);
    a.add_reg64(16, 9, 14)?;
    a.add_reg64(16, 16, 14)?;
    for head in 0..8_u8 { st1_post(a, head, 16, 10); }
    a.add_imm64(12, 12, 256)?;
    a.add_imm64(14, 14, 8)?;
    a.b(block)?;
    a.bind(blocks_done)?;
    a.mov_imm64(13, u64::from(VALUE_ROWS))?;
    pad_columns(a, 9, 10, 14, 13)
}

/// Main image of the vector unit's transposition of K' rows of
/// `TRANSPOSE_ROW` bytes at `TRANSPOSE_IN`: the transpose engine turns each
/// block of four rows by 16 BF16 columns into 16 entries of four (8-byte
/// commits), and entry (column c, row group g) lands at
/// `TRANSPOSE_OUT + c·2K' + 8g`, the row-major `Vᵀ` of [`values_transpose`]
/// (fields of `native_stream`'s RMSNorm transposition).
fn transpose_main(width: u64) -> Result<crate::compiler::isa::MainSfrImage, String> {
    let small = |value: u64| u16::try_from(value).map_err(|_| "transpose field exceeds u16");
    let blocks = small(TRANSPOSE_ROW / 32)?;
    let groups = small(width / 4)?;
    let mut main = crate::compiler::isa::MainSfrImage::zeroed();
    for offset in 0x10..0x18 { main.set_u8(offset, 0xff)?; }
    for offset in 0x140..0x160 { main.set_u8(offset, 0xff)?; }
    for axis in 0..8 {
        main.set_u16(0x20 + 2 * axis, 1)?;
        main.set_u16(0x110 + 2 * axis, 1)?;
        main.set_u16(0x3c0 + 2 * axis, 1)?;
    }
    main.set_u8(0x59, 8)?;
    main.set_u8(0x5c, 1)?;
    main.set_u32(0x0c, 0x80)?;
    main.set_u32(0x18, TRANSPOSE_IN)?;
    main.set_u8(0x1c, 16)?;
    // [16-byte access, 2 per block row, 4 rows, column blocks, row groups].
    for (axis, limit) in [(1, 2), (2, 4), (3, blocks), (4, groups)] {
        main.set_u16(0x20 + 2 * axis, limit)?;
    }
    for (axis, stride) in [(0, 16), (1, 16), (2, TRANSPOSE_ROW as i32), (3, 32),
        (4, 4 * TRANSPOSE_ROW as i32)] {
        main.set_i32(0x30 + 4 * axis, stride)?;
    }
    main.set_u32(0x50, u32::try_from(width * TRANSPOSE_ROW / 16).map_err(|e| e.to_string())?)?;
    main.set_u16(0x54, 2)?;
    main.set_u8(0x80, 12)?;
    for (offset, value) in [(0xf8, 0x10), (0xf9, 0x04), (0xfa, 0x10), (0xfb, 0x02)] {
        main.set_u8(offset, value)?;
    }
    main.set_u32(0x108, TRANSPOSE_OUT)?;
    main.set_u8(0x10c, 8)?;
    main.set_u8(0x10d, 8)?;
    main.set_u16(0x110, 16)?;
    main.set_u16(0x112, blocks)?;
    main.set_u16(0x114, groups)?;
    let pitch = i32::try_from(2 * width).map_err(|e| e.to_string())?;
    for (axis, stride) in [(0, pitch), (1, 16 * pitch), (2, 8)] {
        main.set_i32(0x120 + 4 * axis, stride)?;
    }
    main.set_u16(0x160, 0x1005)?;
    main.set_u8(0x164, 0xff)?;
    main.set_u32(0x1c8, 0x0005_0000)?;
    main.set_u32(0x250, 0x0060_0000)?;
    main.set_u32(0x2d0, 0x0005_0000)?;
    main.set_u32(0x338, 0x0020_0060)?;
    main.set_u32(0x360, 0xf000_0102)?;
    main.set_u32(0x3d8, 0xf000_0121)?;
    main.set_u32(0x3e0, 0x3f80_0000)?;
    main.set_u8(0x3f2, 1)?;
    main.set_u8(0x3f3, 1)?;
    main.set_u32(0x3f8, 0x4000)?;
    Ok(main)
}

/// The value rows of [`tensor_values`], made ready while the score pass's
/// batch runs. A call whose positions are all cache rows (Prefix =
/// Attention, so the current-row windows stay empty), with at least 16
/// positions and VALUE_MIN..=128 enabled ones, takes the pass: `PassBase`
/// and K' (`ValueWidth`, the first of [`VALUE_WIDTHS`] that holds the
/// enabled count n) are set, and the +0 value row is written. Enabled value
/// rows of `TRANSPOSE_ROW` bytes at one ascending row stride from a 256-byte
/// boundary leave their first row in `ValueSpan`: the pass's batch moves them
/// into the transposing slice and the vector unit transposes them. Other
/// 16-byte aligned SCM rows transpose on the core into the KV windows as
/// `Vᵀ[g][c][i]` (BF16, value column c of enabled position i, +0 from n to
/// K') with `ValueSpan` 0. Every other call leaves `ValueWidth` at 0.
/// Entered by `bl`; uses X0..X29 and V0..V31.
fn values_transpose(a: &mut RngdAssembler) -> Result<(), String> {
    use Local::*;
    let (done, core) = (a.label(), a.label());
    get(a, 1, Prefix)?;
    get(a, 2, Attention)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Ne, done)?;
    a.cmp_imm64(2, 16)?;
    a.b_cond(Condition::Cc, done)?;
    get(a, 3, Enabled)?;
    a.cmp_imm64(3, VALUE_MIN)?;
    a.b_cond(Condition::Cc, done)?;
    a.cmp_imm64(3, VALUE_WIDTHS[1] as u16)?;
    a.b_cond(Condition::Hi, done)?;
    // X19 = K', X10 = 2K' bytes per transposed row, X18 = the KV windows,
    // X17 = the +0 value row past PassBase.
    a.mov_imm64(19, VALUE_WIDTHS[0])?;
    a.mov_imm64(8, VALUE_WIDTHS[1])?;
    a.cmp_imm64(3, VALUE_WIDTHS[0] as u16)?;
    a.csel64(19, 19, 8, Condition::Ls)?;
    a.lsl_imm64(10, 19, 1)?;
    get(a, 18, KeyWindow)?;
    a.mov_sp(17)?;
    a.mov_imm64(8, u64::from(STAGE) + 255)?;
    a.add_reg64(17, 17, 8)?;
    a.align_down_256(17, 17)?;
    put(a, 17, PassBase)?;
    a.mov_imm64(8, u64::from(VALUE_ZERO))?;
    a.add_reg64(17, 17, 8)?;
    a.mov_reg64(9, 17)?;
    for _ in 0..16 {
        a.emit_word(0xa881_7c1f | (9 << 5)); // stp xzr, xzr, [x9], #16
    }
    // One ascending run of TRANSPOSE_ROW-byte rows from a 256-byte boundary;
    // with a kept run (`RunRows` entries in place), the staged rows past it
    // form a second one (X20 = the entries left at it).
    let (uniform, rebased) = (a.label(), a.label());
    get(a, 9, RowBytes)?;
    a.cmp_imm64(9, TRANSPOSE_ROW as u16)?;
    a.b_cond(Condition::Ne, core)?;
    get(a, 4, List)?;
    a.load(Width::Dword, 6, 4, 16)?;
    a.mov_imm64(7, 255)?;
    a.and_reg64(7, 6, 7)?;
    branch_nonzero(a, 7, core)?;
    a.mov_reg64(5, 3)?;
    a.mov_reg64(8, 6)?;
    get(a, 20, RunRows)?;
    a.sub_reg64(20, 3, 20)?;
    a.bind(uniform)?;
    a.load(Width::Dword, 9, 4, 16)?;
    a.cmp_reg64(5, 20)?;
    a.b_cond(Condition::Ne, rebased)?;
    a.mov_reg64(8, 9)?;
    a.mov_imm64(12, 255)?;
    a.and_reg64(12, 9, 12)?;
    branch_nonzero(a, 12, core)?;
    a.bind(rebased)?;
    a.cmp_reg64(9, 8)?;
    a.b_cond(Condition::Ne, core)?;
    a.add_imm64(8, 8, TRANSPOSE_ROW as u16)?;
    a.add_imm64(4, 4, 32)?;
    count_down(a, 5, uniform)?;
    put(a, 6, ValueSpan)?;
    // The +0 row feeds the zero fill of the transposing slice's rows past n.
    a.dsb_sy();
    a.add_imm64(12, 17, 256)?;
    lines(a, 17, 12, RngdAssembler::dc_cvac)?;
    a.dsb_sy();
    put(a, 19, ValueWidth)?;
    phase_stop(a, 19)?;
    a.b(done)?;
    a.bind(core)?;
    put_zero(a, ValueSpan)?;
    // Every enabled value row: 16-byte aligned, below the slice windows.
    let check = a.label();
    get(a, 4, List)?;
    a.mov_reg64(5, 3)?;
    a.mov_imm64(6, 0)?;
    a.mov_imm64(7, 0)?;
    a.bind(check)?;
    a.load(Width::Dword, 8, 4, 16)?;
    a.orr_reg64(6, 6, 8)?;
    a.cmp_reg64(8, 7)?;
    a.csel64(7, 8, 7, Condition::Hi)?;
    a.add_imm64(4, 4, 32)?;
    count_down(a, 5, check)?;
    a.mov_imm64(8, 15)?;
    a.and_reg64(6, 6, 8)?;
    branch_nonzero(a, 6, done)?;
    a.mov_imm64(8, 0x1000_0000)?;
    a.cmp_reg64(7, 8)?;
    a.b_cond(Condition::Cs, done)?;
    // Blocks of eight positions: X1..X8 the block's value rows (the +0 row
    // past n); per column block g·8 + cb (source offset 16 each), eight
    // rows transpose into eight columns of eight transposed rows.
    get(a, 15, List)?;
    a.mov_imm64(14, 0)?;
    get(a, 16, Enabled)?;
    get(a, 21, KvHeads)?;
    a.lsl_imm64(21, 21, 3)?;
    for j in 0..8_u32 {
        a.load(Width::Dword, 0, 15, 32 * j + 16)?;
        for line in 0..4_u32 {
            a.emit_word(0xf980_0000 | ((line * 8) << 10)); // prfm pldl1keep, [x0, #64·line]
        }
    }
    let (block, blocks_done, columns) = (a.label(), a.label(), a.label());
    a.bind(block)?;
    a.cmp_reg64(14, 16)?;
    a.b_cond(Condition::Cs, blocks_done)?;
    a.sub_reg64(20, 16, 14)?;
    for j in 0..8_u8 {
        a.load(Width::Dword, 22, 15, 32 * u32::from(j) + 16)?;
        a.cmp_imm64(20, u16::from(j))?;
        a.csel64(1 + j, 22, 17, Condition::Hi)?;
    }
    // The next block's value rows start their line fills while this block
    // transposes (list entries past n prefetch rows that stay unread).
    for j in 0..8_u32 {
        a.load(Width::Dword, 0, 15, 256 + 32 * j + 16)?;
        for line in 0..4_u32 {
            a.emit_word(0xf980_0000 | ((line * 8) << 10)); // prfm pldl1keep, [x0, #64·line]
        }
    }
    a.add_reg64(9, 18, 14)?;
    a.add_reg64(9, 9, 14)?;
    a.mov_imm64(12, 0)?;
    a.mov_reg64(13, 21)?;
    a.bind(columns)?;
    for j in 0..8_u8 { load_q_index(a, j, 1 + j, 12); }
    transpose8(a);
    for column in 0..8_u8 { st1_post(a, column, 9, 10); }
    a.add_imm64(12, 12, 16)?;
    count_down(a, 13, columns)?;
    a.add_imm64(15, 15, 256)?;
    a.add_imm64(14, 14, 8)?;
    a.b(block)?;
    a.bind(blocks_done)?;
    // +0 past n, then the rows leave the cache for the pass's DMA.
    a.lsl_imm64(23, 21, 3)?;
    pad_columns(a, 18, 10, 14, 23)?;
    a.dsb_sy();
    a.lsl_imm64(23, 21, 3)?;
    a.mul_reg64(23, 23, 10)?;
    a.add_reg64(23, 18, 23)?;
    lines(a, 18, 23, RngdAssembler::dc_cvac)?;
    a.dsb_sy();
    put(a, 19, ValueWidth)?;
    phase_stop(a, 19)?;
    a.bind(done)?;
    a.ret(30)
}

/// One endpoint of the descriptor at X22 + `descriptor`: limits [X16, l1,
/// l2, l3, X16, ..] at `limits` and byte strides [s0, s1, s2, s3] after
/// them (X16 holds 1).
fn endpoint(a: &mut RngdAssembler, descriptor: u32, limits: u32, values: [u8; 3], strides: [u8; 4])
    -> Result<(), String> {
    endpoint_at(a, 22, descriptor, limits, values, strides)
}

/// [`endpoint`] of the descriptor at X`base` + `descriptor`.
fn endpoint_at(a: &mut RngdAssembler, base: u8, descriptor: u32, limits: u32, values: [u8; 3],
    strides: [u8; 4]) -> Result<(), String> {
    a.store(Width::Half, 16, base, descriptor + limits)?;
    for (axis, &register) in values.iter().enumerate() {
        a.store(Width::Half, register, base, descriptor + limits + 2 + 2 * axis as u32)?;
    }
    for axis in 4..8 {
        a.store(Width::Half, 16, base, descriptor + limits + 2 * axis)?;
    }
    for (axis, &register) in strides.iter().enumerate() {
        a.store(Width::Word, register, base, descriptor + limits + 16 + 4 * axis as u32)?;
    }
    Ok(())
}

/// The value rows of the token's tensor value pass ([`tensor_values`]) and
/// their vector-unit transposition in one TUC batch, posted once the score
/// pass retires (PassMode = K', `ValueSpan` naming the rows) so it runs
/// while the core forms the heads' score rows; bit 0 of `ValueSpan` marks
/// the posted batch, and the value batch's queue start waits for it. A
/// queue that stays busy clears `PassMode` (the heads take the core).
/// Uses X0..X29.
fn value_prelude(a: &mut RngdAssembler, images: Label) -> Result<(), String> {
    use Local::*;
    let (done, expired) = (a.label(), a.label());
    get(a, 9, PassMode)?;
    branch_zero(a, 9, done)?;
    get(a, 9, ValueSpan)?;
    branch_zero(a, 9, done)?;
    get(a, 1, PassMode)?;
    a.mov_imm64(16, 1)?;
    a.mov_imm64(17, 0)?;
    // The value rows into the transposing slice (n rows of TRANSPOSE_ROW
    // bytes) and the +0 row into its rows n..K' (source stride 0), at
    // PassBase + VALUE_DESCRIPTORS: X24 the descriptors, X25 n, X26 the row
    // bytes, X27 K' − n, X28/X29 the endpoints. A kept run (X0 = RunRows
    // entries in place) moves its X2 rows from ValueSpan and the third
    // descriptor moves the staged rows past it.
    get(a, 24, PassBase)?;
    a.mov_imm64(28, u64::from(VALUE_DESCRIPTORS))?;
    a.add_reg64(24, 24, 28)?;
    a.mov_reg64(9, 24)?;
    for _ in 0..48 {
        a.emit_word(0xa881_7c1f | (9 << 5)); // stp xzr, xzr, [x9], #16
    }
    get(a, 25, Enabled)?;
    a.mov_imm64(26, TRANSPOSE_ROW)?;
    a.sub_reg64(27, 1, 25)?;
    get(a, 0, RunRows)?;
    a.cmp_imm64(0, 0)?;
    a.csel64(2, 0, 25, Condition::Ne)?;
    get(a, 28, ValueSpan)?;
    a.store(Width::Dword, 28, 24, 0x10)?;
    a.mov_imm64(29, crate::compiler::native_matmul::PASS_SLICE_WINDOW
        + TRANSPOSE_SLICE * crate::compiler::native_matmul::PASS_SLICE_STRIDE + u64::from(TRANSPOSE_IN))?;
    a.store(Width::Dword, 29, 24, 0x18)?;
    endpoint_at(a, 24, 0, 0x20, [2, 16, 16], [26, 26, 17, 17])?;
    endpoint_at(a, 24, 0, 0x50, [2, 16, 16], [26, 26, 17, 17])?;
    get(a, 9, List)?;
    a.lsl_imm64(11, 0, 5)?;
    a.add_reg64(11, 9, 11)?;
    a.load(Width::Dword, 11, 11, 16)?;
    a.store(Width::Dword, 11, 24, 512 + 0x10)?;
    a.mul_reg64(9, 0, 26)?;
    a.add_reg64(9, 29, 9)?;
    a.store(Width::Dword, 9, 24, 512 + 0x18)?;
    a.sub_reg64(12, 25, 0)?;
    endpoint_at(a, 24, 512, 0x20, [12, 16, 16], [26, 26, 17, 17])?;
    endpoint_at(a, 24, 512, 0x50, [12, 16, 16], [26, 26, 17, 17])?;
    get(a, 28, PassBase)?;
    a.mov_imm64(9, u64::from(VALUE_ZERO))?;
    a.add_reg64(28, 28, 9)?;
    a.store(Width::Dword, 28, 24, 256 + 0x10)?;
    a.mul_reg64(9, 25, 26)?;
    a.add_reg64(29, 29, 9)?;
    a.store(Width::Dword, 29, 24, 256 + 0x18)?;
    endpoint_at(a, 24, 256, 0x20, [27, 16, 16], [26, 17, 17, 17])?;
    endpoint_at(a, 24, 256, 0x50, [27, 16, 16], [26, 26, 17, 17])?;
    a.dsb_sy();
    a.add_imm64(25, 24, 768)?;
    lines(a, 24, 25, RngdAssembler::dc_cvac)?;
    get(a, 20, PassBase)?;
    a.mov_imm64(26, u64::from(VALUE_DESCRIPTORS))?;
    a.add_reg64(20, 20, 26)?;
    a.add_imm64(21, 20, 256)?;
    for (register, tag) in [(20_u8, TENSOR_TAG + 3), (21, TENSOR_TAG + 4)] {
        a.mov_imm64(26, u64::from(tag) << 40)?;
        a.orr_reg64(register, register, 26)?;
    }
    get(a, 25, Enabled)?;
    a.sub_reg64(25, 1, 25)?;
    // X29: the staged rows' move past a kept run. Absent moves (no kept
    // run, no +0 rows past n) take the empty slot; their WAITs pass at once.
    get(a, 29, PassBase)?;
    a.mov_imm64(11, u64::from(VALUE_DESCRIPTORS + 512))?;
    a.add_reg64(29, 29, 11)?;
    a.mov_imm64(11, u64::from(TENSOR_TAG + 6) << 40)?;
    a.orr_reg64(29, 29, 11)?;
    a.mov_imm64(11, 0xffff_ffff)?;
    a.cmp_imm64(25, 0)?;
    a.csel64(21, 21, 11, Condition::Ne)?;
    get(a, 12, RunRows)?;
    a.cmp_imm64(12, 0)?;
    a.csel64(29, 29, 11, Condition::Ne)?;
    a.mov_imm64(26, 0xff_1000_a500_0000)?;
    // X10: the width's transposition Main; X24 = ValueSpan, X25 = K' − n.
    a.adr(10, images)?;
    a.mov_imm64(25, u64::from(TRANSPOSE_IMAGES))?;
    a.add_reg64(10, 10, 25)?;
    a.mov_imm64(25, u64::from(TRANSPOSE_STEP))?;
    a.cmp_imm64(1, VALUE_WIDTHS[0] as u16)?;
    a.csel64(25, 25, 31, Condition::Hi)?;
    a.add_reg64(10, 10, 25)?;
    a.orr_reg64(10, 10, 26)?;
    a.adr(24, images)?;
    a.add_imm64(24, 24, TENSOR_PAGES as u16)?;
    a.mov_imm64(26, 0xff_0200_1000_0000)?;
    a.orr_reg64(4, 24, 26)?;
    // X19: the transposed rows into the channel rows, [F, 2 halves,
    // VALUE_SLICES, KV] (F = 8 rows of 2K' bytes), at PassBase +
    // VALUE_DESCRIPTORS + 768; X5..X8 the width's TRF image, which then
    // loads them (context 1) ahead of the value batch.
    get(a, 22, PassBase)?;
    a.mov_imm64(9, u64::from(VALUE_DESCRIPTORS + 768))?;
    a.add_reg64(22, 22, 9)?;
    a.mov_reg64(9, 22)?;
    for _ in 0..16 {
        a.emit_word(0xa881_7c1f | (9 << 5)); // stp xzr, xzr, [x9], #16
    }
    a.lsl_imm64(3, 1, 4)?;
    a.lsl_imm64(5, 3, 1)?;
    a.lsl_imm64(6, 3, 3)?;
    get(a, 15, KvHeads)?;
    a.mov_imm64(18, crate::compiler::native_matmul::PASS_SLICE_STRIDE)?;
    a.mov_imm64(14, VALUE_SLICES * crate::compiler::native_matmul::PASS_SLICE_STRIDE)?;
    a.mov_imm64(12, 2)?;
    a.mov_imm64(13, VALUE_SLICES)?;
    a.mov_imm64(9, crate::compiler::native_matmul::PASS_SLICE_WINDOW
        + TRANSPOSE_SLICE * crate::compiler::native_matmul::PASS_SLICE_STRIDE + u64::from(TRANSPOSE_OUT))?;
    a.store(Width::Dword, 9, 22, 0x10)?;
    a.mov_imm64(9, crate::compiler::native_matmul::PASS_SLICE_WINDOW
        + u64::from(crate::compiler::native_matmul::PASS_CHANNELS))?;
    a.store(Width::Dword, 9, 22, 0x18)?;
    endpoint(a, 0, 0x20, [12, 13, 15], [3, 3, 5, 6])?;
    endpoint(a, 0, 0x50, [12, 13, 15], [3, 3, 18, 14])?;
    a.dsb_sy();
    a.add_imm64(19, 22, 256)?;
    lines(a, 22, 19, RngdAssembler::dc_cvac)?;
    a.dsb_sy();
    a.mov_imm64(19, u64::from(TENSOR_TAG) << 40)?;
    a.orr_reg64(19, 22, 19)?;
    a.adr(24, images)?;
    a.add_imm64(24, 24, VALUE_IMAGES as u16)?;
    a.mov_imm64(25, u64::from(VALUE_BLOCK))?;
    a.cmp_imm64(1, VALUE_WIDTHS[0] as u16)?;
    a.csel64(25, 25, 31, Condition::Hi)?;
    a.add_reg64(24, 24, 25)?;
    for index in 0..4_u8 {
        a.add_imm64(5 + index, 24, TENSOR_TRF as u16 + u16::from(index) * 64)?;
        a.mov_imm64(26, 0xff_0100_0800_0000 + u64::from(index) * 0x40_0000_0000)?;
        a.orr_reg64(5 + index, 5 + index, 26)?;
    }
    let imm = TucOperand::Immediate;
    let empty = [imm(0); 4];
    let none = imm(0xffff_ffff);
    let op4 = TucCommand::registers(4, [0; 4], false)?;
    let dma = TucCommand::dma_w([0, 1, 2, 3])?;
    let mut batch = vec![
        (TucCommand::imm_to_sfr(0, 1)?, [imm(0x0000_0001_00ff_0030), imm(0), imm(0), imm(0)]),
        (op4, [TucOperand::Register(4), imm(0), imm(0), imm(0)]),
        (TucCommand::imm_to_sfr(0, 128)?, [imm(0x0000_0001_00ff_0200), imm(0), imm(0), imm(0)]),
    ];
    for register in [20_u8, 29, 21] {
        batch.push((dma, [TucOperand::Register(register), none, none, none]));
    }
    batch.push((op4, [TucOperand::Register(10), imm(0), imm(0), imm(0)]));
    for tag in [TENSOR_TAG + 3, TENSOR_TAG + 6, TENSOR_TAG + 4] {
        batch.push((TucCommand::wait(false, 1, tag), empty));
    }
    batch.extend([
        (TucCommand::execute(false, 0, 0x33), empty),
        (TucCommand::wait(false, 0, 0), empty),
        (dma, [TucOperand::Register(19), none, none, none]),
    ]);
    for register in 5..=8 {
        batch.push((op4, [TucOperand::Register(register), imm(0), imm(0), imm(0)]));
    }
    batch.extend([
        (TucCommand::wait(false, 1, TENSOR_TAG), empty),
        (TucCommand::execute(true, 0, 0x141), empty),
        (TucCommand::wait(true, 0, 0), empty),
    ]);
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(expired))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_timeout(&batch, 11, [12, 13, 14, 15], Some(expired))?;
    get(a, 9, ValueSpan)?;
    a.mov_imm64(10, 1)?;
    a.orr_reg64(9, 9, 10)?;
    put(a, 9, ValueSpan)?;
    a.b(done)?;
    a.bind(expired)?;
    put_zero(a, PassMode)?;
    a.bind(done)
}

/// The token's value products on the tensor unit, every KV head in one TUC
/// batch: slice `VALUE_SLICES·g + j` holds transposed value rows
/// `16j..16j+16` of KV head g ([`values_transpose`]) as its channel rows and
/// the group's probability rows ([`probability_rows`]) as its input rows;
/// the DPE sums 16-product roots over K' in FP32 and its BF16 Commit rows
/// `h < G` move straight into the token's output row, head `g·G + h`,
/// columns `16j..16j+16`. A device wait that expires clears `PassMode` and
/// branches to `restart`, where the heads run on the core. Uses X1..X27.
fn tensor_values(a: &mut RngdAssembler, images: Label, restart: Label) -> Result<(), String> {
    use Local::*;
    let (expired, done) = (a.label(), a.label());
    // X1 = K', X3 = F (8 rows of 2K' bytes), X5 = 2F, X4 = 8F.
    get(a, 1, PassMode)?;
    a.lsl_imm64(3, 1, 4)?;
    a.lsl_imm64(5, 3, 1)?;
    a.lsl_imm64(4, 3, 3)?;
    a.mov_sp(22)?;
    a.mov_imm64(9, u64::from(TENSOR_REGION) + 255)?;
    a.add_reg64(22, 22, 9)?;
    a.align_down_256(22, 22)?;
    a.mov_reg64(9, 22)?;
    for _ in 0..64 {
        a.emit_word(0xa881_7c1f | (9 << 5)); // stp xzr, xzr, [x9], #16
    }
    get(a, 15, KvHeads)?;
    a.mov_imm64(16, 1)?;
    a.mov_imm64(17, 0)?;
    a.mov_imm64(18, crate::compiler::native_matmul::PASS_SLICE_STRIDE)?;
    a.mov_imm64(14, VALUE_SLICES * crate::compiler::native_matmul::PASS_SLICE_STRIDE)?;
    a.mov_imm64(12, 2)?;
    a.mov_imm64(13, VALUE_SLICES)?;
    let window = |a: &mut RngdAssembler, register: u8, area: u32| -> Result<(), String> {
        a.mov_imm64(register, crate::compiler::native_matmul::PASS_SLICE_WINDOW + u64::from(area))
    };
    // Transposed value rows into the channel rows: [F, 2 halves, slices, KV],
    // from the transposing slice when `ValueSpan` names rows for it, else
    // from the KV windows.
    get(a, 9, KeyWindow)?;
    get(a, 10, ValueSpan)?;
    a.mov_imm64(11, crate::compiler::native_matmul::PASS_SLICE_WINDOW
        + TRANSPOSE_SLICE * crate::compiler::native_matmul::PASS_SLICE_STRIDE + u64::from(TRANSPOSE_OUT))?;
    a.cmp_imm64(10, 0)?;
    a.csel64(9, 9, 11, Condition::Eq)?;
    a.store(Width::Dword, 9, 22, 0x10)?;
    window(a, 9, crate::compiler::native_matmul::PASS_CHANNELS)?;
    a.store(Width::Dword, 9, 22, 0x18)?;
    endpoint(a, 0, 0x20, [12, 13, 15], [3, 3, 5, 4])?;
    endpoint(a, 0, 0x50, [12, 13, 15], [3, 3, 18, 14])?;
    // The group's probabilities (the vector unit's rows in slice g) into
    // the input rows of its slices.
    window(a, 9, SOFT_AREA)?;
    a.store(Width::Dword, 9, 22, 256 + 0x10)?;
    window(a, 9, crate::compiler::native_matmul::PASS_INPUT)?;
    a.store(Width::Dword, 9, 22, 256 + 0x18)?;
    endpoint(a, 256, 0x20, [13, 15, 16], [3, 17, 18, 17])?;
    endpoint(a, 256, 0x50, [13, 15, 16], [3, 18, 14, 17])?;
    // The group's score rows ([`score_rows`]) into the vector unit's area
    // of slice g: [F, KV].
    get(a, 9, PassBase)?;
    a.store(Width::Dword, 9, 22, 768 + 0x10)?;
    window(a, 9, SOFT_AREA)?;
    a.store(Width::Dword, 9, 22, 768 + 0x18)?;
    endpoint(a, 768, 0x20, [15, 16, 16], [3, 3, 17, 17])?;
    endpoint(a, 768, 0x50, [15, 16, 16], [3, 18, 17, 17])?;
    // BF16 Commit rows (32 bytes each) of the group's heads into the
    // output row: [32, G rows, slices, KV].
    window(a, 9, crate::compiler::native_matmul::PASS_COMMIT)?;
    a.store(Width::Dword, 9, 22, 512 + 0x10)?;
    get(a, 10, TokenRow)?;
    get(a, 11, QueryRowBytes)?;
    a.mul_reg64(10, 10, 11)?;
    get(a, 11, Output)?;
    a.add_reg64(10, 10, 11)?;
    a.store(Width::Dword, 10, 22, 512 + 0x18)?;
    get(a, 19, Group)?;
    a.mov_imm64(20, 32)?;
    get(a, 21, HeadBytes)?;
    get(a, 23, GroupBytes)?;
    endpoint(a, 512, 0x20, [19, 13, 15], [20, 20, 18, 14])?;
    endpoint(a, 512, 0x50, [19, 13, 15], [20, 21, 20, 23])?;
    // The descriptors and probability rows leave the cache; an output row
    // in SCM drops its lines around the DMA (X26..X27, empty for HBM).
    a.dsb_sy();
    a.add_imm64(24, 22, 1024)?;
    lines(a, 22, 24, RngdAssembler::dc_cvac)?;
    get(a, 25, PassBase)?;
    a.mul_reg64(24, 3, 15)?;
    a.add_reg64(24, 25, 24)?;
    lines(a, 25, 24, RngdAssembler::dc_cvac)?;
    a.mov_reg64(26, 10)?;
    get(a, 27, QueryRowBytes)?;
    a.add_reg64(27, 26, 27)?;
    a.mov_imm64(9, 0x1000_0000)?;
    a.cmp_reg64(26, 9)?;
    a.csel64(27, 26, 27, Condition::Cs)?;
    put(a, 26, KeptOut)?;
    put(a, 27, KeptEnd)?;
    lines(a, 26, 27, RngdAssembler::dc_civac)?;
    a.dsb_sy();
    // DMA operands: descriptor | tag << 40, each transfer on its own tag.
    for (register, offset, tag) in [(17_u8, 0_u16, TENSOR_TAG), (18, 256, TENSOR_TAG + 1),
        (19, 512, TENSOR_TAG + 2)] {
        a.add_imm64(register, 22, offset)?;
        a.mov_imm64(26, u64::from(tag) << 40)?;
        a.orr_reg64(register, register, 26)?;
    }
    // LOADSFR operands: X4 the page table, X5..X8 the width's TRF image,
    // X9 its Main.
    a.adr(24, images)?;
    a.add_imm64(26, 24, TENSOR_PAGES as u16)?;
    a.mov_imm64(4, 0xff_0200_1000_0000)?;
    a.orr_reg64(4, 26, 4)?;
    a.add_imm64(24, 24, VALUE_IMAGES as u16)?;
    a.mov_imm64(25, u64::from(VALUE_BLOCK))?;
    a.cmp_imm64(1, VALUE_WIDTHS[0] as u16)?;
    a.csel64(25, 25, 31, Condition::Hi)?;
    a.add_reg64(24, 24, 25)?;
    for index in 0..4_u8 {
        a.add_imm64(5 + index, 24, TENSOR_TRF as u16 + u16::from(index) * 64)?;
        a.mov_imm64(26, 0xff_0100_0800_0000 + u64::from(index) * 0x40_0000_0000)?;
        a.orr_reg64(5 + index, 5 + index, 26)?;
    }
    a.mov_imm64(26, 0xff_1000_a500_0000)?;
    a.orr_reg64(9, 24, 26)?;
    // X0: the score rows' move; the vector unit's operands from the width's
    // block: X2, X3, X23 the zero piece at Sub +0x00/+0x40/+0xc0, X22 and
    // X27 the maximum and sum pieces at +0x80, X28/X26/X1 the maximum, sum
    // and probability Mains.
    a.add_imm64(0, 22, 768)?;
    a.mov_imm64(26, u64::from(TENSOR_TAG + 5) << 40)?;
    a.orr_reg64(0, 0, 26)?;
    a.adr(26, images)?;
    a.mov_imm64(27, u64::from(SOFT_IMAGES))?;
    a.add_reg64(26, 26, 27)?;
    a.mov_imm64(27, u64::from(SOFT_STEP))?;
    a.cmp_imm64(1, VALUE_WIDTHS[0] as u16)?;
    a.csel64(27, 27, 31, Condition::Hi)?;
    a.add_reg64(26, 26, 27)?;
    get(a, 24, ValueSpan)?;
    get(a, 25, Enabled)?;
    a.sub_reg64(25, 1, 25)?;
    let pieces = crate::compiler::native_softmax::DECODE_PIECES;
    for (register, piece, sfr) in [(2_u8, 0_u64, 0xff_0100_u64), (3, 0, 0xff_0140),
        (22, 1, 0xff_0180), (23, 0, 0xff_01c0), (27, 2, 0xff_0180)] {
        a.mov_imm64(register, pieces + 64 * piece)?;
        a.add_reg64(register, 26, register)?;
        a.mov_imm64(28, (sfr << 32) | (8 << 24))?;
        a.orr_reg64(register, register, 28)?;
    }
    let step = crate::compiler::native_softmax::DECODE_MAIN_STEP;
    for (register, main) in [(1_u8, 2_u64), (28, 0)] {
        a.mov_imm64(register, step * main)?;
        a.add_reg64(register, 26, register)?;
        a.mov_imm64(29, 0xff_1000_a500_0000)?;
        a.orr_reg64(register, register, 29)?;
    }
    a.mov_imm64(29, step)?;
    a.add_reg64(26, 26, 29)?;
    a.mov_imm64(29, 0xff_1000_a500_0000)?;
    a.orr_reg64(26, 26, 29)?;
    let imm = TucOperand::Immediate;
    let empty = [imm(0); 4];
    let none = imm(0xffff_ffff);
    let op4 = TucCommand::registers(4, [0; 4], false)?;
    let dma = TucCommand::dma_w([0, 1, 2, 3])?;
    // The core's transposed value rows in the KV windows move into the
    // channel rows beside the maximum, exponential-sum and probability
    // Mains, which leave the groups' BF16 probabilities in place from their
    // score rows; after a prelude batch (`preloaded`) the TRF holds the
    // channel rows.
    let batch = |preloaded: bool| -> Result<Vec<(TucCommand, [TucOperand; 4])>, String> {
    let mut batch = vec![
        (TucCommand::imm_to_sfr(0, 1)?, [imm(0x0000_0001_00ff_0030), imm(0), imm(0), imm(0)]),
        (op4, [TucOperand::Register(4), imm(0), imm(0), imm(0)]),
        (TucCommand::imm_to_sfr(0, 128)?, [imm(0x0000_0001_00ff_0200), imm(0), imm(0), imm(0)]),
        (dma, [TucOperand::Register(0), none, none, none]),
    ];
    if !preloaded {
        batch.push((dma, [TucOperand::Register(17), none, none, none]));
    }
    batch.push((TucCommand::wait(false, 1, TENSOR_TAG + 5), empty));
    for (piece, main) in [(22_u8, 28_u8), (27, 26)] {
        for register in [2_u8, 3, piece, 23] {
            batch.push((op4, [TucOperand::Register(register), imm(0), imm(0), imm(0)]));
        }
        batch.push((op4, [TucOperand::Register(main), imm(0), imm(0), imm(0)]));
        batch.push((TucCommand::execute(false, 0, 0x20b), empty));
        batch.push((TucCommand::wait(false, 0, 0), empty));
    }
    batch.push((op4, [TucOperand::Register(1), imm(0), imm(0), imm(0)]));
    batch.push((TucCommand::execute(false, 0, 0x2b), empty));
    batch.push((TucCommand::wait(false, 0, 0), empty));
    batch.push((dma, [TucOperand::Register(18), none, none, none]));
    if !preloaded {
        for register in 5..=8 {
            batch.push((op4, [TucOperand::Register(register), imm(0), imm(0), imm(0)]));
        }
        batch.extend([
            (TucCommand::wait(false, 1, TENSOR_TAG), empty),
            (TucCommand::execute(true, 0, 0x141), empty),
            (TucCommand::wait(true, 0, 0), empty),
        ]);
    }
    batch.extend([
        (op4, [TucOperand::Register(9), imm(0), imm(0), imm(0)]),
        (TucCommand::wait(false, 1, TENSOR_TAG + 1), empty),
        (TucCommand::execute(false, 0, 0x27), empty),
        (TucCommand::wait(false, 0, 0), empty),
        (dma, [TucOperand::Register(19), none, none, none]),
        (TucCommand::wait(false, 1, TENSOR_TAG + 2), empty),
    ]);
    Ok(batch)
    };
    let (core_rows, submitted) = (a.label(), a.label());
    a.mov_imm64(10, 1)?;
    a.and_reg64(10, 24, 10)?;
    branch_zero(a, 10, core_rows)?;
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(expired))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(&batch(true)?, 11, [12, 13, 14, 15], Some(expired))?;
    a.b(submitted)?;
    a.bind(core_rows)?;
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(expired))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(&batch(false)?, 11, [12, 13, 14, 15], Some(expired))?;
    a.bind(submitted)?;
    get(a, 26, KeptOut)?;
    get(a, 27, KeptEnd)?;
    lines(a, 26, 27, RngdAssembler::dc_ivac)?;
    a.dsb_sy();
    a.b(done)?;
    a.bind(expired)?;
    put_zero(a, PassMode)?;
    a.b(restart)?;
    a.bind(done)
}

/// Copy X11 bytes from X10 to X9 when both addresses are 32-byte aligned,
/// else branch to `skipped`. Uses X9..X12.
fn stage(a: &mut RngdAssembler, copy: Label, skipped: Label) -> Result<(), String> {
    a.orr_reg64(12, 9, 10)?;
    a.lsl_imm64(12, 12, 59)?;
    branch_nonzero(a, 12, skipped)?;
    crate::compiler::native_core::call_copy(a, copy)
}

/// Move the batch's current key and value rows of positions
/// `[Prefix, WindowEnd)` into their SCM windows: at most `Queries` rows,
/// the positions below `Attention`, and the rows that fit a window. An
/// output span that meets the rows leaves the windows empty, so that every
/// read follows the output writes before it. Uses X9..X17.
fn stage_windows(a: &mut RngdAssembler, copy: Label) -> Result<(), String> {
    use Local::*;
    let done = a.label();
    get(a, 13, Prefix)?;
    put(a, 13, WindowEnd)?;
    get(a, 9, Attention)?;
    a.cmp_reg64(9, 13)?;
    a.b_cond(Condition::Ls, done)?;
    a.sub_reg64(9, 9, 13)?;
    get(a, 10, Queries)?;
    a.cmp_reg64(9, 10)?;
    a.csel64(9, 9, 10, Condition::Cc)?;
    get(a, 17, RowBytes)?;
    a.mov_imm64(10, u64::from(KV_WINDOW))?;
    a.udiv_reg64(10, 10, 17)?;
    a.cmp_reg64(9, 10)?;
    a.csel64(9, 9, 10, Condition::Cc)?;
    branch_zero(a, 9, done)?;
    a.mul_reg64(15, 9, 17)?;
    a.add_reg64(16, 13, 9)?;
    a.mul_reg64(14, 13, 17)?;
    // Output span [Output, Output + Batch * Queries * QueryRowBytes).
    get(a, 9, Batch)?;
    get(a, 10, Queries)?;
    a.mul_reg64(9, 9, 10)?;
    get(a, 10, QueryRowBytes)?;
    a.mul_reg64(9, 9, 10)?;
    get(a, 10, Output)?;
    a.add_reg64(9, 9, 10)?;
    for row in [CurrentKeyRow, CurrentValueRow] {
        let apart = a.label();
        get(a, 11, row)?;
        a.add_reg64(11, 11, 14)?;
        a.cmp_reg64(11, 9)?;
        a.b_cond(Condition::Cs, apart)?;
        a.add_reg64(12, 11, 15)?;
        a.cmp_reg64(10, 12)?;
        a.b_cond(Condition::Cc, done)?;
        a.bind(apart)?;
    }
    for (row, offset) in [(CurrentKeyRow, 0_u32), (CurrentValueRow, KV_WINDOW)] {
        get(a, 10, row)?;
        a.add_reg64(10, 10, 14)?;
        get(a, 9, KeyWindow)?;
        if offset > 0 {
            a.mov_imm64(11, u64::from(offset))?;
            a.add_reg64(9, 9, 11)?;
        }
        a.mov_reg64(11, 15)?;
        stage(a, copy, done)?;
    }
    put(a, 16, WindowEnd)?;
    a.bind(done)
}

/// Point `MaskRow` and `QueryBase` at this token's mask row and query row.
/// A row outside the staged run starts a new run: the rows from it to the
/// last row that fits the window move to SCM with one copy. Uses X9..X15.
fn stage_rows(a: &mut RngdAssembler, copy: Label) -> Result<(), String> {
    use Local::*;
    for (base, bytes, row, window, first, end) in [
        (Mask, Attention, MaskRow, MASK_WINDOW, MaskFirst, MaskEnd),
        (Query, QueryRowBytes, QueryBase, QUERY_WINDOW, QueryFirst, QueryEnd)] {
        let (kept, staged, done) = (a.label(), a.label(), a.label());
        get(a, 13, TokenRow)?;
        get(a, 14, first)?;
        get(a, 15, end)?;
        a.cmp_reg64(13, 14)?;
        a.b_cond(Condition::Cc, kept)?;
        a.cmp_reg64(13, 15)?;
        a.b_cond(Condition::Cc, staged)?;
        a.bind(kept)?;
        put_zero(a, first)?;
        put_zero(a, end)?;
        get(a, 10, bytes)?;
        a.mul_reg64(9, 13, 10)?;
        get(a, 11, base)?;
        a.add_reg64(11, 11, 9)?;
        put(a, 11, row)?;
        a.mov_imm64(12, u64::from(ROW_WINDOW))?;
        a.cmp_reg64(10, 12)?;
        a.b_cond(Condition::Hi, done)?;
        // Run length: the rows that fit the window, up to the last row.
        a.udiv_reg64(14, 12, 10)?;
        get(a, 9, Batch)?;
        get(a, 12, Queries)?;
        a.mul_reg64(9, 9, 12)?;
        a.sub_reg64(9, 9, 13)?;
        a.cmp_reg64(9, 14)?;
        a.csel64(14, 9, 14, Condition::Cc)?;
        a.add_reg64(15, 13, 14)?;
        get(a, 9, KeyWindow)?;
        a.mov_imm64(12, u64::from(window))?;
        a.add_reg64(9, 9, 12)?;
        a.mul_reg64(11, 14, 10)?;
        get(a, 10, row)?;
        stage(a, copy, done)?;
        put(a, 13, first)?;
        put(a, 15, end)?;
        a.bind(staged)?;
        // Row = window + (TokenRow - first) · bytes.
        get(a, 14, first)?;
        a.sub_reg64(9, 13, 14)?;
        get(a, 10, bytes)?;
        a.mul_reg64(9, 9, 10)?;
        get(a, 11, KeyWindow)?;
        a.add_reg64(9, 9, 11)?;
        a.mov_imm64(12, u64::from(window))?;
        a.add_reg64(9, 9, 12)?;
        put(a, 9, row)?;
        a.bind(done)?;
    }
    Ok(())
}

/// Body replacing `scatter_key_value(key, value, k_scatter, v_scatter,
/// k_cache, v_cache, tokens, kv_width, block_size)`. Slot `s >= 0` writes
/// row `(s / block * block + s % block) = s`; negative slots write nothing.
fn emit_scatter() -> Result<NativeDeviceTask, String> {
    let mut assembler = RngdAssembler::new();
    let a = &mut assembler;
    let (trap, restore, finished, token, value_part, next, copy) =
        (a.label(), a.label(), a.label(), a.label(), a.label(), a.label(), a.label());
    enter(a, SCATTER_FRAME, false)?;
    for (register, target) in [(0_u32, 21_u8), (1, 22), (2, 23), (3, 24), (4, 25), (5, 26)] {
        a.load(Width::Dword, target, 19, register * 8)?;
        a.add_reg64(target, 20, target)?;
    }
    a.load(Width::Dword, 27, 19, 6 * 8)?;
    a.load(Width::Dword, 28, 19, 7 * 8)?;
    a.load(Width::Dword, 29, 19, 8 * 8)?;
    a.lsl_imm64(28, 28, 1)?;
    a.orr_reg64(15, 21, 22)?;
    for register in [25_u8, 26, 28] { a.orr_reg64(15, 15, register)?; }
    a.lsl_imm64(15, 15, 60)?;
    a.mov_imm64(14, 0)?;
    a.bind(token)?;
    a.cmp_reg64(14, 27)?;
    a.b_cond(Condition::Cs, finished)?;
    load_index(a, 9, 23, 14);
    load_index(a, 10, 24, 14);
    a.mul_reg64(11, 14, 28)?;
    a.cmp_imm64(9, 0)?;
    a.b_cond(Condition::Lt, value_part)?;
    branch_zero(a, 29, trap)?;
    a.mul_reg64(12, 9, 28)?;
    a.add_reg64(12, 12, 25)?;
    a.add_reg64(13, 21, 11)?;
    a.bl(copy)?;
    a.bind(value_part)?;
    a.cmp_imm64(10, 0)?;
    a.b_cond(Condition::Lt, next)?;
    branch_zero(a, 29, trap)?;
    a.mul_reg64(12, 10, 28)?;
    a.add_reg64(12, 12, 26)?;
    a.add_reg64(13, 22, 11)?;
    a.bl(copy)?;
    a.bind(next)?;
    a.add_imm64(14, 14, 1)?;
    a.b(token)?;

    // X13 source, X12 destination, X28 bytes.
    let (quads, halves, copied) = (a.label(), a.label(), a.label());
    a.bind(copy)?;
    a.mov_reg64(16, 28)?;
    branch_nonzero(a, 15, halves)?;
    a.bind(quads)?;
    branch_zero(a, 16, copied)?;
    load_q_post(a, 0, 13, 16);
    store_q_post(a, 0, 12, 16);
    a.sub_imm64(16, 16, 16)?;
    a.b(quads)?;
    a.bind(halves)?;
    branch_zero(a, 16, copied)?;
    a.load(Width::Half, 17, 13, 0)?;
    a.store(Width::Half, 17, 12, 0)?;
    a.add_imm64(13, 13, 2)?;
    a.add_imm64(12, 12, 2)?;
    a.sub_imm64(16, 16, 2)?;
    a.b(halves)?;
    a.bind(copied)?;
    a.ret(30)?;

    a.bind(finished)?;
    a.dsb_sy();
    a.mov_imm64(0, 0)?;
    a.b(restore)?;
    a.bind(trap)?;
    a.mov_imm64(0, TRAPPED)?;
    a.bind(restore)?;
    leave(a, SCATTER_FRAME, false)?;
    Ok(NativeDeviceTask { bytes: assembler.finish()?, required_load_alignment: 256 })
}

// Tensor-unit path of a call with prefix 0 or a prefix covering all A positions.
//
// Scores of every query row against every key row come from one FP32
// product `S[Q·QH, w] = Q[Q·QH, H] · K[w, H]ᵀ` over the keys staged as
// `[KV, A', H]` rows (`w = KV · A'`, A' the key positions padded to whole
// 32-position blocks, 64-position blocks past 32 positions), so each KV
// head's scores of a row lie back to back.
// The probabilities body of `native_softmax` turns them into BF16
// probabilities in the row's KV block (+0 elsewhere) on the slices: per
// token a weight row (the scale at an enabled position, +0 at a masked or
// padded one) and an offset row (+0 or the BF16 mask floor) give the masked
// score `bf16(s · weight + offset)`. One BF16 product
// `out[Q·QH, H] = P[Q·QH, w] · Vᵀ[H, w]` over the transposed values (+0 at the
// padded positions) writes the output rows. These are the source rounding
// points for every finite score: FP32 scores, BF16 scaled score, mask floor,
// FP32 exponentials and sum, BF16 probability, FP32 PV sum and BF16 result.
// A token with zero enabled positions takes the source's uniform row
// BF16(1/A) over A positions.

/// K widths the embedded matrix body compiles: QK contracts over the head
/// width, PV over `w = KV · A'`. Every other K of whole 16-element units up
/// to [`PRODUCT_LIMIT`] runs the body's runtime-K stationary block.
pub const DENSE_WIDTHS: [u64; 3] = [64, 128, 256];
/// `w = KV · A'` bound: the runtime-K bound of the shared matrix body.
const PRODUCT_LIMIT: u16 = 1024;
/// Padded key positions A' the probabilities body holds per KV block.
const PADDED_POSITIONS: u16 = 256;
/// Linear-memory workspace of the dense path: staged keys, transposed
/// values, weight and offset rows, FP32 scores and BF16 probabilities
/// (11.6 MiB at 256 positions, 2 KV heads, 14 query heads).
pub const DENSE_WORKSPACE: u64 = 16 << 20;
/// Query rows of one call the dense path holds: one flag byte each.
const DENSE_ROWS: u64 = 1024;
/// Key positions from which the dense path runs: 5 positions took 61 µs
/// dense and 50 µs on the row path, 17 positions 98 µs and 230 µs.
const DENSE_POSITIONS: u16 = 8;
/// Key positions from which a call with current rows past its cache prefix
/// (a decode step) takes the dense path. The row path keeps the source's
/// arithmetic bit for bit; the tensor unit's sums move a near tie of the
/// logits by one BF16 step (85-token chat request, second token: the row
/// path keeps the official choice, the dense path from 48 positions takes
/// the other token, `benchmarks/rngd-qwen-gateway-lengths-20261003T072954`).
/// From 128 positions the row path falls behind: one decode row took 91 µs
/// dense against 135 µs, 132 µs against 1643 µs at 200
/// (`benchmarks/rngd-attention-repeat-20261003T060555`).
const DECODE_POSITIONS: u16 = 128;
/// Query rows from which A' rounds past 32 positions to 64.
const FEW_QUERIES: u16 = 8;
const D_LOCALS: u32 = 640;
/// Register file of the embedded probabilities body: eight slots.
const D_FILE: u32 = 1024;
const D_FLAGS: u32 = 1088;
/// Key positions of a call whose keys come through the gather lists.
const GATHERED_POSITIONS: u64 = PADDED_POSITIONS as u64;
/// One availability byte per padded key position: 0xff below A where the
/// gathered key and value slots are both present (every position of a call
/// with prefix 0), 0 elsewhere.
const D_AVAIL: u32 = D_FLAGS + DENSE_ROWS as u32;
/// The key and value gather lists of a gathered call, each as the 32-byte
/// aligned superset of its entries.
const D_GATHER: u32 = D_AVAIL + PADDED_POSITIONS as u32;
const GATHER_STAGE: u32 = GATHERED_POSITIONS as u32 * 4 + 64;
const D_REGION: u32 = D_GATHER + 2 * GATHER_STAGE;
/// SCM areas above the 256-byte aligned region base: mask bytes, value rows
/// and the transposed values. The key rows and one KV head's gathered key
/// rows use the transposed and value areas first, then the weight and
/// offset rows of a mask chunk use the halves of the transposed area, and
/// the uniform probability block the value area.
const MASK_STAGE: u64 = 8192;
const R_MASK_IN: u64 = 1024;
const VALUE_STAGE: u64 = 32768;
const R_VALUES: u64 = R_MASK_IN + MASK_STAGE + 1024;
const TRANSPOSED_STAGE: u64 = 65536;
const R_TRANSPOSED: u64 = R_VALUES + VALUE_STAGE + 1024;
/// Bytes of the weight rows of one mask chunk; the offset rows follow.
const WEIGHT_STAGE: u64 = TRANSPOSED_STAGE / 2;
const DENSE_FRAME: u32 = D_REGION + 256 + (R_TRANSPOSED + TRANSPOSED_STAGE) as u32;
const BF16_FLOOR_BITS: u64 = 0xff7f_0000;

#[derive(Clone, Copy)]
enum Dense {
    Query, Key, Value, Mask, Output, Batch, Queries, Attention, QueryHeads, KvHeads, HeadWidth,
    Group, Scale, Product, Padded, BatchIndex, Region, KeyStage, TransposedStage, WeightRows,
    OffsetRows, Scores, Probabilities, ValueChunk, MaskChunk, RowBytes, QueryBytes, KeyRow, ValueRow,
    QueryRow, OutputRow, MaskRow, Token, Count, Shift, Valid, KeyGather, ValueGather, KeyCache,
    ValueCache, Gathered, KeyIndices, ValueIndices, Prefix, Taken, Merged, Staged,
}

fn dense_slot(local: Dense) -> u32 { D_LOCALS + 8 * local as u32 }

fn dget(a: &mut RngdAssembler, register: u8, local: Dense) -> Result<(), String> {
    a.load(Width::Dword, register, 31, dense_slot(local))
}

fn dput(a: &mut RngdAssembler, register: u8, local: Dense) -> Result<(), String> {
    a.store(Width::Dword, register, 31, dense_slot(local))
}

fn dzero(a: &mut RngdAssembler, local: Dense) -> Result<(), String> {
    a.store(Width::Dword, 31, 31, dense_slot(local))
}

/// X{dst} = the region base + `offset`. Uses X{dst} only past the region.
fn region(a: &mut RngdAssembler, dst: u8, scratch: u8, offset: u64) -> Result<(), String> {
    dget(a, dst, Dense::Region)?;
    if offset == 0 { return Ok(()); }
    a.mov_imm64(scratch, offset)?;
    a.add_reg64(dst, dst, scratch)
}

/// Branch to `dense` when the call has prefix 0, or one batch row whose
/// cache prefix covers every key position or every position before its Q
/// current rows (at most GATHERED_POSITIONS positions; a call with prefix
/// A − Q from DECODE_POSITIONS positions on), at least DENSE_POSITIONS key
/// positions and shapes that fit the tensor-unit path,
/// else to `row`: query heads a multiple of the KV heads within the
/// probabilities body's vector heads, a head width of whole 64-channel
/// panels, padded positions A' within PADDED_POSITIONS and a product width
/// `w = KV · A'` within PRODUCT_LIMIT, the stages and the workspace holding
/// the call, and 32-byte aligned query, key, value and output rows. Leaves
/// the product width in X7 and the padded positions in X8. Uses X0..X17.
fn dense_dispatch(a: &mut RngdAssembler, row: Label, dense: Label) -> Result<(), String> {
    use crate::compiler::native_softmax::VECTOR_HEADS;
    for (slot, register) in [(10_u32, 0_u8), (11, 1), (12, 2)] {
        a.load(Width::Dword, register, 19, slot * 8)?;
        branch_zero(a, register, row)?;
    }
    // A cache prefix covers every key position of one batch row, or every
    // position before the call's current rows: prefix positions come
    // through the gather lists, the rest from the current key and value rows.
    let (fresh, covered) = (a.label(), a.label());
    a.load(Width::Dword, 9, 19, 13 * 8)?;
    branch_zero(a, 9, fresh)?;
    a.cmp_imm64(0, 1)?;
    a.b_cond(Condition::Ne, row)?;
    a.cmp_imm64(2, GATHERED_POSITIONS as u16)?;
    a.b_cond(Condition::Hi, row)?;
    a.cmp_reg64(9, 2)?;
    a.b_cond(Condition::Eq, covered)?;
    a.add_reg64(10, 9, 1)?;
    a.cmp_reg64(10, 2)?;
    a.b_cond(Condition::Ne, row)?;
    a.cmp_imm64(2, DECODE_POSITIONS)?;
    a.b_cond(Condition::Cc, row)?;
    a.bind(covered)?;
    a.bind(fresh)?;
    a.cmp_imm64(2, DENSE_POSITIONS)?;
    a.b_cond(Condition::Cc, row)?;
    a.mov_imm64(9, DENSE_ROWS)?;
    a.cmp_reg64(1, 9)?;
    a.b_cond(Condition::Hi, row)?;
    a.load(Width::Dword, 9, 19, 14 * 8)?;
    a.add_reg64(9, 20, 9)?;
    a.load(Width::Dword, 3, 9, 0)?;
    a.load(Width::Dword, 4, 9, 8)?;
    a.load(Width::Dword, 5, 9, 16)?;
    branch_zero(a, 3, row)?;
    branch_zero(a, 4, row)?;
    a.udiv_reg64(6, 3, 4)?;
    a.mul_reg64(6, 6, 4)?;
    a.cmp_reg64(6, 3)?;
    a.b_cond(Condition::Ne, row)?;
    a.cmp_imm64(3, VECTOR_HEADS as u16)?;
    a.b_cond(Condition::Hi, row)?;
    branch_zero(a, 5, row)?;
    a.mov_imm64(9, 63)?;
    a.and_reg64(9, 5, 9)?;
    branch_nonzero(a, 9, row)?;
    // X8 = A': A rounded up to 32 positions, past 32 positions to 64 for
    // calls of FEW_QUERIES query rows or more (the probabilities body then
    // moves 256-byte fragments: 85 positions took 78 µs at A' = 96 against
    // 51 µs at 128, 200 positions 393 µs at 224 against 213 µs for 256 at
    // 256, `benchmarks/rngd-attention-dense-20261003T030740`); fewer query
    // rows (decode steps) keep 32, which shortens the key and value stages.
    // X7 = w = KV · A'.
    let sized = a.label();
    a.add_imm64(8, 2, 31)?;
    a.lsr_imm64(8, 8, 5)?;
    a.lsl_imm64(8, 8, 5)?;
    a.cmp_imm64(8, 32)?;
    a.b_cond(Condition::Ls, sized)?;
    a.cmp_imm64(1, FEW_QUERIES)?;
    a.b_cond(Condition::Cc, sized)?;
    a.add_imm64(8, 2, 63)?;
    a.lsr_imm64(8, 8, 6)?;
    a.lsl_imm64(8, 8, 6)?;
    a.bind(sized)?;
    a.cmp_imm64(8, PADDED_POSITIONS)?;
    a.b_cond(Condition::Hi, row)?;
    a.mul_reg64(7, 8, 4)?;
    a.cmp_imm64(7, PRODUCT_LIMIT)?;
    a.b_cond(Condition::Hi, row)?;
    a.mul_reg64(9, 5, 7)?;
    a.lsl_imm64(9, 9, 1)?;
    a.mov_imm64(10, TRANSPOSED_STAGE)?;
    a.cmp_reg64(9, 10)?;
    a.b_cond(Condition::Hi, row)?;
    a.mul_reg64(9, 4, 5)?;
    a.lsl_imm64(9, 9, 4)?;
    a.mov_imm64(10, VALUE_STAGE)?;
    a.cmp_reg64(9, 10)?;
    a.b_cond(Condition::Hi, row)?;
    a.mul_reg64(9, 5, 8)?;
    a.lsl_imm64(9, 9, 1)?;
    a.cmp_reg64(9, 10)?;
    a.b_cond(Condition::Hi, row)?;
    // Workspace: keys and transposed values, weight and offset rows,
    // scores, probabilities.
    a.mul_reg64(9, 5, 7)?;
    a.lsl_imm64(9, 9, 1)?;
    align(a, 9, 8)?;
    a.lsl_imm64(10, 9, 1)?;
    a.mul_reg64(11, 1, 8)?;
    a.lsl_imm64(11, 11, 2)?;
    align(a, 11, 8)?;
    a.add_reg64(10, 10, 11)?;
    a.add_reg64(10, 10, 11)?;
    a.mul_reg64(11, 1, 3)?;
    a.mul_reg64(11, 11, 7)?;
    a.lsl_imm64(12, 11, 2)?;
    align(a, 12, 8)?;
    a.add_reg64(10, 10, 12)?;
    a.lsl_imm64(12, 11, 1)?;
    align(a, 12, 8)?;
    a.add_reg64(10, 10, 12)?;
    a.mov_imm64(11, DENSE_WORKSPACE)?;
    a.cmp_reg64(10, 11)?;
    a.b_cond(Condition::Hi, row)?;
    a.mov_imm64(10, 0)?;
    for slot in [0_u32, 1, 2, 8] {
        a.load(Width::Dword, 9, 19, slot * 8)?;
        a.add_reg64(9, 20, 9)?;
        a.orr_reg64(10, 10, 9)?;
    }
    a.lsl_imm64(10, 10, 59)?;
    branch_nonzero(a, 10, row)?;
    a.b(dense)
}

/// The dense path: X7 the product width and X8 the padded positions from
/// [`dense_dispatch`]. Returns the embedded bodies' status in X0.
fn dense_body(a: &mut RngdAssembler, workspace: u64, copy: Label, indexed: Label, matmul: Label,
    softmax: Label, stage_images: Label)
    -> Result<(), String> {
    use Dense::*;
    let (finished, failed, batches) = (a.label(), a.label(), a.label());
    enter(a, DENSE_FRAME, true)?;
    dput(a, 7, Product)?;
    dput(a, 8, Padded)?;
    for (slot, local) in [(0_u32, Query), (1, Key), (2, Value), (7, Mask), (8, Output)] {
        a.load(Width::Dword, 9, 19, slot * 8)?;
        a.add_reg64(9, 20, 9)?;
        dput(a, 9, local)?;
    }
    for (slot, local) in [(10_u32, Batch), (11, Queries), (12, Attention)] {
        a.load(Width::Dword, 9, 19, slot * 8)?;
        dput(a, 9, local)?;
    }
    a.load(Width::Dword, 9, 19, 14 * 8)?;
    a.add_reg64(9, 20, 9)?;
    for (offset, local) in [(0_u32, QueryHeads), (8, KvHeads), (16, HeadWidth)] {
        a.load(Width::Dword, 10, 9, offset)?;
        dput(a, 10, local)?;
    }
    a.load(Width::Word, 10, 9, 24)?;
    dput(a, 10, Scale)?;
    for (slot, local) in [(3_u32, KeyGather), (4, ValueGather), (5, KeyCache), (6, ValueCache)] {
        a.load(Width::Dword, 9, 19, slot * 8)?;
        a.add_reg64(9, 20, 9)?;
        dput(a, 9, local)?;
    }
    a.load(Width::Dword, 9, 19, 13 * 8)?;
    dput(a, 9, Prefix)?;
    a.cmp_imm64(9, 0)?;
    a.mov_imm64(10, 1)?;
    a.csel64(9, 10, 31, Condition::Ne)?;
    dput(a, 9, Gathered)?;
    dget(a, 3, QueryHeads)?;
    dget(a, 4, KvHeads)?;
    dget(a, 5, HeadWidth)?;
    a.udiv_reg64(6, 3, 4)?;
    dput(a, 6, Group)?;
    a.mul_reg64(9, 4, 5)?;
    a.lsl_imm64(9, 9, 1)?;
    dput(a, 9, RowBytes)?;
    a.mul_reg64(9, 3, 5)?;
    a.lsl_imm64(9, 9, 1)?;
    dput(a, 9, QueryBytes)?;
    a.add_imm64(9, 31, 0)?;
    a.mov_imm64(10, u64::from(D_REGION) + 255)?;
    a.add_reg64(9, 9, 10)?;
    a.lsr_imm64(9, 9, 8)?;
    a.lsl_imm64(9, 9, 8)?;
    dput(a, 9, Region)?;
    a.mov_imm64(9, workspace)?;
    a.add_reg64(9, 20, 9)?;
    dput(a, 9, KeyStage)?;
    dget(a, 7, Product)?;
    a.mul_reg64(10, 5, 7)?;
    a.lsl_imm64(10, 10, 1)?;
    align(a, 10, 8)?;
    a.add_reg64(9, 9, 10)?;
    dput(a, 9, TransposedStage)?;
    a.add_reg64(9, 9, 10)?;
    dput(a, 9, WeightRows)?;
    dget(a, 1, Queries)?;
    dget(a, 8, Padded)?;
    a.mul_reg64(11, 1, 8)?;
    a.lsl_imm64(11, 11, 2)?;
    align(a, 11, 8)?;
    a.add_reg64(9, 9, 11)?;
    dput(a, 9, OffsetRows)?;
    a.add_reg64(9, 9, 11)?;
    dput(a, 9, Scores)?;
    a.mul_reg64(11, 1, 3)?;
    a.mul_reg64(11, 11, 7)?;
    a.lsl_imm64(12, 11, 2)?;
    align(a, 12, 8)?;
    a.add_reg64(9, 9, 12)?;
    dput(a, 9, Probabilities)?;
    // Value positions per stage (eight-position blocks), mask tokens per stage.
    dget(a, 9, RowBytes)?;
    a.mov_imm64(10, VALUE_STAGE)?;
    a.udiv_reg64(10, 10, 9)?;
    a.lsr_imm64(10, 10, 3)?;
    a.lsl_imm64(10, 10, 3)?;
    dput(a, 10, ValueChunk)?;
    // Mask tokens per chunk: their bytes and their FP32 weight rows fit the
    // stages.
    a.mov_imm64(10, WEIGHT_STAGE / 4)?;
    a.udiv_reg64(10, 10, 8)?;
    dput(a, 10, MaskChunk)?;
    dense_avail(a, copy)?;
    dzero(a, BatchIndex)?;
    a.bind(batches)?;
    dget(a, 9, BatchIndex)?;
    dget(a, 10, Batch)?;
    a.cmp_reg64(9, 10)?;
    a.b_cond(Condition::Cs, finished)?;
    dense_batch(a, copy, indexed, matmul, softmax, stage_images, failed)?;
    dget(a, 9, BatchIndex)?;
    a.add_imm64(9, 9, 1)?;
    dput(a, 9, BatchIndex)?;
    a.b(batches)?;
    a.bind(finished)?;
    a.dsb_sy();
    a.mov_imm64(0, 0)?;
    a.bind(failed)?;
    leave(a, DENSE_FRAME, true)
}

/// One batch row of the dense path: stages, QK, softmax, uniform rows, PV.
fn dense_batch(a: &mut RngdAssembler, copy: Label, indexed: Label, matmul: Label, softmax: Label,
    stage_images: Label, failed: Label)
    -> Result<(), String> {
    use Dense::*;
    dget(a, 9, BatchIndex)?;
    dget(a, 10, Queries)?;
    a.mul_reg64(9, 9, 10)?;
    for (base, bytes, row) in [(Key, RowBytes, KeyRow), (Value, RowBytes, ValueRow),
        (Query, QueryBytes, QueryRow), (Output, QueryBytes, OutputRow), (Mask, Attention, MaskRow)] {
        dget(a, 10, bytes)?;
        a.mul_reg64(10, 9, 10)?;
        dget(a, 11, base)?;
        a.add_reg64(10, 11, 10)?;
        dput(a, 10, row)?;
    }
    phase_start(a)?;
    let (keyed, valued) = (a.label(), a.label());
    dense_stage(a, stage_images)?;
    dget(a, 9, Staged)?;
    branch_nonzero(a, 9, keyed)?;
    dense_keys(a, copy, indexed)?;
    a.bind(keyed)?;
    phase_stop(a, 15)?;
    dense_mask(a, copy)?;
    phase_stop(a, 16)?;
    dget(a, 9, Staged)?;
    branch_nonzero(a, 9, valued)?;
    dense_values(a, copy, indexed)?;
    a.bind(valued)?;
    phase_stop(a, 17)?;
    // S[Q·QH, w] = Q[Q·QH, H] · K[w, H]ᵀ in FP32.
    a.mov_imm64(9, 0)?;
    for (local, register) in [(QueryRow, 10_u8), (KeyStage, 11), (Scores, 12)] {
        dget(a, register, local)?;
        a.sub_reg64(register, register, 20)?;
    }
    dget(a, 13, Queries)?;
    dget(a, 14, QueryHeads)?;
    a.mul_reg64(13, 13, 14)?;
    dget(a, 14, Product)?;
    dget(a, 15, HeadWidth)?;
    a.mov_reg64(16, 15)?;
    a.mov_reg64(17, 15)?;
    a.bl(matmul)?;
    branch_nonzero(a, 0, failed)?;
    phase_stop(a, 12)?;
    // BF16 probabilities in each row's KV block, from a register file in
    // the frame.
    a.add_imm64(1, 31, 0)?;
    a.mov_imm64(2, u64::from(D_FILE))?;
    a.add_reg64(1, 1, 2)?;
    for (index, local, address) in [(0_u32, Scores, true), (1, WeightRows, true),
        (2, OffsetRows, true), (3, Probabilities, true), (4, Queries, false),
        (5, QueryHeads, false), (6, KvHeads, false), (7, Padded, false)] {
        dget(a, 2, local)?;
        if address { a.sub_reg64(2, 2, 20)?; }
        a.store(Width::Dword, 2, 1, index * 8)?;
    }
    a.mov_reg64(19, 1)?;
    a.bl(softmax)?;
    a.load(Width::Dword, 19, 31, 0)?;
    branch_nonzero(a, 0, failed)?;
    phase_stop(a, 13)?;
    dense_uniform(a, copy)?;
    // out[Q·QH, H] = P[Q·QH, w] · Vᵀ[H, w], rounded to BF16.
    a.mov_imm64(9, 1)?;
    for (local, register) in [(Probabilities, 10_u8), (TransposedStage, 11), (OutputRow, 12)] {
        dget(a, register, local)?;
        a.sub_reg64(register, register, 20)?;
    }
    dget(a, 13, Queries)?;
    dget(a, 14, QueryHeads)?;
    a.mul_reg64(13, 13, 14)?;
    dget(a, 14, HeadWidth)?;
    dget(a, 15, Product)?;
    a.mov_reg64(16, 15)?;
    a.mov_reg64(17, 15)?;
    a.bl(matmul)?;
    branch_nonzero(a, 0, failed)?;
    phase_stop(a, 14)
}

/// Availability bytes of the padded key positions: for a gathered call, the
/// key and value gather lists move to the frame (32-byte aligned supersets)
/// and a position is available (0xff) when both its slots are non-negative;
/// every position below A of a call with prefix 0 is available.
/// Positions from A on hold 0.
fn dense_avail(a: &mut RngdAssembler, copy: Label) -> Result<(), String> {
    use Dense::*;
    let (staged, zero, entries, ones, done) = (a.label(), a.label(), a.label(), a.label(), a.label());
    dget(a, 9, Gathered)?;
    branch_zero(a, 9, staged)?;
    for (base, indices, area) in [(KeyGather, KeyIndices, D_GATHER),
        (ValueGather, ValueIndices, D_GATHER + GATHER_STAGE)] {
        dget(a, 10, base)?;
        a.mov_imm64(12, 31)?;
        a.and_reg64(16, 10, 12)?;
        a.sub_reg64(10, 10, 16)?;
        dget(a, 11, Prefix)?;
        a.lsl_imm64(11, 11, 2)?;
        a.add_reg64(11, 11, 16)?;
        align(a, 11, 5)?;
        a.add_imm64(9, 31, 0)?;
        a.mov_imm64(12, u64::from(area) + 31)?;
        a.add_reg64(9, 9, 12)?;
        a.lsr_imm64(9, 9, 5)?;
        a.lsl_imm64(9, 9, 5)?;
        a.add_reg64(12, 9, 16)?;
        dput(a, 12, indices)?;
        crate::compiler::native_core::call_copy(a, copy)?;
    }
    a.bind(staged)?;
    a.add_imm64(2, 31, 0)?;
    a.mov_imm64(5, u64::from(D_AVAIL))?;
    a.add_reg64(2, 2, 5)?;
    a.mov_reg64(6, 2)?;
    a.mov_imm64(3, u64::from(PADDED_POSITIONS) / 16)?;
    a.bind(zero)?;
    store_xx_post(a, 31, 31, 6, 16)?;
    count_down(a, 3, zero)?;
    // X0 key slots, X1 value slots, X2 availability bytes, X3 positions, X4 p;
    // the gathered prefix's positions read the slot lists, the current rows
    // past the prefix are available.
    dget(a, 3, Attention)?;
    a.mov_imm64(4, 0)?;
    a.mov_imm64(8, 0xff)?;
    dget(a, 9, Gathered)?;
    branch_zero(a, 9, ones)?;
    dget(a, 0, KeyIndices)?;
    dget(a, 1, ValueIndices)?;
    a.bind(entries)?;
    dget(a, 9, Prefix)?;
    a.cmp_reg64(4, 9)?;
    a.b_cond(Condition::Cs, ones)?;
    load_index(a, 5, 0, 4);
    load_index(a, 6, 1, 4);
    a.orr_reg64(7, 5, 6)?;
    a.cmp_imm64(7, 0)?;
    a.csel64(7, 8, 31, Condition::Ge)?;
    a.add_reg64(5, 2, 4)?;
    a.store(Width::Byte, 7, 5, 0)?;
    a.add_imm64(4, 4, 1)?;
    a.b(entries)?;
    a.bind(ones)?;
    a.cmp_reg64(4, 3)?;
    a.b_cond(Condition::Cs, done)?;
    a.add_reg64(5, 2, 4)?;
    a.store(Width::Byte, 8, 5, 0)?;
    a.add_imm64(4, 4, 1)?;
    a.b(ones)?;
    a.bind(done)
}

/// Rows of the cache at gathered slots into the frame: X15 destination, X16
/// cache, X17 slot list, X14 rows, X0 row bytes. Runs of consecutive slots
/// move with one copy; the other rows with slots (descending runs, repeated
/// or scattered slots) move up to 32 at a time in one source-indirect
/// transfer (`indexed`, [`crate::compiler::native_copy::emit_indexed_rows`]), row by
/// row when the routine returns rows; a negative slot writes a +0 row.
/// Uses X1..X5, X9..X13.
fn gather_rows(a: &mut RngdAssembler, copy: Label, indexed: Label) -> Result<(), String> {
    let (next, done, run, run_done, zero_row, zero) =
        (a.label(), a.label(), a.label(), a.label(), a.label(), a.label());
    let (group, take, grouped, singles, advanced, ascending) =
        (a.label(), a.label(), a.label(), a.label(), a.label(), a.label());
    a.mov_imm64(13, 0)?;
    a.bind(next)?;
    a.cmp_reg64(13, 14)?;
    a.b_cond(Condition::Cs, done)?;
    load_index(a, 1, 17, 13);
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Lt, zero_row)?;
    // A row whose successor continues its slot by one opens a run copy.
    a.add_imm64(3, 13, 1)?;
    a.cmp_reg64(3, 14)?;
    a.b_cond(Condition::Cs, ascending)?;
    load_index(a, 4, 17, 3);
    a.add_imm64(5, 1, 1)?;
    a.cmp_reg64(4, 5)?;
    a.b_cond(Condition::Eq, ascending)?;
    // X2 = group rows: rows on while the slot is non-negative, the group
    // holds fewer than 32 rows and the row's successor continues no slot.
    a.mov_imm64(2, 1)?;
    a.bind(group)?;
    a.add_reg64(3, 13, 2)?;
    a.cmp_reg64(3, 14)?;
    a.b_cond(Condition::Cs, grouped)?;
    a.cmp_imm64(2, 32)?;
    a.b_cond(Condition::Cs, grouped)?;
    load_index(a, 4, 17, 3);
    a.cmp_imm64(4, 0)?;
    a.b_cond(Condition::Lt, grouped)?;
    a.add_imm64(5, 3, 1)?;
    a.cmp_reg64(5, 14)?;
    a.b_cond(Condition::Cs, take)?;
    load_index(a, 5, 17, 5);
    a.add_imm64(12, 4, 1)?;
    a.cmp_reg64(5, 12)?;
    a.b_cond(Condition::Eq, grouped)?;
    a.bind(take)?;
    a.add_imm64(2, 2, 1)?;
    a.b(group)?;
    a.bind(grouped)?;
    a.cmp_imm64(2, 1)?;
    a.b_cond(Condition::Eq, ascending)?;
    // X9 destination rows, X10 cache, X11 rows, X12 row bytes, X13 the
    // group's slots; the routine keeps X4 (the row index).
    a.mul_reg64(9, 13, 0)?;
    a.add_reg64(9, 15, 9)?;
    a.mov_reg64(10, 16)?;
    a.mov_reg64(11, 2)?;
    a.mov_reg64(12, 0)?;
    a.mov_reg64(4, 13)?;
    a.lsl_imm64(13, 4, 2)?;
    a.add_reg64(13, 17, 13)?;
    a.bl(indexed)?;
    a.mov_reg64(13, 4)?;
    branch_zero(a, 11, advanced)?;
    // Row by row: X3 counts the group's rows.
    a.mov_imm64(3, 0)?;
    a.bind(singles)?;
    a.cmp_reg64(3, 2)?;
    a.b_cond(Condition::Cs, advanced)?;
    a.add_reg64(5, 13, 3)?;
    load_index(a, 1, 17, 5);
    a.mul_reg64(9, 5, 0)?;
    a.add_reg64(9, 15, 9)?;
    a.mul_reg64(10, 1, 0)?;
    a.add_reg64(10, 16, 10)?;
    a.mov_reg64(11, 0)?;
    crate::compiler::native_core::call_copy(a, copy)?;
    a.add_imm64(3, 3, 1)?;
    a.b(singles)?;
    a.bind(advanced)?;
    a.add_reg64(13, 13, 2)?;
    a.b(next)?;
    a.bind(ascending)?;
    a.mov_imm64(2, 1)?;
    a.bind(run)?;
    a.add_reg64(3, 13, 2)?;
    a.cmp_reg64(3, 14)?;
    a.b_cond(Condition::Cs, run_done)?;
    load_index(a, 4, 17, 3);
    a.add_reg64(5, 1, 2)?;
    a.cmp_reg64(4, 5)?;
    a.b_cond(Condition::Ne, run_done)?;
    a.add_imm64(2, 2, 1)?;
    a.b(run)?;
    a.bind(run_done)?;
    a.mul_reg64(9, 13, 0)?;
    a.add_reg64(9, 15, 9)?;
    a.mul_reg64(10, 1, 0)?;
    a.add_reg64(10, 16, 10)?;
    a.mul_reg64(11, 2, 0)?;
    a.add_reg64(13, 13, 2)?;
    crate::compiler::native_core::call_copy(a, copy)?;
    a.b(next)?;
    a.bind(zero_row)?;
    a.mul_reg64(9, 13, 0)?;
    a.add_reg64(9, 15, 9)?;
    a.add_reg64(10, 9, 0)?;
    a.bind(zero)?;
    store_xx_post(a, 31, 31, 9, 16)?;
    a.cmp_reg64(9, 10)?;
    a.b_cond(Condition::Cc, zero)?;
    a.add_imm64(13, 13, 1)?;
    a.b(next)?;
    a.bind(done)
}

/// Keys `[A, KV, H]` into the key stage as `[KV, A', H]`: the A key rows move
/// to the transposed area of the frame with one copy (a gathered call reads
/// them at their cache slots, runs of slots one copy each), the core gathers KV
/// head g's head rows into the value area, +0 rows fill positions A..A',
/// and one copy puts the A' rows at stage row g·A' (one copy of all KV
/// heads when their `[KV, A', H]` rows fit the value area). The +0 rows give finite
/// scores, which the weights and offsets of positions past A turn into the
/// floor; stale stage bytes there read as infinite or NaN scores take the
/// probabilities of every position of their token.
fn dense_keys(a: &mut RngdAssembler, copy: Label, indexed: Label) -> Result<(), String> {
    use Dense::*;
    let (heads, done, rows, rows_done, words) = (a.label(), a.label(), a.label(), a.label(), a.label());
    let (gathered, staged) = (a.label(), a.label());
    dget(a, 9, Gathered)?;
    branch_nonzero(a, 9, gathered)?;
    region(a, 9, 12, R_TRANSPOSED)?;
    dget(a, 10, KeyRow)?;
    dget(a, 11, Attention)?;
    dget(a, 12, RowBytes)?;
    a.mul_reg64(11, 11, 12)?;
    crate::compiler::native_core::call_copy(a, copy)?;
    a.b(staged)?;
    a.bind(gathered)?;
    region(a, 15, 12, R_TRANSPOSED)?;
    dget(a, 16, KeyCache)?;
    dget(a, 17, KeyIndices)?;
    dget(a, 14, Prefix)?;
    dget(a, 0, RowBytes)?;
    gather_rows(a, copy, indexed)?;
    // The current rows past the prefix follow it with one copy.
    dget(a, 13, Prefix)?;
    dget(a, 11, Attention)?;
    a.sub_reg64(11, 11, 13)?;
    branch_zero(a, 11, staged)?;
    dget(a, 12, RowBytes)?;
    a.mul_reg64(11, 11, 12)?;
    a.mul_reg64(13, 13, 12)?;
    region(a, 9, 12, R_TRANSPOSED)?;
    a.add_reg64(9, 9, 13)?;
    dget(a, 10, KeyRow)?;
    crate::compiler::native_core::call_copy(a, copy)?;
    a.bind(staged)?;
    // Merged = KV · A' · head bytes within the value area.
    dget(a, 9, KvHeads)?;
    dget(a, 10, Padded)?;
    a.mul_reg64(9, 9, 10)?;
    dget(a, 10, HeadWidth)?;
    a.mul_reg64(9, 9, 10)?;
    a.lsl_imm64(9, 9, 1)?;
    a.mov_imm64(10, VALUE_STAGE)?;
    a.cmp_reg64(9, 10)?;
    a.mov_imm64(10, 1)?;
    a.csel64(9, 10, 31, Condition::Ls)?;
    dput(a, 9, Merged)?;
    dzero(a, Token)?;
    a.bind(heads)?;
    dget(a, 13, Token)?;
    dget(a, 14, KvHeads)?;
    a.cmp_reg64(13, 14)?;
    a.b_cond(Condition::Cs, done)?;
    // X0 source row of head g, X1 destination row (head g's stage rows in a
    // merged value area), X2 rows left, X3 head bytes, X4 key row bytes.
    dget(a, 3, HeadWidth)?;
    a.lsl_imm64(3, 3, 1)?;
    dget(a, 4, RowBytes)?;
    region(a, 0, 12, R_TRANSPOSED)?;
    a.mul_reg64(5, 13, 3)?;
    a.add_reg64(0, 0, 5)?;
    region(a, 1, 12, R_VALUES)?;
    dget(a, 5, Padded)?;
    a.mul_reg64(5, 5, 13)?;
    a.mul_reg64(5, 5, 3)?;
    dget(a, 6, Merged)?;
    a.cmp_imm64(6, 0)?;
    a.csel64(5, 5, 31, Condition::Ne)?;
    a.add_reg64(1, 1, 5)?;
    dget(a, 2, Attention)?;
    a.bind(rows)?;
    branch_zero(a, 2, rows_done)?;
    a.mov_reg64(5, 0)?;
    a.mov_reg64(6, 1)?;
    a.mov_reg64(7, 3)?;
    a.bind(words)?;
    load_qq_post(a, 0, 1, 5, 32)?;
    store_qq_post(a, 0, 1, 6, 32)?;
    a.sub_imm64(7, 7, 32)?;
    branch_nonzero(a, 7, words)?;
    a.add_reg64(0, 0, 4)?;
    a.add_reg64(1, 1, 3)?;
    a.sub_imm64(2, 2, 1)?;
    a.b(rows)?;
    a.bind(rows_done)?;
    // +0 head rows for positions A..A' (whole 16-byte pieces).
    let (zero, zeroed) = (a.label(), a.label());
    dget(a, 2, Padded)?;
    dget(a, 5, Attention)?;
    a.sub_reg64(2, 2, 5)?;
    a.mul_reg64(2, 2, 3)?;
    a.bind(zero)?;
    branch_zero(a, 2, zeroed)?;
    store_xx_post(a, 31, 31, 1, 16)?;
    a.sub_imm64(2, 2, 16)?;
    a.b(zero)?;
    a.bind(zeroed)?;
    let head_next = a.label();
    dget(a, 6, Merged)?;
    branch_nonzero(a, 6, head_next)?;
    // Stage rows g·A' on: A' head rows.
    dget(a, 9, Padded)?;
    a.mul_reg64(9, 9, 13)?;
    a.mul_reg64(9, 9, 3)?;
    dget(a, 10, KeyStage)?;
    a.add_reg64(9, 9, 10)?;
    region(a, 10, 12, R_VALUES)?;
    dget(a, 11, Padded)?;
    a.mul_reg64(11, 11, 3)?;
    crate::compiler::native_core::call_copy(a, copy)?;
    a.bind(head_next)?;
    dget(a, 13, Token)?;
    a.add_imm64(13, 13, 1)?;
    dput(a, 13, Token)?;
    a.b(heads)?;
    a.bind(done)?;
    // A merged value area moves to the key stage with one copy.
    let finished = a.label();
    dget(a, 9, Merged)?;
    branch_zero(a, 9, finished)?;
    dget(a, 9, KeyStage)?;
    region(a, 10, 12, R_VALUES)?;
    dget(a, 11, KvHeads)?;
    dget(a, 12, Padded)?;
    a.mul_reg64(11, 11, 12)?;
    dget(a, 12, HeadWidth)?;
    a.mul_reg64(11, 11, 12)?;
    a.lsl_imm64(11, 11, 1)?;
    crate::compiler::native_core::call_copy(a, copy)?;
    a.bind(finished)
}

/// Offsets in the staging batch's data: the SRAM page table, then one
/// transposition Main per [`VALUE_WIDTHS`] width.
const STAGE_MAINS: usize = 128;
const STAGE_MAIN_STEP: usize = 1536;

/// Keys and values of a call with A' among [`VALUE_WIDTHS`] in one TUC
/// batch, where the rows are TRANSPOSE_ROW bytes and the stages and row
/// sources sit on 256-byte boundaries. Key rows land in the key stage
/// `[KV, A', H]` and its +0 rows A..A' come from a +0 block; value rows and
/// their +0 rows go to the transposing slice, whose vector unit writes `Vᵀ`
/// (row `g·H + c`, A' positions), and one transfer moves those rows into the
/// transposed stage `Vᵀ[c, g·A' + p]`. A call with prefix 0 moves its key
/// and value rows with one transfer each; a call reading its positions
/// through the gather lists moves each run of up to 32 positions with one
/// source-indirect transfer per list (byte deltas `slot · row bytes`, both
/// KV heads of a key row as two fragments), where every slot is a cache row.
/// `Staged` = 1 when the batch ran, else 0 for the core stages. Uses X1..X26.
fn dense_stage(a: &mut RngdAssembler, images: Label) -> Result<(), String> {
    use Dense::*;
    let (done, expired, filled) = (a.label(), a.label(), a.label());
    dzero(a, Staged)?;
    dget(a, 9, RowBytes)?;
    a.cmp_imm64(9, TRANSPOSE_ROW as u16)?;
    a.b_cond(Condition::Ne, done)?;
    // X1 = A, X2 = A', X3 = head bytes, X4 = the width's Main index.
    dget(a, 1, Attention)?;
    dget(a, 2, Padded)?;
    dget(a, 3, HeadWidth)?;
    a.lsl_imm64(3, 3, 1)?;
    a.mov_imm64(4, 0)?;
    a.cmp_imm64(2, VALUE_WIDTHS[0] as u16)?;
    let width = a.label();
    a.b_cond(Condition::Eq, width)?;
    a.mov_imm64(4, 1)?;
    a.cmp_imm64(2, VALUE_WIDTHS[1] as u16)?;
    a.b_cond(Condition::Ne, done)?;
    a.bind(width)?;
    // X5/X6: the key and value row sources (the rows of a call with prefix
    // 0, the caches of a gathered call), X7 key stage, X8 transposed stage.
    let (fresh, sourced) = (a.label(), a.label());
    dget(a, 9, Gathered)?;
    branch_zero(a, 9, fresh)?;
    dget(a, 9, Prefix)?;
    a.cmp_reg64(9, 1)?;
    a.b_cond(Condition::Ne, done)?;
    dget(a, 5, KeyCache)?;
    dget(a, 6, ValueCache)?;
    a.b(sourced)?;
    a.bind(fresh)?;
    dget(a, 5, KeyRow)?;
    dget(a, 6, ValueRow)?;
    a.bind(sourced)?;
    dget(a, 7, KeyStage)?;
    dget(a, 8, TransposedStage)?;
    a.orr_reg64(9, 5, 6)?;
    a.orr_reg64(9, 9, 7)?;
    a.orr_reg64(9, 9, 8)?;
    a.mov_imm64(10, 255)?;
    a.and_reg64(9, 9, 10)?;
    branch_nonzero(a, 9, done)?;
    // X22: eleven descriptors (keys 0..3, values 4..7, key +0 rows 8, value
    // +0 rows 9, transposed rows 10) at the mask input area and a +0 block
    // past them (X21); X23: the transposing slice.
    region(a, 22, 9, R_MASK_IN)?;
    a.add_imm64(21, 22, 2816)?;
    a.mov_reg64(9, 22)?;
    for _ in 0..192 {
        a.emit_word(0xa881_7c1f | (9 << 5)); // stp xzr, xzr, [x9], #16
    }
    a.mov_imm64(23, crate::compiler::native_matmul::PASS_SLICE_WINDOW
        + TRANSPOSE_SLICE * crate::compiler::native_matmul::PASS_SLICE_STRIDE)?;
    a.mov_imm64(16, 1)?;
    a.mov_imm64(17, 0)?;
    // X10 = A' − A, X11 = A'·head bytes, X12 = row bytes, X13 = KV, X24 the
    // value rows in the transposing slice.
    a.sub_reg64(10, 2, 1)?;
    a.mul_reg64(11, 2, 3)?;
    a.mov_imm64(12, TRANSPOSE_ROW)?;
    dget(a, 13, KvHeads)?;
    a.mov_imm64(24, u64::from(TRANSPOSE_IN))?;
    a.add_reg64(24, 23, 24)?;
    // Operand words at D_FLAGS + 8·d (descriptor d | tag << 40, or the
    // empty slot); the batch reads them from the frame.
    let operand = |a: &mut RngdAssembler, index: u32, register: u8| -> Result<(), String> {
        a.store(Width::Dword, register, 31, D_FLAGS + 8 * index)
    };
    let tagged = |a: &mut RngdAssembler, index: u32| -> Result<(), String> {
        a.add_imm64(9, 22, (256 * index) as u16)?;
        a.mov_imm64(26, u64::from(STAGE_TAG + index as u16) << 40)?;
        a.orr_reg64(9, 9, 26)?;
        operand(a, index, 9)
    };
    a.mov_imm64(25, 0xffff_ffff)?;
    for index in 0..STAGE_DESCRIPTORS {
        operand(a, index, 25)?;
    }
    let gathered = a.label();
    dget(a, 9, Gathered)?;
    branch_nonzero(a, 9, gathered)?;
    // Prefix 0: key rows [head bytes, A, KV] into the stage rows g·A' + p;
    // value rows into the transposing slice.
    a.store(Width::Dword, 5, 22, 0x10)?;
    a.store(Width::Dword, 7, 22, 0x18)?;
    endpoint(a, 0, 0x20, [1, 13, 16], [3, 12, 3, 17])?;
    endpoint(a, 0, 0x50, [1, 13, 16], [3, 3, 11, 17])?;
    tagged(a, 0)?;
    a.store(Width::Dword, 6, 22, 1024 + 0x10)?;
    a.store(Width::Dword, 24, 22, 1024 + 0x18)?;
    endpoint(a, 1024, 0x20, [1, 16, 16], [12, 12, 17, 17])?;
    endpoint(a, 1024, 0x50, [1, 16, 16], [12, 12, 17, 17])?;
    tagged(a, 4)?;
    a.b(filled)?;
    a.bind(gathered)?;
    // Gathered: run k of up to 32 positions from 32k, one source-indirect
    // transfer per list; X15 the run's rows.
    for k in 0..4_u32 {
        let next = a.label();
        a.mov_imm64(14, u64::from(32 * k))?;
        a.cmp_reg64(1, 14)?;
        a.b_cond(Condition::Ls, next)?;
        a.sub_reg64(15, 1, 14)?;
        a.mov_imm64(9, 32)?;
        a.cmp_reg64(15, 9)?;
        a.csel64(15, 15, 9, Condition::Cc)?;
        for (list, at, source) in [(KeyIndices, k, 5_u8), (ValueIndices, 4 + k, 6)] {
            let base = 256 * at;
            a.mov_imm64(9, 1)?;
            a.store(Width::Dword, 9, 22, base)?;
            a.mov_imm64(9, 2 | (1 << 32))?;
            a.store(Width::Dword, 9, 22, base + 0x08)?;
            a.store(Width::Dword, source, 22, base + 0x10)?;
            if at < 4 {
                // [head bytes, KV, rows]: destination stage rows from 32k.
                a.mul_reg64(9, 14, 3)?;
                a.add_reg64(9, 7, 9)?;
                a.store(Width::Dword, 9, 22, base + 0x18)?;
                endpoint(a, base, 0x20, [13, 15, 16], [3, 3, 17, 17])?;
                endpoint(a, base, 0x50, [13, 15, 16], [3, 11, 3, 17])?;
            } else {
                // [row bytes, 1, rows]: the transposing slice rows from 32k.
                a.mul_reg64(9, 14, 12)?;
                a.add_reg64(9, 24, 9)?;
                a.store(Width::Dword, 9, 22, base + 0x18)?;
                endpoint(a, base, 0x20, [16, 15, 16], [12, 12, 17, 17])?;
                endpoint(a, base, 0x50, [16, 15, 16], [12, 12, 12, 17])?;
            }
            // Tail word i = slot · row bytes for positions 32k + i; a
            // negative slot or a delta past i32 leaves the call to the core.
            let (delta, deltas) = (a.label(), a.label());
            dget(a, 18, list)?;
            a.lsl_imm64(9, 14, 2)?;
            a.add_reg64(18, 18, 9)?;
            a.add_imm64(19, 22, (base + 0x80) as u16)?;
            a.mov_reg64(20, 15)?;
            a.mov_imm64(26, 0x7fff_ffff)?;
            a.bind(delta)?;
            branch_zero(a, 20, deltas)?;
            a.load(Width::Word, 9, 18, 0)?;
            a.lsr_imm64(10, 9, 31)?;
            branch_nonzero(a, 10, done)?;
            a.lsl_imm64(9, 9, 8)?;
            a.cmp_reg64(9, 26)?;
            a.b_cond(Condition::Hi, done)?;
            a.store(Width::Word, 9, 19, 0)?;
            a.add_imm64(18, 18, 4)?;
            a.add_imm64(19, 19, 4)?;
            a.sub_imm64(20, 20, 1)?;
            a.b(delta)?;
            a.bind(deltas)?;
            a.sub_reg64(10, 2, 1)?;
            tagged(a, at)?;
        }
        a.bind(next)?;
    }
    a.bind(filled)?;
    // 8: +0 key rows A..A' of each head; 9: the value rows' +0 rows A..A'.
    let unpadded = a.label();
    branch_zero(a, 10, unpadded)?;
    a.store(Width::Dword, 21, 22, 2048 + 0x10)?;
    a.mul_reg64(9, 1, 3)?;
    a.add_reg64(9, 7, 9)?;
    a.store(Width::Dword, 9, 22, 2048 + 0x18)?;
    endpoint(a, 2048, 0x20, [10, 13, 16], [3, 17, 17, 17])?;
    endpoint(a, 2048, 0x50, [10, 13, 16], [3, 3, 11, 17])?;
    tagged(a, 8)?;
    a.store(Width::Dword, 21, 22, 2304 + 0x10)?;
    a.mul_reg64(9, 1, 12)?;
    a.add_reg64(9, 24, 9)?;
    a.store(Width::Dword, 9, 22, 2304 + 0x18)?;
    endpoint(a, 2304, 0x20, [10, 16, 16], [12, 17, 17, 17])?;
    endpoint(a, 2304, 0x50, [10, 16, 16], [12, 12, 17, 17])?;
    tagged(a, 9)?;
    a.bind(unpadded)?;
    // 10: Vᵀ rows (2A' bytes) into the transposed stage: [2A', H, KV],
    // source strides [2A', H·2A'], destination [2w, 2A'].
    a.mov_imm64(9, u64::from(TRANSPOSE_OUT))?;
    a.add_reg64(9, 23, 9)?;
    a.store(Width::Dword, 9, 22, 2560 + 0x10)?;
    a.store(Width::Dword, 8, 22, 2560 + 0x18)?;
    a.lsl_imm64(14, 2, 1)?;
    dget(a, 15, HeadWidth)?;
    a.mul_reg64(18, 15, 14)?;
    dget(a, 19, Product)?;
    a.lsl_imm64(19, 19, 1)?;
    endpoint(a, 2560, 0x20, [15, 13, 16], [14, 14, 18, 17])?;
    endpoint(a, 2560, 0x50, [15, 13, 16], [14, 19, 14, 17])?;
    tagged(a, 10)?;
    a.dsb_sy();
    a.add_imm64(26, 22, 3072)?;
    lines(a, 22, 26, RngdAssembler::dc_cvac)?;
    a.dsb_sy();
    // X24 page table, X25 the width's transposition Main.
    a.adr(24, images)?;
    a.mov_imm64(26, STAGE_MAIN_STEP as u64)?;
    a.mul_reg64(25, 4, 26)?;
    a.add_reg64(25, 24, 25)?;
    a.add_imm64(25, 25, STAGE_MAINS as u16)?;
    a.mov_imm64(26, 0xff_1000_a500_0000)?;
    a.orr_reg64(25, 25, 26)?;
    a.mov_imm64(26, 0xff_0200_1000_0000)?;
    a.orr_reg64(24, 24, 26)?;
    let imm = TucOperand::Immediate;
    let empty = [imm(0); 4];
    let none = imm(0xffff_ffff);
    let op4 = TucCommand::registers(4, [0; 4], false)?;
    let dma = TucCommand::dma_w([0, 1, 2, 3])?;
    let move_d = |index: u32| (dma, [TucOperand::Stack(D_FLAGS + 8 * index), none, none, none]);
    let wait_d = |index: u32| (TucCommand::wait(false, 1, STAGE_TAG + index as u16), empty);
    let mut batch = vec![
        (TucCommand::imm_to_sfr(0, 1)?, [imm(0x0000_0001_00ff_0030), imm(0), imm(0), imm(0)]),
        (op4, [TucOperand::Register(24), imm(0), imm(0), imm(0)]),
        (TucCommand::imm_to_sfr(0, 128)?, [imm(0x0000_0001_00ff_0200), imm(0), imm(0), imm(0)]),
    ];
    batch.extend([4, 5, 6, 7, 9, 0, 1, 2, 3, 8].map(move_d));
    batch.push((op4, [TucOperand::Register(25), imm(0), imm(0), imm(0)]));
    batch.extend([4, 5, 6, 7, 9].map(wait_d));
    batch.extend([(TucCommand::execute(false, 0, 0x33), empty), (TucCommand::wait(false, 0, 0), empty)]);
    batch.push(move_d(10));
    batch.extend([0, 1, 2, 3, 8, 10].map(wait_d));
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(expired))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(&batch, 11, [12, 13, 14, 15], Some(expired))?;
    a.mov_imm64(9, 1)?;
    dput(a, 9, Staged)?;
    a.b(done)?;
    a.bind(expired)?;
    a.bind(done)
}

/// Descriptors and first DMA tag of [`dense_stage`]'s batch.
const STAGE_DESCRIPTORS: u32 = 11;
const STAGE_TAG: u16 = 20;

/// Weight and offset rows of the mask, token chunks through the frame:
/// sixteen positions a step, a position is enabled where its mask byte is
/// nonzero and its availability byte set (set below A only), and takes the
/// scale and +0, else +0 and the BF16 floor; a token with zero enabled
/// positions sets its flag byte.
fn dense_mask(a: &mut RngdAssembler, copy: Label) -> Result<(), String> {
    use Dense::*;
    let (chunks, done, rows, rows_done, step) = (a.label(), a.label(), a.label(), a.label(), a.label());
    dzero(a, Token)?;
    a.bind(chunks)?;
    dget(a, 13, Token)?;
    dget(a, 14, Queries)?;
    a.cmp_reg64(13, 14)?;
    a.b_cond(Condition::Cs, done)?;
    a.sub_reg64(14, 14, 13)?;
    dget(a, 15, MaskChunk)?;
    a.cmp_reg64(14, 15)?;
    a.csel64(14, 14, 15, Condition::Cc)?;
    dput(a, 14, Count)?;
    // The chunk's mask bytes as their 32-byte aligned superset.
    dget(a, 15, Attention)?;
    a.mul_reg64(10, 13, 15)?;
    dget(a, 11, MaskRow)?;
    a.add_reg64(10, 11, 10)?;
    a.mov_imm64(12, 31)?;
    a.and_reg64(16, 10, 12)?;
    a.sub_reg64(10, 10, 16)?;
    dput(a, 16, Shift)?;
    a.mul_reg64(11, 14, 15)?;
    a.add_reg64(11, 11, 16)?;
    align(a, 11, 5)?;
    region(a, 9, 12, R_MASK_IN)?;
    crate::compiler::native_core::call_copy(a, copy)?;
    // X0 mask row, X1 weights, X2 offsets, X3 flag byte, X4 A, X5 A', X6
    // tokens left.
    region(a, 0, 9, R_MASK_IN)?;
    dget(a, 9, Shift)?;
    a.add_reg64(0, 0, 9)?;
    region(a, 1, 9, R_TRANSPOSED)?;
    // A call of one chunk keeps its offset rows as far past the weight rows
    // as the workspace does (one copy moves both), others at WEIGHT_STAGE.
    let (split, placed) = (a.label(), a.label());
    dget(a, 9, Count)?;
    dget(a, 10, Queries)?;
    a.cmp_reg64(9, 10)?;
    a.b_cond(Condition::Ne, split)?;
    dget(a, 9, OffsetRows)?;
    dget(a, 10, WeightRows)?;
    a.sub_reg64(9, 9, 10)?;
    a.add_reg64(2, 1, 9)?;
    a.b(placed)?;
    a.bind(split)?;
    region(a, 2, 9, R_TRANSPOSED + WEIGHT_STAGE)?;
    a.bind(placed)?;
    a.add_imm64(3, 31, 0)?;
    a.mov_imm64(9, u64::from(D_FLAGS))?;
    a.add_reg64(3, 3, 9)?;
    dget(a, 9, Token)?;
    a.add_reg64(3, 3, 9)?;
    dget(a, 4, Attention)?;
    dget(a, 5, Padded)?;
    dget(a, 6, Count)?;
    dget(a, 9, Scale)?;
    splat(a, 16, 9);
    a.mov_imm64(9, BF16_FLOOR_BITS)?;
    splat(a, 17, 9);
    a.bind(rows)?;
    branch_zero(a, 6, rows_done)?;
    // X7 mask bytes, X8 availability bytes, X10 positions left; v26 gathers
    // the enabled bytes. The bytes past A read the next row's mask, which
    // the availability bytes clear.
    a.mov_reg64(7, 0)?;
    a.add_imm64(8, 31, 0)?;
    a.mov_imm64(9, u64::from(D_AVAIL))?;
    a.add_reg64(8, 8, 9)?;
    a.mov_reg64(10, 5)?;
    zero(a, 26);
    a.bind(step)?;
    load_q_post(a, 0, 7, 16);
    load_q_post(a, 1, 8, 16);
    a.emit_word(0x4e20_8c00); // cmtst v0.16b, v0.16b, v0.16b
    and16(a, 0, 0, 1);
    orr16(a, 26, 26, 0);
    a.emit_word(0x4e20_9801); // cmeq v1.16b, v0.16b, #0
    a.emit_word(0x0f08_a422); // sxtl v2.8h, v1.8b
    a.emit_word(0x4f08_a423); // sxtl2 v3.8h, v1.16b
    a.emit_word(0x0f10_a444); // sxtl v4.4s, v2.4h
    a.emit_word(0x4f10_a445); // sxtl2 v5.4s, v2.8h
    a.emit_word(0x0f10_a466); // sxtl v6.4s, v3.4h
    a.emit_word(0x4f10_a467); // sxtl2 v7.4s, v3.8h
    for lane in 0..4_u8 {
        a.emit_word(three(0x4e60_1c00, 18 + lane, 16, 4 + lane)); // bic: scale where enabled
        and16(a, 22 + lane, 17, 4 + lane); // floor where masked
    }
    store_qq_post(a, 18, 19, 1, 32)?;
    store_qq_post(a, 20, 21, 1, 32)?;
    store_qq_post(a, 22, 23, 2, 32)?;
    store_qq_post(a, 24, 25, 2, 32)?;
    a.sub_imm64(10, 10, 16)?;
    branch_nonzero(a, 10, step)?;
    a.emit_word(0x6e30_ab5a); // umaxv b26, v26.16b
    a.emit_word(0x0e01_3f4b); // umov w11, v26.b[0]
    a.mov_imm64(12, 1)?;
    a.cmp_imm64(11, 0)?;
    a.csel64(11, 12, 31, Condition::Eq)?;
    a.store(Width::Byte, 11, 3, 0)?;
    a.add_reg64(0, 0, 4)?;
    a.add_imm64(3, 3, 1)?;
    a.sub_imm64(6, 6, 1)?;
    a.b(rows)?;
    a.bind(rows_done)?;
    let (chunked, moved) = (a.label(), a.label());
    dget(a, 9, Count)?;
    dget(a, 10, Queries)?;
    a.cmp_reg64(9, 10)?;
    a.b_cond(Condition::Ne, chunked)?;
    // One chunk: weight rows, the gap and the offset rows with one copy.
    dget(a, 9, WeightRows)?;
    region(a, 10, 12, R_TRANSPOSED)?;
    dget(a, 11, OffsetRows)?;
    a.sub_reg64(11, 11, 9)?;
    dget(a, 12, Count)?;
    dget(a, 8, Padded)?;
    a.mul_reg64(12, 12, 8)?;
    a.lsl_imm64(12, 12, 2)?;
    a.add_reg64(11, 11, 12)?;
    crate::compiler::native_core::call_copy(a, copy)?;
    a.b(moved)?;
    a.bind(chunked)?;
    for (local, offset) in [(WeightRows, R_TRANSPOSED), (OffsetRows, R_TRANSPOSED + WEIGHT_STAGE)] {
        dget(a, 9, local)?;
        dget(a, 13, Token)?;
        dget(a, 8, Padded)?;
        a.mul_reg64(12, 13, 8)?;
        a.lsl_imm64(12, 12, 2)?;
        a.add_reg64(9, 9, 12)?;
        region(a, 10, 12, offset)?;
        dget(a, 11, Count)?;
        a.mul_reg64(11, 11, 8)?;
        a.lsl_imm64(11, 11, 2)?;
        crate::compiler::native_core::call_copy(a, copy)?;
    }
    a.bind(moved)?;
    dget(a, 13, Token)?;
    dget(a, 14, Count)?;
    a.add_reg64(13, 13, 14)?;
    dput(a, 13, Token)?;
    a.b(chunks)?;
    a.bind(done)
}

/// Values transposed into the workspace: `Vᵀ[c, g·A' + p] = V[p, g, c]` for
/// p < A (a gathered call reads the rows at their cache slots, +0 at a
/// negative slot) and +0 for A ≤ p < A'. Position chunks pass through the value stage
/// and land in the transposed stage, which moves to the workspace once.
fn dense_values(a: &mut RngdAssembler, copy: Label, indexed: Label) -> Result<(), String> {
    use Dense::*;
    let (chunks, done, copied, zero, zeroed) = (a.label(), a.label(), a.label(), a.label(), a.label());
    dzero(a, Token)?;
    a.bind(chunks)?;
    dget(a, 13, Token)?;
    dget(a, 8, Padded)?;
    a.cmp_reg64(13, 8)?;
    a.b_cond(Condition::Cs, done)?;
    a.sub_reg64(14, 8, 13)?;
    dget(a, 15, ValueChunk)?;
    a.cmp_reg64(14, 15)?;
    a.csel64(14, 14, 15, Condition::Cc)?;
    dput(a, 14, Count)?;
    // Valid rows: min(max(A - p0, 0), n).
    dget(a, 15, Attention)?;
    a.cmp_reg64(15, 13)?;
    a.csel64(15, 15, 13, Condition::Hi)?;
    a.sub_reg64(15, 15, 13)?;
    a.cmp_reg64(15, 14)?;
    a.csel64(15, 15, 14, Condition::Cc)?;
    dput(a, 15, Valid)?;
    branch_zero(a, 15, copied)?;
    let gathered = a.label();
    dget(a, 9, Gathered)?;
    branch_nonzero(a, 9, gathered)?;
    dget(a, 12, RowBytes)?;
    a.mul_reg64(10, 13, 12)?;
    dget(a, 11, ValueRow)?;
    a.add_reg64(10, 11, 10)?;
    a.mul_reg64(11, 15, 12)?;
    region(a, 9, 12, R_VALUES)?;
    crate::compiler::native_core::call_copy(a, copy)?;
    a.b(copied)?;
    a.bind(gathered)?;
    // Positions p0 .. min(prefix, p0 + valid) through the value slots, the
    // rest of the valid rows from the current value rows.
    let current = a.label();
    dget(a, 14, Prefix)?;
    a.cmp_reg64(14, 13)?;
    a.csel64(14, 14, 13, Condition::Hi)?;
    a.sub_reg64(14, 14, 13)?;
    dget(a, 15, Valid)?;
    a.cmp_reg64(14, 15)?;
    a.csel64(14, 14, 15, Condition::Cc)?;
    dput(a, 14, Taken)?;
    branch_zero(a, 14, current)?;
    region(a, 15, 12, R_VALUES)?;
    dget(a, 16, ValueCache)?;
    dget(a, 17, ValueIndices)?;
    a.lsl_imm64(9, 13, 2)?;
    a.add_reg64(17, 17, 9)?;
    dget(a, 0, RowBytes)?;
    gather_rows(a, copy, indexed)?;
    a.bind(current)?;
    // X13 p0, X14 gathered rows, X15 valid rows: rows gathered .. valid
    // copy current rows p0 + gathered − prefix on.
    dget(a, 13, Token)?;
    dget(a, 14, Taken)?;
    dget(a, 15, Valid)?;
    a.sub_reg64(11, 15, 14)?;
    branch_zero(a, 11, copied)?;
    dget(a, 12, RowBytes)?;
    a.mul_reg64(11, 11, 12)?;
    region(a, 9, 10, R_VALUES)?;
    a.mul_reg64(10, 14, 12)?;
    a.add_reg64(9, 9, 10)?;
    a.add_reg64(10, 13, 14)?;
    dget(a, 16, Prefix)?;
    a.sub_reg64(10, 10, 16)?;
    a.mul_reg64(10, 10, 12)?;
    dget(a, 16, ValueRow)?;
    a.add_reg64(10, 16, 10)?;
    crate::compiler::native_core::call_copy(a, copy)?;
    a.bind(copied)?;
    // Rows [valid, n) of the value stage hold +0.
    region(a, 9, 10, R_VALUES)?;
    dget(a, 12, RowBytes)?;
    dget(a, 15, Valid)?;
    dget(a, 14, Count)?;
    a.mul_reg64(10, 15, 12)?;
    a.add_reg64(10, 9, 10)?;
    a.mul_reg64(11, 14, 12)?;
    a.add_reg64(11, 9, 11)?;
    a.bind(zero)?;
    a.cmp_reg64(10, 11)?;
    a.b_cond(Condition::Cs, zeroed)?;
    store_xx_post(a, 31, 31, 10, 16)?;
    a.b(zero)?;
    a.bind(zeroed)?;
    dense_transpose(a)?;
    dget(a, 13, Token)?;
    dget(a, 14, Count)?;
    a.add_reg64(13, 13, 14)?;
    dput(a, 13, Token)?;
    a.b(chunks)?;
    a.bind(done)?;
    dget(a, 9, TransposedStage)?;
    region(a, 10, 11, R_TRANSPOSED)?;
    dget(a, 11, HeadWidth)?;
    dget(a, 12, Product)?;
    a.mul_reg64(11, 11, 12)?;
    a.lsl_imm64(11, 11, 1)?;
    crate::compiler::native_core::call_copy(a, copy)
}

/// Eight-by-eight TRN blocks of the staged value rows of positions
/// `Token .. Token + Count` into the transposed stage. Uses X0..X10,
/// X13..X17; v0..v7, v16..v31.
fn dense_transpose(a: &mut RngdAssembler) -> Result<(), String> {
    use Dense::*;
    let (heads, positions, columns, head_next, position_next, done) =
        (a.label(), a.label(), a.label(), a.label(), a.label(), a.label());
    dget(a, 2, RowBytes)?;
    dget(a, 3, Product)?;
    a.lsl_imm64(3, 3, 1)?;
    dget(a, 8, HeadWidth)?;
    dget(a, 13, KvHeads)?;
    dget(a, 14, Count)?;
    a.mov_imm64(5, 0)?;
    a.bind(heads)?;
    a.cmp_reg64(5, 13)?;
    a.b_cond(Condition::Cs, done)?;
    a.mov_imm64(6, 0)?;
    a.bind(positions)?;
    a.cmp_reg64(6, 14)?;
    a.b_cond(Condition::Cs, head_next)?;
    // The next position block's lines of this head start their fills while
    // this block transposes: X9 = value stage + (pb + 8)·row bytes + g·H·2.
    region(a, 9, 15, R_VALUES)?;
    a.add_imm64(10, 6, 8)?;
    a.mul_reg64(10, 10, 2)?;
    a.add_reg64(9, 9, 10)?;
    a.mul_reg64(10, 5, 8)?;
    a.lsl_imm64(10, 10, 1)?;
    a.add_reg64(9, 9, 10)?;
    for _ in 0..8 {
        a.emit_word(0xf980_0000 | (9 << 5)); // prfm pldl1keep, [x9]
        a.emit_word(0xf980_0000 | (8 << 10) | (9 << 5)); // prfm pldl1keep, [x9, #64]
        a.add_reg64(9, 9, 2)?;
    }
    a.mov_imm64(7, 0)?;
    a.bind(columns)?;
    a.cmp_reg64(7, 8)?;
    a.b_cond(Condition::Cs, position_next)?;
    // X0 = value stage + pb·row bytes + (g·H + cb)·2.
    region(a, 0, 15, R_VALUES)?;
    a.mul_reg64(15, 6, 2)?;
    a.add_reg64(0, 0, 15)?;
    a.mul_reg64(15, 5, 8)?;
    a.add_reg64(15, 15, 7)?;
    a.lsl_imm64(15, 15, 1)?;
    a.add_reg64(0, 0, 15)?;
    // X1 = transposed stage + cb·w·2 + (g·A' + p0 + pb)·2.
    region(a, 1, 15, R_TRANSPOSED)?;
    a.mul_reg64(15, 7, 3)?;
    a.add_reg64(1, 1, 15)?;
    dget(a, 16, Padded)?;
    a.mul_reg64(15, 5, 16)?;
    dget(a, 16, Token)?;
    a.add_reg64(15, 15, 16)?;
    a.add_reg64(15, 15, 6)?;
    a.lsl_imm64(15, 15, 1)?;
    a.add_reg64(1, 1, 15)?;
    a.mov_reg64(4, 0)?;
    for row in 0..8_u32 {
        a.emit_word(0x3dc0_0080 | row); // ldr qR, [x4]
        a.add_reg64(4, 4, 2)?;
    }
    transpose8(a);
    a.mov_reg64(4, 1)?;
    for column in 0..8_u32 {
        a.emit_word(0x3d80_0080 | column); // str qC, [x4]
        a.add_reg64(4, 4, 3)?;
    }
    a.add_imm64(7, 7, 8)?;
    a.b(columns)?;
    a.bind(position_next)?;
    a.add_imm64(6, 6, 8)?;
    a.b(positions)?;
    a.bind(head_next)?;
    a.add_imm64(5, 5, 1)?;
    a.b(heads)?;
    a.bind(done)
}

/// Tokens with zero enabled positions take the source's uniform row: each
/// head's KV block of the probabilities holds BF16(1/A) at positions below A
/// and +0 from A to A', its other KV blocks +0. The value area holds that
/// `[QH, w]` block once and one copy writes it over each such token's rows.
fn dense_uniform(a: &mut RngdAssembler, copy: Label) -> Result<(), String> {
    use Dense::*;
    let (scan, found, cleared, heads, fill, tail, head_next, tokens, token_next, done) =
        (a.label(), a.label(), a.label(), a.label(), a.label(), a.label(), a.label(), a.label(),
            a.label(), a.label());
    // The first flagged token, else nothing to write.
    a.add_imm64(15, 31, 0)?;
    a.mov_imm64(16, u64::from(D_FLAGS))?;
    a.add_reg64(15, 15, 16)?;
    dget(a, 14, Queries)?;
    a.mov_imm64(13, 0)?;
    a.bind(scan)?;
    a.cmp_reg64(13, 14)?;
    a.b_cond(Condition::Cs, done)?;
    a.load(Width::Byte, 16, 15, 0)?;
    branch_nonzero(a, 16, found)?;
    a.add_imm64(15, 15, 1)?;
    a.add_imm64(13, 13, 1)?;
    a.b(scan)?;
    a.bind(found)?;
    // X9 = BF16(1/A), nearest even.
    dget(a, 10, Attention)?;
    ucvtf_s_from_x(a, 0, 10);
    a.mov_imm64(10, 0x3f80_0000)?;
    a.fmov_s_from_w(1, 10)?;
    a.fdiv_s(0, 1, 0)?;
    a.fmov_w_from_s(9, 0)?;
    a.lsr_imm64(10, 9, 16)?;
    a.mov_imm64(11, 1)?;
    a.and_reg64(10, 10, 11)?;
    a.add_reg64(9, 9, 10)?;
    a.mov_imm64(10, 0x7fff)?;
    a.add_reg64(9, 9, 10)?;
    a.lsr_imm64(9, 9, 16)?;
    a.emit_word(0x4e02_0d20); // dup v0.8h, w9
    // The block: QH rows of w BF16 at +0, then each head's own KV block.
    region(a, 1, 10, R_VALUES)?;
    dget(a, 2, QueryHeads)?;
    dget(a, 3, Product)?;
    a.mul_reg64(2, 2, 3)?;
    a.lsl_imm64(2, 2, 1)?;
    a.add_reg64(2, 1, 2)?;
    a.mov_reg64(4, 1)?;
    let clear = a.label();
    a.bind(clear)?;
    a.cmp_reg64(4, 2)?;
    a.b_cond(Condition::Cs, cleared)?;
    store_xx_post(a, 31, 31, 4, 16)?;
    a.b(clear)?;
    a.bind(cleared)?;
    // X0 head, X5 group, X6 A', X8 A; X4 = block + (h·w + (h / group)·A')·2.
    a.mov_imm64(0, 0)?;
    dget(a, 5, Group)?;
    dget(a, 6, Padded)?;
    dget(a, 8, Attention)?;
    a.bind(heads)?;
    dget(a, 2, QueryHeads)?;
    a.cmp_reg64(0, 2)?;
    a.b_cond(Condition::Cs, tokens)?;
    a.mul_reg64(4, 0, 3)?;
    a.udiv_reg64(7, 0, 5)?;
    a.mul_reg64(7, 7, 6)?;
    a.add_reg64(4, 4, 7)?;
    a.lsl_imm64(4, 4, 1)?;
    a.add_reg64(4, 1, 4)?;
    // Eight positions a store while they lie below A, then one at a time.
    a.mov_imm64(7, 0)?;
    a.bind(fill)?;
    a.add_imm64(10, 7, 8)?;
    a.cmp_reg64(10, 8)?;
    a.b_cond(Condition::Hi, tail)?;
    store_q_post(a, 0, 4, 16);
    a.mov_reg64(7, 10)?;
    a.b(fill)?;
    a.bind(tail)?;
    a.cmp_reg64(7, 8)?;
    a.b_cond(Condition::Cs, head_next)?;
    a.store(Width::Half, 9, 4, 0)?;
    a.add_imm64(4, 4, 2)?;
    a.add_imm64(7, 7, 1)?;
    a.b(tail)?;
    a.bind(head_next)?;
    a.add_imm64(0, 0, 1)?;
    a.b(heads)?;
    // From the first flagged token X13 on: one copy of the block per flag.
    a.bind(tokens)?;
    dget(a, 14, Queries)?;
    a.cmp_reg64(13, 14)?;
    a.b_cond(Condition::Cs, done)?;
    a.add_imm64(15, 31, 0)?;
    a.mov_imm64(16, u64::from(D_FLAGS))?;
    a.add_reg64(15, 15, 16)?;
    a.add_reg64(15, 15, 13)?;
    a.load(Width::Byte, 15, 15, 0)?;
    branch_zero(a, 15, token_next)?;
    dget(a, 11, QueryHeads)?;
    dget(a, 12, Product)?;
    a.mul_reg64(11, 11, 12)?;
    a.lsl_imm64(11, 11, 1)?;
    a.mul_reg64(9, 13, 11)?;
    dget(a, 12, Probabilities)?;
    a.add_reg64(9, 9, 12)?;
    region(a, 10, 12, R_VALUES)?;
    a.dsb_sy();
    crate::compiler::native_core::call_copy(a, copy)?;
    a.bind(token_next)?;
    a.add_imm64(13, 13, 1)?;
    a.b(tokens)?;
    a.bind(done)
}

/// Embed a finished body under `label` on its load alignment.
fn append_body(a: &mut RngdAssembler, label: Label, body: &NativeDeviceTask) -> Result<(), String> {
    let words = (body.required_load_alignment as usize / 4).max(1);
    while a.word_count() % words != 0 { a.emit_word(0xd503_201f); }
    a.bind(label)?;
    for chunk in body.bytes.chunks(4) {
        let mut word = [0_u8; 4];
        word[..chunk.len()].copy_from_slice(chunk);
        a.emit_word(u32::from_le_bytes(word));
    }
    Ok(())
}

/// Native stack of the attention body: the row path's frame, or the dense
/// path's frame with the deepest embedded body below it.
fn attention_stack(dense: bool, tensor: bool) -> usize {
    let row = row_frame(tensor) as usize + crate::compiler::native_copy::STACK_BYTES + 16;
    if !dense { return row; }
    let callee = crate::compiler::native_matmul::STACK_BYTES.max(crate::compiler::native_softmax::DENSE_STACK_BYTES)
        .max(crate::compiler::native_copy::STACK_BYTES);
    row.max(DENSE_FRAME as usize + callee + 16)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Leaf { Attention, Scatter }

/// Eighteen scalars (fourteen registers plus the spilled-argument block)
/// select the attention body; nine select the key/value scatter.
fn leaf(image: &RuntimeImage, record: u32) -> Option<Leaf> {
    use crate::compiler::native_codegen::{Composite, composite};
    match composite(image, record)? {
        Composite::Attention => Some(Leaf::Attention),
        Composite::KeyValueScatter => Some(Leaf::Scatter),
        _ => None,
    }
}

/// Leaf lowering for the source attention records of each marked closure.
pub(super) struct SeparateAttentionLeaves;

impl LeafLowering for SeparateAttentionLeaves {
    fn name(&self) -> &str { "source attention" }

    fn lower(&self, context: &LeafContext<'_>) -> Result<LeafLowered, String> {
        // Stage key `dense_attention`: the attention body carries the
        // tensor-unit path for calls with prefix 0 or a full gathered
        // prefix, with its workspace at this lowering's linear-memory offset.
        let dense = context.stage.get("dense_attention").and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        // Stage key `tensor_scores`: the row path's decode rows take their
        // query-key dot products from one tensor-unit batch.
        let tensor = context.stage.get("tensor_scores").and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        // Those rows' value products run on the tensor unit as well unless
        // the stage sets `tensor_values` false.
        let values = context.stage.get("tensor_values").and_then(serde_json::Value::as_bool)
            .unwrap_or(true);
        let mut bodies = Vec::new();
        let mut workspace_bytes = 0;
        for &record in context.closure {
            let Some(kind) = leaf(context.image, record) else { continue };
            let (task, native_stack_bytes) = match kind {
                Leaf::Attention => {
                    if dense { workspace_bytes = DENSE_WORKSPACE; }
                    (emit_attention(dense.then_some(context.workspace_offset), tensor, values)?,
                        attention_stack(dense, tensor))
                }
                Leaf::Scatter => (emit_scatter()?, SCATTER_FRAME as usize),
            };
            bodies.push(LeafBody { record, task, native_stack_bytes });
        }
        // The row path and the scatter use the source workspace argument and
        // the native stack.
        Ok(LeafLowered { bodies, workspace_bytes })
    }
}
