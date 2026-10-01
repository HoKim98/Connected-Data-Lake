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
//!
//! Work follows the enabled positions: QK, exp and PV run over the positions
//! whose mask byte selects an available key. A masked position contributes
//! its probability `BF16(exp(floor-max)/sum)`; when that probability is +0
//! and the cached value row holds finite BF16 values, its product is ±0 and
//! the FP32 sum keeps its value, so the body adds the enabled positions only.
//! Every other masked probability takes the full position-order sum.

use polyasm_format::executable::ScalarType;
use polytime::RuntimeImage;

use crate::{
    descriptor::{LeafBody, LeafContext, LeafLowered, LeafLowering},
    device::NativeDeviceTask,
    isa::{Condition, Label, RngdAssembler, Width},
};

/// Native status of a trapped source body.
const TRAPPED: u64 = 1;
const SAVED: u32 = 96;
const LOCALS: u32 = 160;
const VECTORS: u32 = 608;
const EM: u32 = VECTORS;
const PM: u32 = VECTORS + 32;
const LANES: u32 = VECTORS + 64;
const QT: u32 = 704;
/// Head width limit of the transposed query block and the uniform row.
const WIDTH_LIMIT: u16 = 64;
/// Query heads per KV head held in two FP32 lane vectors.
const GROUP_LIMIT: u16 = 8;
/// Value rows of up to this many PV pairs move to SCM before the products.
const STAGED_ROWS: u64 = 128;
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
const FRAME: u32 = WINDOWS + 256 + QUERY_WINDOW + ROW_WINDOW;
const SCATTER_FRAME: u32 = SAVED;
const BF16_FLOOR: u64 = 0xff7f_0000;
/// Exponential registers: constants and temporaries outside the score
/// vectors v0/v1 and the lane maxima v20/v21.
const EXP_REGISTERS: crate::native_core::ExpRegisters = crate::native_core::ExpRegisters {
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
}

/// Counters of the body's phases when `POLYTIME_ATTENTION_PHASES` names
/// their base address; X9..X12 are free at every phase boundary.
fn phase_base() -> Option<u64> {
    std::env::var("POLYTIME_ATTENTION_PHASES").ok()
        .and_then(|text| u64::from_str_radix(text.trim_start_matches("0x"), 16).ok())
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

/// One query row and KV head with at least one enabled key.
fn keyed(a: &mut RngdAssembler) -> Result<(), String> {
    use Local::*;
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
    // Two positions per pass: their accumulation chains are independent and
    // share each query column load; every position keeps its column order.
    let (two, one, positions_done) = (a.label(), a.label(), a.label());
    let (two_pairs, two_block, two_done) = (a.label(), a.label(), a.label());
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
    crate::native_core::exp_constants(a, &EXP_REGISTERS, 9)?;
    get(a, 20, Scores)?;
    get(a, 21, Enabled)?;
    let exponential = a.label();
    a.bind(exponential)?;
    load_qq(a, 0, 1, 20, 0)?;
    fsub4(a, 0, 0, 20);
    fsub4(a, 1, 1, 21);
    crate::native_core::exp8(a, &EXP_REGISTERS, [0, 1]);
    store_qq_post(a, 0, 1, 20, 32)?;
    count_down(a, 21, exponential)?;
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
    crate::native_core::exp8(a, &EXP_REGISTERS, [0, 1]);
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
    let (ordered, summed, enabled_sum) = (a.label(), a.label(), a.label());
    branch_nonzero(a, 9, ordered)?;
    get(a, 20, Scores)?;
    get(a, 21, Enabled)?;
    a.bind(enabled_sum)?;
    load_qq_post(a, 0, 1, 20, 32)?;
    fadd4(a, 22, 22, 0);
    fadd4(a, 23, 23, 1);
    count_down(a, 21, enabled_sum)?;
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
    let (channels, product, products_done, zero_row, loaded) =
        (a.label(), a.label(), a.label(), a.label(), a.label());
    a.bind(channels)?;
    for register in 16..32 { zero(a, register); }
    get(a, 22, Pairs)?;
    get(a, 23, PairCount)?;
    a.bind(product)?;
    branch_zero(a, 23, products_done)?;
    load_xx_post(a, 9, 10, 22, 16)?;
    branch_zero(a, 9, zero_row)?;
    load_q_index(a, 0, 9, 20);
    a.b(loaded)?;
    a.bind(zero_row)?;
    zero(a, 0);
    a.bind(loaded)?;
    widen_low(a, 1, 0);
    widen_high(a, 2, 0);
    load_qq(a, 3, 4, 10, 0)?;
    // Each accumulator keeps its position order with fused products.
    for head in 0..GROUP_LIMIT as u8 {
        let probability = if head < 4 { 3 } else { 4 };
        let low = 16 + 2 * head;
        fmla_lane(a, low, 1, probability, head % 4);
        fmla_lane(a, low + 1, 2, probability, head % 4);
    }
    a.sub_imm64(23, 23, 1)?;
    a.b(product)?;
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
    count_down(a, 21, channels)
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
    crate::native_core::call_copy(a, copy)?;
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
/// scale)`.
fn emit_attention() -> Result<NativeDeviceTask, String> {
    use Local::*;
    let mut assembler = RngdAssembler::new();
    let a = &mut assembler;
    let (trap, restore, finished) = (a.label(), a.label(), a.label());
    let copy = a.label();
    enter(a, FRAME, true)?;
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
    stage_gathers(a, copy)?;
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
    stage_cache(a, copy)?;
    phase_stop(a, 9)?;
    put_zero(a, KvIndex)?;
    a.bind(heads)?;
    get(a, 9, KvIndex)?;
    get(a, 10, KvHeads)?;
    a.cmp_reg64(9, 10)?;
    a.b_cond(Condition::Cs, token_next)?;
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
    keyed(a)?;
    phase_stop(a, 5)?;
    a.b(head_next)?;
    a.bind(keyless)?;
    phase_start(a)?;
    uniform(a, copy)?;
    phase_stop(a, 6)?;
    a.bind(head_next)?;
    increment(a, KvIndex)?;
    a.b(heads)?;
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
    leave(a, FRAME, true)?;
    crate::native_core::append_copy(a, copy)?;
    Ok(NativeDeviceTask { bytes: assembler.finish()?, required_load_alignment: 256 })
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
        crate::native_core::call_copy(a, copy)?;
        a.mov_reg64(16, 15)?;
    }
    a.bind(done)?;
    put(a, 16, CacheStage)
}

/// Copy the cache rows of the listed positions below `Prefix` into SCM when
/// the span of their key rows and the span of their value rows fit after
/// the staged gathers: one copy moves each span's 32-byte aligned superset,
/// and the list entries name the copies. Uses X0..X17.
fn stage_cache(a: &mut RngdAssembler, copy: Label) -> Result<(), String> {
    use Local::*;
    let done = a.label();
    get(a, 16, CacheStage)?;
    branch_zero(a, 16, done)?;
    get(a, 1, Enabled)?;
    branch_zero(a, 1, done)?;
    get(a, 0, List)?;
    get(a, 2, Prefix)?;
    a.mov_imm64(3, u64::MAX)?;
    a.mov_imm64(4, 0)?;
    a.mov_imm64(5, u64::MAX)?;
    a.mov_imm64(6, 0)?;
    let (bounds, bounded) = (a.label(), a.label());
    a.bind(bounds)?;
    a.load(Width::Dword, 7, 0, 0)?;
    a.cmp_reg64(7, 2)?;
    a.b_cond(Condition::Cs, bounded)?;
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
    a.bind(bounded)?;
    a.add_imm64(0, 0, 32)?;
    count_down(a, 1, bounds)?;
    branch_zero(a, 4, done)?;
    get(a, 13, RowBytes)?;
    get(a, 17, StagingEnd)?;
    // X14/X15: key and value offsets below 32-byte alignment; X11/X6: the
    // aligned span lengths; X10/X8: the aligned span starts.
    a.mov_imm64(12, 31)?;
    a.and_reg64(14, 3, 12)?;
    a.sub_reg64(10, 3, 14)?;
    a.sub_reg64(11, 4, 3)?;
    a.add_reg64(11, 11, 13)?;
    a.add_reg64(11, 11, 14)?;
    align(a, 11, 5)?;
    a.and_reg64(15, 5, 12)?;
    a.sub_reg64(8, 5, 15)?;
    a.sub_reg64(6, 6, 5)?;
    a.add_reg64(6, 6, 13)?;
    a.add_reg64(6, 6, 15)?;
    align(a, 6, 5)?;
    a.add_reg64(7, 16, 11)?;
    a.add_reg64(12, 7, 6)?;
    a.cmp_reg64(12, 17)?;
    a.b_cond(Condition::Hi, done)?;
    // X3/X5: the distance from each cache row to its copy.
    a.add_reg64(9, 16, 14)?;
    a.sub_reg64(3, 9, 3)?;
    a.add_reg64(9, 7, 15)?;
    a.sub_reg64(5, 9, 5)?;
    a.mov_reg64(9, 16)?;
    crate::native_core::call_copy(a, copy)?;
    a.mov_reg64(9, 7)?;
    a.mov_reg64(10, 8)?;
    a.mov_reg64(11, 6)?;
    crate::native_core::call_copy(a, copy)?;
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

/// Copy X11 bytes from X10 to X9 when both addresses are 32-byte aligned,
/// else branch to `skipped`. Uses X9..X12.
fn stage(a: &mut RngdAssembler, copy: Label, skipped: Label) -> Result<(), String> {
    a.orr_reg64(12, 9, 10)?;
    a.lsl_imm64(12, 12, 59)?;
    branch_nonzero(a, 12, skipped)?;
    crate::native_core::call_copy(a, copy)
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Leaf { Attention, Scatter }

fn leaf(image: &RuntimeImage, record: u32) -> Option<Leaf> {
    let symbol = image.record_name(record)?;
    let function = image.program().function_by_record(record)?;
    let integers = |count: usize| function.params.len() == count && function.returns.is_empty()
        && function.params.iter().all(|parameter| parameter.ty == ScalarType::I64);
    // Eighteen scalars: fourteen registers plus the spilled-argument block.
    if crate::native_codegen::names(symbol, "attention_separate") && integers(15) { return Some(Leaf::Attention); }
    if crate::native_codegen::names(symbol, "scatter_key_value") && integers(9) { return Some(Leaf::Scatter); }
    None
}

/// Leaf lowering for the source attention records of each marked closure.
pub(super) struct SeparateAttentionLeaves;

impl LeafLowering for SeparateAttentionLeaves {
    fn name(&self) -> &str { "source attention" }

    fn lower(&self, context: &LeafContext<'_>) -> Result<LeafLowered, String> {
        let mut bodies = Vec::new();
        for &record in context.closure {
            let Some(kind) = leaf(context.image, record) else { continue };
            let (task, native_stack_bytes) = match kind {
                Leaf::Attention => (emit_attention()?,
                    FRAME as usize + crate::native_copy::STACK_BYTES + 16),
                Leaf::Scatter => (emit_scatter()?, SCATTER_FRAME as usize),
            };
            bodies.push(LeafBody { record, task, native_stack_bytes });
        }
        // Both bodies use the source workspace argument and the native stack.
        Ok(LeafLowered { bodies, workspace_bytes: 0 })
    }
}
