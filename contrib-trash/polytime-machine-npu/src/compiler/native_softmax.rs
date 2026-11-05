//! Attention probabilities of a dense prefill on the lead PE core.
//!
//! `softmax_rows(scores, mask, probabilities, rows, heads, kv_heads,
//! positions, scale)` reads the FP32 scores of every query row against every
//! key row and writes the BF16 probabilities of the row's KV head. Per token
//! the mask row bounds the work: positions past the last enabled one hold the
//! mask floor, whose exponential is +0, so their probabilities are +0 and
//! the position-order sum ends at the last enabled position. HBM operands
//! stream through two SCM buffer sets: the tensor DMA loads token t+1 and
//! stores token t-1 while the core computes token t.
//!
//! On the vector-unit path (at most 64 tokens, 16 heads, key ranges of whole
//! 32 positions) the core writes each head's BF16 masked scores into its KV
//! block and the floor past the last enabled position; the token's head
//! blocks also go to slice t of the lead PE. After the last token three
//! Mains reduce each row's maximum and exponential sum into vector register
//! file rows and write `bf16(exp(x - max) / sum)` in place, and one DMA puts
//! the rows into the heads' KV blocks.

use crate::compiler::{
    device::NativeDeviceTask,
    isa::{Condition, Label, RngdAssembler, TucCommand, TucOperand, Width},
    native_core::{
        ELEMENTWISE_EXP, HALF, LSB, exp_constants, exp8, narrow8, three,
    },
};
pub(crate) use crate::consts::compiler::native_softmax::{
    ADDED_BYTES, ADDED_SCORES, ADDED_TABLE, DECODE_IMAGE_BYTES,
    DECODE_MAIN_STEP, DECODE_PIECES, KEPT, KEPT_TABLE, TRANSPOSE_BYTES,
    TRANSPOSE_IN, TRANSPOSE_OUT,
};
use crate::consts::compiler::native_softmax::{
    BATCH, BATCH_TOKENS, BOUNDED, BOUNDS_OFFSET, CHUNK_ROWS, DC_CIVAC, DC_CVAC,
    DC_IVAC, DESCRIPTOR_OFFSET, DMC, DMW, DS, DV, DZERO, E_FRAME, E_GROUP,
    E_HEADS, E_KV, E_LEFT, E_LOCALS, E_MC, E_MW, E_N, E_OPS, E_P, E_PES, E_POS,
    E_REGION, E_S, E_SHARE, E_SLOTS, E_TICKS, E_UNITS, E_W2, E_WINDOW,
    ER_CHUNK, ER_PAIR, ER_VECTOR, ER_ZERO, FLOOR, FRAME, GROUP, HEADS,
    IN_BYTES, IN_OFFSET, IN_STRIDE, KV, LANES_BYTES, LANES_OFFSET,
    LOCAL_WINDOW, LOCALS, M_PTR, MAIN_STEP, MAINS_OFFSET, MASK_BYTES,
    MASK_OFFSET, MASKS_BYTES, MASKS_OFFSET, MAX_POSITIONS, NEXT_T0, OPERANDS,
    OUT_BYTES, OUT_OFFSET, OUT_STRIDE, P_BYTES, P_PTR, PHASE_TICKS, POSITIONS,
    ROWS, ROWS_LEFT, RUN, S_BYTES, S_PTR, SCALE, SET_COUNT, SET_NB, SET_T0,
    SLICE_STRIDE, SLICE_WINDOW, T_OFFSET, TOKEN, VECTOR, VECTOR_TOKENS,
    ZERO_OFFSET,
};
pub(crate) use crate::consts::compiler::native_softmax::{
    DENSE_STACK_BYTES, STACK_BYTES, VECTOR_HEADS,
};

/// Register-file slots of the leaf: seven integer slots and the FP32 scale.
#[derive(Copy, Clone, Debug)]
pub(crate) struct SoftmaxArguments {
    pub(crate) scores: u32,
    pub(crate) mask: u32,
    pub(crate) probabilities: u32,
    pub(crate) rows: u32,
    pub(crate) heads: u32,
    pub(crate) kv_heads: u32,
    pub(crate) positions: u32,
    pub(crate) scale: u32,
}

/// Base address of the telemetry `{count, ticks}` pairs of a profiled
/// compile's softmax bodies: bounded path 0 setup and mask scan, 1 waits for
/// the batch transfers, 2 the core's masked scores, 3 the vector-unit batch,
/// 4 batch descriptors; dense path 20 setup and +0 fill, 21 a chunk.
fn phase_base() -> Option<u64> {
    crate::compiler::telemetry::counters("softmax", 22)
}

/// Start the phase clock. Uses X9.
fn phase_reset(a: &mut RngdAssembler) -> Result<(), String> {
    if phase_base().is_none() {
        return Ok(());
    }
    a.emit_word(0xd53b_e049); // mrs x9, cntvct_el0
    a.store(Width::Dword, 9, 31, PHASE_TICKS)
}

/// Add the ticks since the last mark to phase `index`. Uses X9..X12.
fn phase_mark(a: &mut RngdAssembler, index: u64) -> Result<(), String> {
    let Some(base) = phase_base() else {
        return Ok(());
    };
    a.emit_word(0xd53b_e049); // mrs x9, cntvct_el0
    a.load(Width::Dword, 10, 31, PHASE_TICKS)?;
    a.store(Width::Dword, 9, 31, PHASE_TICKS)?;
    a.sub_reg64(9, 9, 10)?;
    a.mov_imm64(10, base + 16 * index)?;
    a.emit_word(0xa940_314b); // ldp x11, x12, [x10]
    a.emit_word(0x9100_056b); // add x11, x11, #1
    a.emit_word(0x8b09_018c); // add x12, x12, x9
    a.emit_word(0xa900_314b); // stp x11, x12, [x10]
    a.dc_civac(10)
}

/// X{dst} = aligned buffer base + `offset` (+ X{set} · `stride`). Uses X5, X6.
fn buffer(
    a: &mut RngdAssembler,
    dst: u8,
    offset: u64,
    set: Option<(u8, u64)>,
) -> Result<(), String> {
    a.add_imm64(dst, 31, (LOCALS + 255) as u16)?;
    a.align_down_256(dst, dst)?;
    a.mov_imm64(5, offset)?;
    a.add_reg64(dst, dst, 5)?;
    if let Some((register, stride)) = set {
        a.mov_imm64(5, stride)?;
        a.mul_reg64(6, 5, register)?;
        a.add_reg64(dst, dst, 6)?;
    }
    Ok(())
}

/// Apply `word` (`DC IVAC`/`DC CVAC`) to the 64-byte lines of
/// [X{base}, X{base} + X{bytes}). Uses X5, X6.
fn lines(
    a: &mut RngdAssembler,
    word: u32,
    base: u8,
    bytes: u8,
) -> Result<(), String> {
    let (next, finished) = (a.label(), a.label());
    a.mov_reg64(5, base)?;
    a.add_reg64(6, base, bytes)?;
    a.bind(next)?;
    a.cmp_reg64(5, 6)?;
    a.b_cond(Condition::Cs, finished)?;
    a.emit_word(word | 5);
    a.add_imm64(5, 5, 64)?;
    a.b(next)?;
    a.bind(finished)?;
    a.dsb_sy();
    Ok(())
}

/// Descriptor `index` for X{bytes} bytes (whole 32-byte fragments) from
/// X{source} to X{destination}; its address in X{26 + index}. Uses X5..X8.
fn descriptor(
    a: &mut RngdAssembler,
    index: u8,
    destination: u8,
    source: u8,
    bytes: u8,
) -> Result<(), String> {
    let register = 26 + index;
    buffer(
        a,
        register,
        DESCRIPTOR_OFFSET + 256 * u64::from(index),
        None,
    )?;
    for offset in (0..256).step_by(8) {
        a.store(Width::Dword, 31, register, offset)?;
    }
    a.store(Width::Dword, source, register, 0x10)?;
    a.store(Width::Dword, destination, register, 0x18)?;
    // Fragment X7: the widest of 256, 128, 64 and 32 bytes dividing both
    // bases and the span; X6 fragments.
    a.orr_reg64(6, source, destination)?;
    a.orr_reg64(6, 6, bytes)?;
    widest_fragment(a, 7, 6, 5)?;
    a.udiv_reg64(6, bytes, 7)?;
    a.mov_imm64(5, 1)?;
    for (limits, strides) in [(0x20_u32, 0x30_u32), (0x50, 0x60)] {
        a.store(Width::Half, 5, register, limits)?;
        a.store(Width::Half, 6, register, limits + 2)?;
        for axis in 2..8 {
            a.store(Width::Half, 5, register, limits + 2 * axis)?;
        }
        a.store(Width::Word, 7, register, strides)?;
        a.store(Width::Word, 7, register, strides + 4)?;
    }
    a.dsb_sy();
    for line in (0..256).step_by(64) {
        a.add_imm64(8, register, line)?;
        a.dc_cvac(8)?;
    }
    a.dsb_sy();
    Ok(())
}

/// X{dst} = the widest of 256, 128, 64 and 32 bytes that divides X{value}.
/// Uses X{scratch}.
fn widest_fragment(
    a: &mut RngdAssembler,
    dst: u8,
    value: u8,
    scratch: u8,
) -> Result<(), String> {
    a.mov_imm64(dst, 32)?;
    for width in [64_u64, 128, 256] {
        a.mov_imm64(scratch, width - 1)?;
        a.and_reg64(scratch, value, scratch)?;
        a.cmp_imm64(scratch, 0)?;
        a.mov_imm64(scratch, width)?;
        a.csel64(dst, scratch, dst, Condition::Eq)?;
    }
    Ok(())
}

/// Wait for the posted batch, then post DMA_W for descriptors X26.. (count)
/// with a WAIT per transfer. Transfer i carries DMA tag i: a tag tracks one
/// outstanding transfer, so each transfer of a batch waits on its own tag.
/// Uses X5, X6.
fn post(
    a: &mut RngdAssembler,
    count: usize,
    stalled: Label,
) -> Result<(), String> {
    let empty = TucOperand::Immediate(0xffff_ffff);
    a.mov_imm64(6, (1 << 40) - 1)?;
    for index in 0..count as u8 {
        a.and_reg64(26 + index, 26 + index, 6)?;
        if index > 0 {
            a.mov_imm64(5, u64::from(index) << 40)?;
            a.orr_reg64(26 + index, 26 + index, 5)?;
        }
    }
    let mut commands = (0..count)
        .map(|index| {
            Ok((
                TucCommand::dma_w([0, 1, 2, 3])?,
                [TucOperand::Register(26 + index as u8), empty, empty, empty],
            ))
        })
        .collect::<Result<Vec<_>, String>>()?;
    for index in 0..count {
        commands.push((
            TucCommand::wait(false, 1, index as u16),
            [TucOperand::Immediate(0); 4],
        ));
    }
    a.begin_tuc_queue_with_timeout(12, 13, 14, 16, Some(stalled))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_timeout(
        &commands,
        12,
        [13, 14, 15, 16],
        Some(stalled),
    )
}

/// Post `count` descriptors, plus the slice-run store at X{26 + count} on
/// the vector-unit path.
fn post_store(
    a: &mut RngdAssembler,
    count: usize,
    stalled: Label,
) -> Result<(), String> {
    let (plain, posted) = (a.label(), a.label());
    a.load(Width::Dword, 5, 31, VECTOR)?;
    a.cmp_imm64(5, 0)?;
    a.b_cond(Condition::Eq, plain)?;
    post(a, count + 1, stalled)?;
    a.b(posted)?;
    a.bind(plain)?;
    post(a, count, stalled)?;
    a.bind(posted)
}

/// The probabilities of one token: X1 scores, X2 mask row, X3 probability
/// rows (`kv · positions` per head; the head's KV block holds its values,
/// the others +0). Uses X4..X15, X17; v0..v7, v16..v31.
fn token(a: &mut RngdAssembler) -> Result<(), String> {
    // X9 = last enabled position + 1: sixteen mask bytes a step from the end.
    let (scan, found, scanned, byte) =
        (a.label(), a.label(), a.label(), a.label());
    a.load(Width::Dword, 4, 31, POSITIONS)?;
    a.mov_reg64(9, 4)?;
    a.bind(scan)?;
    a.cmp_imm64(9, 0)?;
    a.b_cond(Condition::Eq, scanned)?;
    a.sub_imm64(9, 9, 16)?;
    a.add_reg64(6, 2, 9)?;
    a.emit_word(0x3dc0_00c0); // ldr q0, [x6]
    a.emit_word(0x6e30_a800); // umaxv b0, v0.16b
    a.emit_word(0x0e01_3c06); // umov w6, v0.b[0]
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Eq, scan)?;
    // A nonzero byte in [X9, X9 + 16): the last one bounds the work.
    a.add_imm64(9, 9, 16)?;
    a.bind(byte)?;
    a.sub_imm64(9, 9, 1)?;
    a.add_reg64(6, 2, 9)?;
    a.load(Width::Byte, 6, 6, 0)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Eq, byte)?;
    a.add_imm64(9, 9, 1)?;
    a.b(found)?;
    a.bind(scanned)?;
    // No enabled position: v1 = BF16(1 / positions) in every lane.
    a.emit_word(0x9e23_0080); // ucvtf s0, x4
    a.mov_imm64(5, 0x3f80_0000)?;
    a.fmov_s_from_w(1, 5)?;
    a.fdiv_s(0, 1, 0)?;
    a.fmov_w_from_s(5, 0)?;
    a.lsr_imm64(6, 5, 16)?;
    a.mov_imm64(7, 1)?;
    a.and_reg64(6, 6, 7)?;
    a.add_reg64(5, 5, 6)?;
    a.mov_imm64(7, 0x7fff)?;
    a.add_reg64(5, 5, 7)?;
    a.lsr_imm64(5, 5, 16)?;
    a.emit_word(0x4e02_0ca1); // dup v1.8h, w5
    a.bind(found)?;
    // X10 = n8 (whole eight-position groups covering 0..n); X11 head;
    // X17 group counter; X15 KV head.
    a.add_imm64(10, 9, 7)?;
    a.lsr_imm64(10, 10, 3)?;
    a.lsl_imm64(10, 10, 3)?;
    a.mov_imm64(11, 0)?;
    a.mov_imm64(17, 0)?;
    a.mov_imm64(15, 0)?;
    let (head, heads_done) = (a.label(), a.label());
    a.bind(head)?;
    a.load(Width::Dword, 4, 31, HEADS)?;
    a.cmp_reg64(11, 4)?;
    a.b_cond(Condition::Cs, heads_done)?;
    // X8 = probability row; every KV block starts at +0.
    a.load(Width::Dword, 4, 31, POSITIONS)?;
    a.load(Width::Dword, 5, 31, KV)?;
    a.mul_reg64(6, 4, 5)?; // kv · positions
    a.lsl_imm64(7, 6, 1)?;
    a.mul_reg64(7, 7, 11)?;
    a.add_reg64(8, 3, 7)?;
    a.emit_word(0x6f00_e404); // movi v4.2d, #0
    a.mov_reg64(7, 8)?;
    let (clear, cleared, clear_one) = (a.label(), a.label(), a.label());
    a.bind(clear)?;
    a.cmp_imm64(6, 64)?;
    a.b_cond(Condition::Cc, clear_one)?;
    for _ in 0..4 {
        a.emit_word(0xac81_10e4);
    } // stp q4, q4, [x7], #32
    a.sub_imm64(6, 6, 64)?;
    a.b(clear)?;
    a.bind(clear_one)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Eq, cleared)?;
    a.emit_word(0xac81_10e4); // stp q4, q4, [x7], #32
    a.sub_imm64(6, 6, 16)?;
    a.b(clear_one)?;
    a.bind(cleared)?;
    a.lsl_imm64(7, 4, 1)?;
    a.mul_reg64(7, 7, 15)?;
    a.add_reg64(8, 8, 7)?; // the head's KV block
    let (keyed, row_done) = (a.label(), a.label());
    a.cmp_imm64(9, 0)?;
    a.b_cond(Condition::Ne, keyed)?;
    a.mov_reg64(6, 4)?;
    let uniform = a.label();
    a.bind(uniform)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Eq, row_done)?;
    a.emit_word(0x3c81_0501); // str q1, [x8], #16
    a.sub_imm64(6, 6, 8)?;
    a.b(uniform)?;
    a.bind(keyed)?;
    // X4 = score row (head · positions · kv · 4 + g · 4), X7 = T, X5 step.
    a.mul_reg64(6, 4, 5)?;
    a.lsl_imm64(6, 6, 2)?;
    a.mul_reg64(6, 6, 11)?;
    a.add_reg64(4, 1, 6)?;
    a.lsl_imm64(6, 15, 2)?;
    a.add_reg64(4, 4, 6)?;
    a.lsl_imm64(12, 5, 2)?;
    a.mov_reg64(13, 8)?;
    // The next head's score row: its first lines enter the cache while this
    // head computes.
    a.load(Width::Dword, 6, 31, POSITIONS)?;
    a.mul_reg64(6, 6, 12)?;
    a.add_reg64(6, 4, 6)?;
    for line in [0_u32, 64, 128, 192] {
        a.emit_word(crate::compiler::native_core::prefetch(6, line));
    }
    buffer(a, 7, T_OFFSET, None)?;
    a.mov_reg64(5, 12)?;
    a.mov_reg64(8, 2)?;
    // Pass A: v = mask ? bf16(score · scale) : floor; T[p] = v; s31 = max.
    // One or two KV heads read four positions per vector step.
    a.mov_imm64(6, 0xff80_0000)?;
    a.fmov_s_from_w(31, 6)?;
    a.emit_word(0x4e04_07e3); // dup v3.4s, v31.s[0]
    a.mov_imm64(12, 0xffff_0000)?;
    a.emit_word(three(0x4e04_0c00, 2, 12, 0)); // dup v2.4s, w12
    let (pass_a, a_done, vector_done) = (a.label(), a.label(), a.label());
    for (kv, load) in [(2_u64, 0x4cdf_8880_u32), (1, 0x3cc1_0480)] {
        let (other, step) = (a.label(), a.label());
        a.load(Width::Dword, 6, 31, KV)?;
        a.cmp_imm64(6, kv as u16)?;
        a.b_cond(Condition::Ne, other)?;
        a.lsr_imm64(6, 10, 2)?;
        a.bind(step)?;
        a.cmp_imm64(6, 0)?;
        a.b_cond(Condition::Eq, vector_done)?;
        a.emit_word(load); // ld2 {v0.4s, v1.4s}, [x4], #32 or ldr q0, [x4], #16
        a.emit_word(0xbc40_4505); // ldr s5, [x8], #4
        a.emit_word(0x2f08_a4a5); // uxtl v5.8h, v5.8b
        a.emit_word(0x2f10_a4a5); // uxtl v5.4s, v5.4h
        a.emit_word(0x4ea0_98a5); // cmeq v5.4s, v5.4s, #0
        a.emit_word(0x4f90_9000); // fmul v0.4s, v0.4s, v16.s[0]
        a.emit_word(three(0x4e20_1c00, 6, 0, LSB)); // and v6, v0, v30
        a.emit_word(three(0x6f30_1400, 0, 6, 0)); // usra v0.4s, v6.4s, #16
        a.emit_word(three(0x4ea0_8400, 0, 0, HALF)); // add v0.4s, v0.4s, v17.4s
        a.emit_word(three(0x4e20_1c00, 0, 0, 2)); // and v0, v0, v2 (high halves)
        a.emit_word(0x6ea5_1e40); // bit v0, v18, v5 (floor where masked)
        a.emit_word(0x3c81_04e0); // str q0, [x7], #16
        a.emit_word(three(0x4e20_c400, 3, 3, 0)); // fmaxnm v3, v3, v0
        a.sub_imm64(6, 6, 1)?;
        a.b(step)?;
        a.bind(other)?;
    }
    a.mov_reg64(6, 10)?;
    a.bind(pass_a)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Eq, a_done)?;
    a.load_fp32(0, 4, 0)?;
    a.add_reg64(4, 4, 5)?;
    a.emit_word(0x1e30_0800); // fmul s0, s0, s16
    a.fmov_w_from_s(12, 0)?;
    a.lsr_imm64(14, 12, 16)?;
    a.mov_imm64(16, 1)?;
    a.and_reg64(14, 14, 16)?;
    a.add_reg64(12, 12, 14)?;
    a.mov_imm64(14, 0x7fff)?;
    a.add_reg64(12, 12, 14)?;
    a.lsr_imm64(12, 12, 16)?;
    a.lsl_imm64(12, 12, 16)?;
    a.fmov_s_from_w(0, 12)?;
    a.load(Width::Byte, 14, 8, 0)?;
    a.add_imm64(8, 8, 1)?;
    a.cmp_imm64(14, 0)?;
    a.emit_word(0x1e20_0e40); // fcsel s0, s18, s0, eq
    a.store_fp32(0, 7, 0)?;
    a.add_imm64(7, 7, 4)?;
    a.emit_word(0x1e20_23e0); // fcmp s31, s0
    a.emit_word(0x1e3f_4c1f); // fcsel s31, s0, s31, mi (s0 > s31)
    a.sub_imm64(6, 6, 1)?;
    a.b(pass_a)?;
    a.bind(vector_done)?;
    a.emit_word(0x6e30_c87f); // fmaxnmv s31, v3.4s
    a.bind(a_done)?;
    // Offset: the maximum above -inf, else +0.
    a.mov_imm64(6, 0xff80_0000)?;
    a.fmov_s_from_w(2, 6)?;
    a.emit_word(0x1e22_23e0); // fcmp s31, s2
    a.mov_imm64(6, 0)?;
    a.fmov_s_from_w(2, 6)?;
    a.emit_word(0x1e22_cfe2); // fcsel s2, s31, s2, gt
    a.emit_word(0x4e04_0442); // dup v2.4s, v2.s[0]
    // Vector-unit probabilities: the head's KV block takes the BF16 scores
    // of 0..n8 and the floor up to the key range; the vector units turn the
    // rows into probabilities after the last token.
    let scalar_tail = a.label();
    a.load(Width::Dword, 6, 31, VECTOR)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Eq, scalar_tail)?;
    buffer(a, 7, T_OFFSET, None)?;
    a.mov_reg64(8, 13)?;
    a.mov_reg64(6, 10)?;
    let (stage, fill) = (a.label(), a.label());
    a.bind(stage)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Eq, fill)?;
    a.emit_word(0xacc1_04e0); // ldp q0, q1, [x7], #32
    a.emit_word(three(0x4e40_5800, 4, 0, 1)); // uzp2 v4.8h, v0.8h, v1.8h
    a.emit_word(0x3c81_0504); // str q4, [x8], #16
    a.sub_imm64(6, 6, 8)?;
    a.b(stage)?;
    a.bind(fill)?;
    a.mov_imm64(5, u64::from(FLOOR >> 16))?;
    a.emit_word(0x4e02_0ca5); // dup v5.8h, w5
    a.load(Width::Dword, 6, 31, POSITIONS)?;
    a.sub_reg64(6, 6, 10)?;
    let floor = a.label();
    a.bind(floor)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Eq, row_done)?;
    a.emit_word(0x3c81_0505); // str q5, [x8], #16
    a.sub_imm64(6, 6, 8)?;
    a.b(floor)?;
    a.bind(scalar_tail)?;
    // Pass B: T[p] = exp(T[p] - offset), eight per step.
    buffer(a, 7, T_OFFSET, None)?;
    a.mov_reg64(6, 10)?;
    let (pass_b, b_done) = (a.label(), a.label());
    a.bind(pass_b)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Eq, b_done)?;
    a.emit_word(0xad40_04e0); // ldp q0, q1, [x7]
    a.emit_word(three(0x4ea0_d400, 0, 0, 2)); // fsub v0, v0, v2
    a.emit_word(three(0x4ea0_d400, 1, 1, 2)); // fsub v1, v1, v2
    exp8(a, &ELEMENTWISE_EXP, [0, 1]);
    a.emit_word(0xac81_04e0); // stp q0, q1, [x7], #32
    a.sub_imm64(6, 6, 8)?;
    a.b(pass_b)?;
    a.bind(b_done)?;
    // Denominator in position order over 0..n.
    buffer(a, 7, T_OFFSET, None)?;
    a.mov_imm64(6, 0)?;
    a.fmov_s_from_w(3, 6)?;
    a.mov_reg64(6, 9)?;
    let (sum, sum_one, summed) = (a.label(), a.label(), a.label());
    // Four positions a step: lane 0 adds in place, lanes 1..3 move out first.
    a.bind(sum)?;
    a.cmp_imm64(6, 4)?;
    a.b_cond(Condition::Cc, sum_one)?;
    a.emit_word(0x3cc1_04e0); // ldr q0, [x7], #16
    a.fadd_s(3, 3, 0)?;
    for lane in 1..4_u32 {
        a.emit_word(0x5e04_0401 | (lane << 19)); // mov s1, v0.s[lane]
        a.fadd_s(3, 3, 1)?;
    }
    a.sub_imm64(6, 6, 4)?;
    a.b(sum)?;
    a.bind(sum_one)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Eq, summed)?;
    a.load_fp32(0, 7, 0)?;
    a.add_imm64(7, 7, 4)?;
    a.fadd_s(3, 3, 0)?;
    a.sub_imm64(6, 6, 1)?;
    a.b(sum_one)?;
    a.bind(summed)?;
    // Probabilities of positions 0..n8 into the KV block at X13; a sum at or
    // below zero leaves the block at +0.
    buffer(a, 7, T_OFFSET, None)?;
    a.mov_reg64(8, 13)?;
    a.mov_reg64(6, 10)?;
    a.emit_word(0x1e20_2068); // fcmp s3, #0.0
    a.b_cond(Condition::Le, row_done)?;
    a.emit_word(0x4e04_0463); // dup v3.4s, v3.s[0]
    let divide = a.label();
    a.bind(divide)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Eq, row_done)?;
    a.emit_word(0xacc1_04e0); // ldp q0, q1, [x7], #32
    a.emit_word(three(0x6e20_fc00, 0, 0, 3)); // fdiv v0, v0, v3
    a.emit_word(three(0x6e20_fc00, 1, 1, 3)); // fdiv v1, v1, v3
    narrow8(a, 0, 1, 4, 5);
    a.emit_word(0x3c81_0504); // str q4, [x8], #16
    a.sub_imm64(6, 6, 8)?;
    a.b(divide)?;
    a.bind(row_done)?;
    // Next head; the KV head advances every GROUP heads.
    a.add_imm64(11, 11, 1)?;
    a.add_imm64(17, 17, 1)?;
    a.load(Width::Dword, 5, 31, GROUP)?;
    a.cmp_reg64(17, 5)?;
    let same = a.label();
    a.b_cond(Condition::Ne, same)?;
    a.mov_imm64(17, 0)?;
    a.add_imm64(15, 15, 1)?;
    a.bind(same)?;
    a.b(head)?;
    a.bind(heads_done)
}

/// Reduction, exponential and division Mains of `rows` rows of `positions`
/// BF16 values at SRAM 0, as the supplied attention softmax sets them; the
/// row and position counts are 1 here and the batch patches them.
fn vector_mains() -> Result<Vec<u8>, String> {
    use crate::compiler::isa::MainSfrImage;
    let base = |route: u8, commit: bool| -> Result<MainSfrImage, String> {
        let mut m = MainSfrImage::zeroed();
        m.set_u32(0x0c, 0x0008_0080)?;
        for offset in 0x10..0x18 {
            m.set_u8(offset, 0xff)?;
        }
        for axis in 0..8 {
            m.set_u16(0x20 + axis * 2, 1)?;
        }
        m.set_u8(0x1c, 16)?;
        m.set_i32(0x30, 16)?;
        m.set_u32(0x50, 1)?;
        m.set_u16(0x54, 4)?;
        m.set_u8(0x59, 8)?;
        m.set_u8(0x5c, 1)?;
        m.set_u8(0x80, route)?;
        if commit {
            for axis in 0..8 {
                m.set_u16(0x110 + axis * 2, 1)?;
            }
            m.set_i32(0x120, 16)?;
            m.set_u8(0x10c, 16)?;
            m.set_u8(0x10d, 16)?;
            for offset in 0x140..0x160 {
                m.set_u8(offset, 0xff)?;
            }
            m.set_u16(0x1c2, 0x16)?;
        }
        m.set_u16(0x160, 0x1005)?;
        m.set_u8(0x164, 0xff)?;
        m.set_u32(0x1c8, 0x0005_0000)?;
        m.set_u32(0x250, 0x0060_0000)?;
        m.set_u32(0x2d0, 0x0005_0000)?;
        m.set_u32(0x3f8, 0x4000)?;
        m.set_u8(0x3f2, 1)?;
        Ok(m)
    };
    // Reduction over each row's accesses into one accumulator per row;
    // compaction mode 2 keeps the row's final value for the register file.
    let reduce = |m: &mut MainSfrImage, word: u32| -> Result<(), String> {
        m.set_u16(0x1c0, 0x0112)?;
        m.set_u32(0x3b0, word)?;
        for axis in 0..8 {
            m.set_u16(0x3c0 + axis * 2, 1)?;
        }
        m.set_u8(0x3d1, 1)?;
        Ok(())
    };
    // Register-file reader: one FP32 per row, read for every access of it.
    let indexer = |m: &mut MainSfrImage, at: usize| -> Result<(), String> {
        for axis in 0..8 {
            m.set_u16(at + axis * 2, 1)?;
        }
        m.set_u16(at, 2)?;
        m.set_u16(at + 20, 4)
    };
    let mut max = base(2, false)?;
    max.set_u32(0x338, 0x0060_0000)?;
    reduce(&mut max, 0x0044_0125)?;
    max.set_u32(0x3b8, 0xff80_0000)?;
    max.set_u32(0x3bc, 0xff80_0000)?;
    let mut sum = base(2, false)?;
    reduce(&mut sum, 0x0033_0125)?;
    // IO → FMA (x - max) → Exp → IO.
    sum.set_u32(0x338, 0x0030_0106)?;
    sum.set_u32(0x340, 0x0001_0002)?;
    sum.set_u32(0x344, 0x00f0_0000)?;
    sum.set_u32(0x378, 0xf000_0101)?;
    sum.set_u8(0x448, 0x0a)?;
    sum.set_u8(0x450, 0x25)?;
    indexer(&mut sum, 0x468)?;
    let mut probability = base(10, true)?;
    probability.set_u8(0x3f3, 1)?;
    // IO → FMA (x - max) → Exp → FPU (÷ sum) → IO, BF16 cast.
    probability.set_u32(0x338, 0x0020_0136)?;
    probability.set_u32(0x340, 0x0001_0002)?;
    probability.set_u32(0x344, 0x00f0_0000)?;
    probability.set_u32(0x360, 0x0001_0001)?;
    probability.set_u32(0x364, 0x00f0_0000)?;
    probability.set_u32(0x378, 0xf000_0101)?;
    probability.set_u8(0x448, 0x0a)?;
    probability.set_u8(0x449, 0x0b)?;
    probability.set_u8(0x450, 0x25)?;
    probability.set_u8(0x451, 0x25)?;
    indexer(&mut probability, 0x468)?;
    indexer(&mut probability, 0x488)?;
    let mut bytes = Vec::new();
    for main in [max, sum, probability] {
        bytes.extend_from_slice(main.bytes());
        bytes.resize(bytes.len().next_multiple_of(MAIN_STEP as usize), 0);
    }
    // Sub pieces: zeros, register-file row 0 (maximum), row `count` (sum).
    bytes.resize(bytes.len() + 3 * 64, 0);
    Ok(bytes)
}

/// [`vector_mains`] over one slice block of `rows` head rows of `run` BF16
/// positions at slice SRAM `base`, with the fields that [`vector_batch`]
/// sets at run time: the maximum, exponential-sum and probability Mains and
/// their Sub pieces, [`DECODE_IMAGE_BYTES`] bytes.
pub(crate) fn decode_probability_images(
    rows: u64,
    run: u64,
    base: u32,
) -> Result<Vec<u8>, String> {
    let mut bytes = vector_mains()?;
    let field = |value: u64| {
        u16::try_from(value).map_err(|_| String::from("decode softmax field"))
    };
    let flits = field(rows * run / 8)?;
    let accesses = field(run / 4)?;
    let row_flits = field(run / 8)?;
    let heads = field(rows)?;
    let register_rows = field(rows.div_ceil(8))?;
    let put16 = |bytes: &mut Vec<u8>, at: usize, value: u16| {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    };
    let put32 = |bytes: &mut Vec<u8>, at: usize, value: u32| {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    };
    for main in 0..3_usize {
        let at = main * MAIN_STEP as usize;
        put32(&mut bytes, at + 0x18, base);
        put16(&mut bytes, at + 0x20, flits);
        put32(&mut bytes, at + 0x50, u32::from(flits));
        if main < 2 {
            bytes[at + 0x3b3] = accesses as u8;
            bytes[at + 0x3b4] = (accesses >> 8) as u8;
            put16(&mut bytes, at + 0x3c0, accesses);
            put16(&mut bytes, at + 0x3c2, heads);
        }
        if main > 0 {
            for indexer in [0x468_usize, 0x488] {
                if main == 1 && indexer == 0x488 {
                    continue;
                }
                put16(&mut bytes, at + indexer + 2, row_flits);
                put16(&mut bytes, at + indexer + 4, heads);
            }
        }
        if main == 2 {
            put32(&mut bytes, at + 0x108, base);
            put16(&mut bytes, at + 0x110, flits);
            put16(&mut bytes, at + 0x45a, register_rows << 5);
        }
    }
    let pieces = 3 * MAIN_STEP as usize;
    bytes[pieces + 64 + 0x12] = register_rows as u8;
    bytes[pieces + 128 + 0x10] = register_rows as u8;
    bytes[pieces + 128 + 0x12] = register_rows as u8;
    Ok(bytes)
}

/// Main image of the vector unit's transposition of `width` rows of `row`
/// bytes at slice SRAM `input`: the transpose engine turns each block of
/// four rows by 16 BF16 columns into 16 entries of four (8-byte commits),
/// and entry (column c, row group g) lands at `output + c·2·width + 8g`, the
/// row-major transpose (fields of `native_stream`'s RMSNorm transposition).
pub(crate) fn transpose_images(
    width: u64,
    row: u64,
    input: u32,
    output: u32,
) -> Result<crate::compiler::isa::MainSfrImage, String> {
    let small = |value: u64| {
        u16::try_from(value).map_err(|_| "transpose field exceeds u16")
    };
    let blocks = small(row / 32)?;
    let groups = small(width / 4)?;
    let mut main = crate::compiler::isa::MainSfrImage::zeroed();
    for offset in 0x10..0x18 {
        main.set_u8(offset, 0xff)?;
    }
    for offset in 0x140..0x160 {
        main.set_u8(offset, 0xff)?;
    }
    for axis in 0..8 {
        main.set_u16(0x20 + 2 * axis, 1)?;
        main.set_u16(0x110 + 2 * axis, 1)?;
        main.set_u16(0x3c0 + 2 * axis, 1)?;
    }
    main.set_u8(0x59, 8)?;
    main.set_u8(0x5c, 1)?;
    main.set_u32(0x0c, 0x80)?;
    main.set_u32(0x18, input)?;
    main.set_u8(0x1c, 16)?;
    // [16-byte access, 2 per block row, 4 rows, column blocks, row groups].
    for (axis, limit) in [(1, 2), (2, 4), (3, blocks), (4, groups)] {
        main.set_u16(0x20 + 2 * axis, limit)?;
    }
    let row_stride = i32::try_from(row).map_err(|e| e.to_string())?;
    for (axis, stride) in [
        (0, 16),
        (1, 16),
        (2, row_stride),
        (3, 32),
        (4, 4 * row_stride),
    ] {
        main.set_i32(0x30 + 4 * axis, stride)?;
    }
    main.set_u32(
        0x50,
        u32::try_from(width * row / 16).map_err(|e| e.to_string())?,
    )?;
    main.set_u16(0x54, 2)?;
    main.set_u8(0x80, 12)?;
    for (offset, value) in
        [(0xf8, 0x10), (0xf9, 0x04), (0xfa, 0x10), (0xfb, 0x02)]
    {
        main.set_u8(offset, value)?;
    }
    main.set_u32(0x108, output)?;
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

/// Descriptor at X{at} between OUT-layout rows (`kv` blocks of `positions`
/// per head row) and a slice run of the heads' own blocks back to back.
/// `to_slice`: X{rows} at X11 → slice X3; else slices from 0 → probability
/// rows over X3 tokens. The slice side holds RUN positions per head row.
/// Uses X4..X10.
fn block_descriptor(
    a: &mut RngdAssembler,
    at: u8,
    to_slice: bool,
) -> Result<(), String> {
    for offset in (0..256).step_by(8) {
        a.store(Width::Dword, 31, at, offset)?;
    }
    a.load(Width::Dword, 5, 31, POSITIONS)?;
    a.lsl_imm64(5, 5, 1)?; // A2 = positions · 2
    a.load(Width::Dword, 4, 31, RUN)?;
    a.lsl_imm64(4, 4, 1)?; // R2 = slice head row bytes
    a.load(Width::Dword, 6, 31, KV)?;
    a.mul_reg64(6, 6, 5)?; // row = kv · A2
    a.load(Width::Dword, 7, 31, GROUP)?;
    a.mul_reg64(8, 7, 6)?;
    a.add_reg64(8, 8, 5)?; // OUT KV-block step = group · row + A2
    a.mul_reg64(9, 7, 4)?; // slice KV-block step = group · R2
    let slice_side = if to_slice { 0x18 } else { 0x10 };
    // Bases: X10 slice run, OUT buffer or probability rows.
    if to_slice {
        a.mov_imm64(10, SLICE_STRIDE)?;
        a.mul_reg64(10, 3, 10)?;
        a.mov_imm64(7, SLICE_WINDOW)?;
        a.add_reg64(10, 10, 7)?;
        a.store(Width::Dword, 11, at, 0x10)?;
    } else {
        a.mov_imm64(10, SLICE_WINDOW)?;
        a.load(Width::Dword, 7, 31, P_PTR)?;
        a.store(Width::Dword, 7, at, 0x18)?;
    }
    a.store(Width::Dword, 10, at, slice_side)?;
    // Limits: [1, R2/fragment, group, kv, tokens or 1, 1, 1, 1].
    a.mov_imm64(7, 1)?;
    for base in [0x20_u32, 0x50] {
        for axis in 0..8 {
            a.store(Width::Half, 7, at, base + 2 * axis)?;
        }
    }
    widest_fragment(a, 7, 4, 10)?;
    a.udiv_reg64(10, 4, 7)?;
    for base in [0x20_u32, 0x50] {
        a.store(Width::Half, 10, at, base + 2)?;
    }
    a.load(Width::Dword, 10, 31, GROUP)?;
    for base in [0x20_u32, 0x50] {
        a.store(Width::Half, 10, at, base + 4)?;
    }
    a.load(Width::Dword, 10, 31, KV)?;
    for base in [0x20_u32, 0x50] {
        a.store(Width::Half, 10, at, base + 6)?;
    }
    if !to_slice {
        for base in [0x20_u32, 0x50] {
            a.store(Width::Half, 3, at, base + 8)?;
        }
    }
    // Strides: the fragment on axes 0 and 1.
    for base in [0x30_u32, 0x60] {
        a.store(Width::Word, 7, at, base)?;
        a.store(Width::Word, 7, at, base + 4)?;
    }
    // OUT side: head row step and KV-block step; slice side: R2 and group · R2.
    let (out_strides, slice_strides) = if to_slice {
        (0x30_u32, 0x60_u32)
    } else {
        (0x60, 0x30)
    };
    a.store(Width::Word, 6, at, out_strides + 8)?;
    a.store(Width::Word, 8, at, out_strides + 12)?;
    a.store(Width::Word, 4, at, slice_strides + 8)?;
    a.store(Width::Word, 9, at, slice_strides + 12)?;
    if !to_slice {
        a.mov_imm64(10, SLICE_STRIDE)?;
        a.store(Width::Word, 10, at, slice_strides + 16)?;
        a.load(Width::Dword, 10, 31, P_BYTES)?;
        a.store(Width::Word, 10, at, out_strides + 16)?;
    }
    a.dsb_sy();
    for line in (0..256).step_by(64) {
        a.add_imm64(10, at, line)?;
        a.dc_cvac(10)?;
    }
    a.dsb_sy();
    Ok(())
}

/// The vector-unit batch over X3 = rows tokens: patch and load the Mains,
/// reduce, divide, and move the probabilities into each head's KV block.
fn vector_batch(
    a: &mut RngdAssembler,
    stalled: Label,
    data: Label,
    page: Label,
) -> Result<(), String> {
    use crate::compiler::isa::TucCommand as C;
    // X23 = Main copies.
    buffer(a, 23, MAINS_OFFSET, None)?;
    a.adr(1, data)?;
    a.mov_reg64(2, 23)?;
    a.mov_imm64(4, (3 * MAIN_STEP + 3 * 64) / 8)?;
    // X3 keeps the rows; X5..X9 take new values below.
    crate::compiler::native_core::copy_words(a, 1, 2, 4, 9, [5, 6, 7, 8])?;
    // X1 heads, X2 positions; X4 flits, X5 accesses per row, X6 flits per
    // row, X7 register-file rows per result.
    a.load(Width::Dword, 1, 31, HEADS)?;
    a.load(Width::Dword, 2, 31, RUN)?;
    a.mul_reg64(4, 1, 2)?;
    a.lsr_imm64(4, 4, 3)?;
    a.lsr_imm64(5, 2, 2)?;
    a.lsr_imm64(6, 2, 3)?;
    a.add_imm64(7, 1, 7)?;
    a.lsr_imm64(7, 7, 3)?;
    for main in 0..3_u32 {
        let at = main * MAIN_STEP as u32;
        a.store(Width::Half, 4, 23, at + 0x20)?;
        a.store(Width::Word, 4, 23, at + 0x50)?;
        if main < 2 {
            a.store(Width::Byte, 5, 23, at + 0x3b3)?;
            a.lsr_imm64(8, 5, 8)?;
            a.store(Width::Byte, 8, 23, at + 0x3b4)?;
            a.store(Width::Half, 5, 23, at + 0x3c0)?;
            a.store(Width::Half, 1, 23, at + 0x3c2)?;
        }
        if main > 0 {
            for indexer in [0x468_u32, 0x488] {
                if main == 1 && indexer == 0x488 {
                    continue;
                }
                a.store(Width::Half, 6, 23, at + indexer + 2)?;
                a.store(Width::Half, 1, 23, at + indexer + 4)?;
            }
        }
        if main == 2 {
            a.store(Width::Half, 4, 23, at + 0x110)?;
            a.lsl_imm64(8, 7, 5)?;
            a.store(Width::Half, 8, 23, at + 0x45a)?;
        }
    }
    let pieces = 3 * MAIN_STEP as u32;
    a.mov_imm64(9, u64::from(pieces))?;
    a.add_reg64(9, 23, 9)?;
    a.store(Width::Byte, 7, 9, 64 + 0x12)?;
    a.store(Width::Byte, 7, 9, 128 + 0x10)?;
    a.store(Width::Byte, 7, 9, 128 + 0x12)?;
    a.dsb_sy();
    a.mov_imm64(4, 0)?;
    a.mov_imm64(6, 3 * MAIN_STEP + 3 * 64)?;
    let clean = a.label();
    a.bind(clean)?;
    a.add_reg64(5, 23, 4)?;
    a.dc_cvac(5)?;
    a.add_imm64(4, 4, 64)?;
    a.cmp_reg64(4, 6)?;
    a.b_cond(Condition::Cc, clean)?;
    a.dsb_sy();
    // LOADSFR operand words: page table, pieces, Mains.
    a.adr(1, page)?;
    a.mov_imm64(2, 0xff_0200_1000_0000)?;
    a.orr_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 31, OPERANDS)?;
    for (slot, sfr, piece) in [
        (1_u32, 0xff_0100_u64, 0_u32),
        (2, 0xff_0140, 0),
        (3, 0xff_0180, 1),
        (4, 0xff_01c0, 0),
        (5, 0xff_0180, 2),
    ] {
        a.mov_imm64(1, u64::from(pieces + 64 * piece))?;
        a.add_reg64(1, 23, 1)?;
        a.mov_imm64(2, (sfr << 32) | (8 << 24))?;
        a.orr_reg64(1, 1, 2)?;
        a.store(Width::Dword, 1, 31, OPERANDS + 8 * slot)?;
    }
    for main in 0..3_u32 {
        a.mov_imm64(1, u64::from(main) * MAIN_STEP)?;
        a.add_reg64(1, 23, 1)?;
        a.mov_imm64(2, 0xff_1000_a500_0000)?;
        a.orr_reg64(1, 1, 2)?;
        a.store(Width::Dword, 1, 31, OPERANDS + 8 * (6 + main))?;
    }
    // Probabilities: slices → each head's KV block of its row.
    buffer(a, 26, DESCRIPTOR_OFFSET + 4 * 256, None)?;
    block_descriptor(a, 26, false)?;
    let imm = TucOperand::Immediate;
    let empty = [imm(0); 4];
    let stack = |slot: u32| {
        [
            TucOperand::Stack(OPERANDS + 8 * slot),
            imm(0),
            imm(0),
            imm(0),
        ]
    };
    let load = C::registers(4, [0; 4], false)?;
    let mut commands = vec![
        (
            C::imm_to_sfr(0, 1)?,
            [imm(0x0000_0001_00ff_0030), imm(0), imm(0), imm(0)],
        ),
        (load, stack(0)),
        (
            C::imm_to_sfr(0, 128)?,
            [imm(0x0000_0001_00ff_0200), imm(0), imm(0), imm(0)],
        ),
    ];
    for (row, main) in [(3_u32, 6_u32), (5, 7)] {
        for slot in [1, 2, row, 4] {
            commands.push((load, stack(slot)));
        }
        commands.push((load, stack(main)));
        commands.push((C::execute(false, 0, 0x20b), empty));
        commands.push((C::wait(false, 0, 0), empty));
    }
    commands.push((load, stack(8)));
    commands.push((C::execute(false, 0, 0x2b), empty));
    commands.push((C::wait(false, 0, 0), empty));
    let blank = imm(0xffff_ffff);
    commands.push((
        C::dma_w([0, 1, 2, 3])?,
        [TucOperand::Register(26), blank, blank, blank],
    ));
    commands.push((C::wait(false, 1, 0), empty));
    a.begin_tuc_queue_with_timeout(12, 13, 14, 16, Some(stalled))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(
        &commands,
        12,
        [13, 14, 15, 16],
        Some(stalled),
    )
}

/// X9 = the last enabled position + 1 of the mask row at X2 (0 when none
/// is enabled): sixteen bytes a step from the end. Uses X4, X6.
fn mask_bound(a: &mut RngdAssembler) -> Result<(), String> {
    let (scan, found, scanned, byte) =
        (a.label(), a.label(), a.label(), a.label());
    a.load(Width::Dword, 4, 31, POSITIONS)?;
    a.mov_reg64(9, 4)?;
    a.bind(scan)?;
    a.cmp_imm64(9, 0)?;
    a.b_cond(Condition::Eq, scanned)?;
    a.sub_imm64(9, 9, 16)?;
    a.add_reg64(6, 2, 9)?;
    a.emit_word(0x3dc0_00c0); // ldr q0, [x6]
    a.emit_word(0x6e30_a800); // umaxv b0, v0.16b
    a.emit_word(0x0e01_3c06); // umov w6, v0.b[0]
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Eq, scan)?;
    a.add_imm64(9, 9, 16)?;
    a.bind(byte)?;
    a.sub_imm64(9, 9, 1)?;
    a.add_reg64(6, 2, 9)?;
    a.load(Width::Byte, 6, 6, 0)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Eq, byte)?;
    a.add_imm64(9, 9, 1)?;
    a.bind(scanned)?;
    a.bind(found)
}

/// Descriptor `index` (address in X{26 + index}) moving X{rows} rows of
/// X{bytes} bytes from X{source} (rows X{source_stride} apart) to
/// X{destination} (rows X{destination_stride} apart). Uses X5..X8.
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is one independent input of this step, and a \
              bundle of them would only rename them"
)]
fn rows_descriptor(
    a: &mut RngdAssembler,
    index: u8,
    destination: u8,
    source: u8,
    bytes: u8,
    rows: u8,
    source_stride: u8,
    destination_stride: u8,
) -> Result<(), String> {
    let register = 26 + index;
    buffer(
        a,
        register,
        DESCRIPTOR_OFFSET + 256 * u64::from(index),
        None,
    )?;
    for offset in (0..256).step_by(8) {
        a.store(Width::Dword, 31, register, offset)?;
    }
    a.store(Width::Dword, source, register, 0x10)?;
    a.store(Width::Dword, destination, register, 0x18)?;
    a.orr_reg64(6, source, destination)?;
    a.orr_reg64(6, 6, bytes)?;
    a.orr_reg64(6, 6, source_stride)?;
    a.orr_reg64(6, 6, destination_stride)?;
    widest_fragment(a, 7, 6, 5)?;
    a.udiv_reg64(6, bytes, 7)?;
    a.mov_imm64(5, 1)?;
    for (limits, strides, stride) in [
        (0x20_u32, 0x30_u32, source_stride),
        (0x50, 0x60, destination_stride),
    ] {
        a.store(Width::Half, 5, register, limits)?;
        a.store(Width::Half, 6, register, limits + 2)?;
        a.store(Width::Half, rows, register, limits + 4)?;
        for axis in 3..8 {
            a.store(Width::Half, 5, register, limits + 2 * axis)?;
        }
        a.store(Width::Word, 7, register, strides)?;
        a.store(Width::Word, 7, register, strides + 4)?;
        a.store(Width::Word, stride, register, strides + 8)?;
    }
    a.dsb_sy();
    for line in (0..256).step_by(64) {
        a.add_imm64(8, register, line)?;
        a.dc_cvac(8)?;
    }
    a.dsb_sy();
    Ok(())
}

/// Lane masks of one token on the bounded path: X9 = n8 positions of the
/// mask row at X2 become n8 words at X3, all ones where the mask byte is
/// zero. Uses X5..X7; v5.
fn lane_masks(a: &mut RngdAssembler) -> Result<(), String> {
    a.mov_reg64(5, 2)?;
    a.mov_reg64(6, 3)?;
    let (step, done) = (a.label(), a.label());
    a.lsr_imm64(7, 9, 2)?;
    a.bind(step)?;
    a.cmp_imm64(7, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.emit_word(0xbc40_44a5); // ldr s5, [x5], #4
    a.emit_word(0x2f08_a4a5); // uxtl v5.8h, v5.8b
    a.emit_word(0x2f10_a4a5); // uxtl v5.4s, v5.4h
    a.emit_word(0x4ea0_98a5); // cmeq v5.4s, v5.4s, #0
    a.emit_word(0x3c81_04c5); // str q5, [x6], #16
    a.sub_imm64(7, 7, 1)?;
    a.b(step)?;
    a.bind(done)
}

/// Masked BF16 scores of one token on the bounded path: X1 the token's score
/// rows (X13 bytes apart per head), X2 its lane masks, X3 its slice-run
/// staging (`heads` rows of RUN positions), X9 its eight-position bound n8.
/// Positions 0..n8 take `mask ? bf16(score · scale) : floor`, positions
/// n8..RUN the floor. Uses X4..X8, X11, X15, X17; v0..v7.
fn bounded_token(a: &mut RngdAssembler) -> Result<(), String> {
    a.mov_imm64(11, 0)?;
    a.mov_imm64(17, 0)?;
    a.mov_imm64(15, 0)?;
    let (head, heads_done) = (a.label(), a.label());
    a.bind(head)?;
    a.load(Width::Dword, 4, 31, HEADS)?;
    a.cmp_reg64(11, 4)?;
    a.b_cond(Condition::Cs, heads_done)?;
    // X7 = staging row of the head.
    a.load(Width::Dword, 6, 31, RUN)?;
    a.lsl_imm64(6, 6, 1)?;
    a.mul_reg64(7, 6, 11)?;
    a.add_reg64(7, 3, 7)?;
    // X4 = score row (head · row stride + g · 4).
    a.mul_reg64(4, 13, 11)?;
    a.add_reg64(4, 1, 4)?;
    a.lsl_imm64(6, 15, 2)?;
    a.add_reg64(4, 4, 6)?;
    a.mov_reg64(8, 2)?;
    a.load(Width::Dword, 5, 31, KV)?;
    let fill = a.label();
    // Eight positions a step: two four-lane chains interleave.
    let loads: [(u64, &[u32]); 2] = [
        (2, &[0x4cdf_8880, 0x4cdf_8882]), /* ld2 {v0.4s, v1.4s}, [x4], #32; ld2 {v2.4s, v3.4s}, [x4], #32 */
        (1, &[0xacc1_0880]),              // ldp q0, q2, [x4], #32
    ];
    for (kv, words) in loads {
        let (other, step) = (a.label(), a.label());
        a.cmp_imm64(5, kv as u16)?;
        a.b_cond(Condition::Ne, other)?;
        a.lsr_imm64(6, 9, 3)?;
        a.bind(step)?;
        a.cmp_imm64(6, 0)?;
        a.b_cond(Condition::Eq, fill)?;
        for &word in words {
            a.emit_word(word);
        }
        a.emit_word(0xacc1_1d05); // ldp q5, q7, [x8], #32 (lane masks)
        a.emit_word(0x4f90_9000); // fmul v0.4s, v0.4s, v16.s[0]
        a.emit_word(0x4f90_9042); // fmul v2.4s, v2.4s, v16.s[0]
        a.emit_word(three(0x4e20_1c00, 6, 0, LSB)); // and v6, v0, v30
        a.emit_word(three(0x4e20_1c00, 4, 2, LSB)); // and v4, v2, v30
        a.emit_word(three(0x6f30_1400, 0, 6, 0)); // usra v0.4s, v6.4s, #16
        a.emit_word(three(0x6f30_1400, 2, 4, 0)); // usra v2.4s, v4.4s, #16
        a.emit_word(three(0x4ea0_8400, 0, 0, HALF)); // add v0.4s, v0.4s, v17.4s
        a.emit_word(three(0x4ea0_8400, 2, 2, HALF)); // add v2.4s, v2.4s, v17.4s
        a.emit_word(0x6ea5_1e40); // bit v0, v18, v5 (floor where masked)
        a.emit_word(0x6ea7_1e42); // bit v2, v18, v7
        a.emit_word(0x4e42_5800); // uzp2 v0.8h, v0.8h, v2.8h
        a.emit_word(0x3c81_04e0); // str q0, [x7], #16
        a.sub_imm64(6, 6, 1)?;
        a.b(step)?;
        a.bind(other)?;
    }
    a.bind(fill)?;
    a.mov_imm64(5, u64::from(FLOOR >> 16))?;
    a.emit_word(0x4e02_0ca5); // dup v5.8h, w5
    a.load(Width::Dword, 6, 31, RUN)?;
    a.sub_reg64(6, 6, 9)?;
    let (floor, row_done) = (a.label(), a.label());
    a.bind(floor)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Eq, row_done)?;
    a.emit_word(0x3c81_04e5); // str q5, [x7], #16
    a.sub_imm64(6, 6, 8)?;
    a.b(floor)?;
    a.bind(row_done)?;
    a.add_imm64(11, 11, 1)?;
    a.add_imm64(17, 17, 1)?;
    a.load(Width::Dword, 5, 31, GROUP)?;
    a.cmp_reg64(17, 5)?;
    let same = a.label();
    a.b_cond(Condition::Ne, same)?;
    a.mov_imm64(17, 0)?;
    a.add_imm64(15, 15, 1)?;
    a.bind(same)?;
    a.b(head)?;
    a.bind(heads_done)
}

/// X{dst} = the eight-position bound of token X{token} (at least eight when
/// `at_least`). Uses X10.
fn token_bound(
    a: &mut RngdAssembler,
    dst: u8,
    token: u8,
    at_least: bool,
) -> Result<(), String> {
    buffer(a, dst, BOUNDS_OFFSET, None)?;
    a.lsl_imm64(10, token, 3)?;
    a.add_reg64(dst, dst, 10)?;
    a.load(Width::Dword, dst, dst, 0)?;
    if at_least {
        a.mov_imm64(10, 8)?;
        a.cmp_reg64(dst, 10)?;
        a.csel64(dst, dst, 10, Condition::Hi)?;
    }
    Ok(())
}

/// Plan the token batch of set X4 starting at token X3: up to BATCH_TOKENS
/// tokens whose rows (heads · nb · kv · 4 bytes each, nb their largest
/// bound) fit an IN set and whose staging rows fit an OUT set. Writes the
/// set's start, count and nb. Uses X5..X12, X14.
fn plan_batch(a: &mut RngdAssembler) -> Result<(), String> {
    let (grow, planned) = (a.label(), a.label());
    // X11 count, X12 nb.
    a.mov_imm64(11, 1)?;
    token_bound(a, 12, 3, true)?;
    a.bind(grow)?;
    a.cmp_imm64(11, BATCH_TOKENS as u16)?;
    a.b_cond(Condition::Cs, planned)?;
    a.add_reg64(9, 3, 11)?;
    a.load(Width::Dword, 5, 31, ROWS)?;
    a.cmp_reg64(9, 5)?;
    a.b_cond(Condition::Cs, planned)?;
    token_bound(a, 14, 9, true)?;
    a.cmp_reg64(14, 12)?;
    a.csel64(14, 14, 12, Condition::Hi)?;
    // (count + 1) · heads · nb' · kv · 4 within the IN set.
    a.add_imm64(9, 11, 1)?;
    a.load(Width::Dword, 5, 31, HEADS)?;
    a.mul_reg64(9, 9, 5)?;
    a.mul_reg64(6, 9, 14)?;
    a.load(Width::Dword, 5, 31, KV)?;
    a.mul_reg64(6, 6, 5)?;
    a.lsl_imm64(6, 6, 2)?;
    a.mov_imm64(5, IN_BYTES)?;
    a.cmp_reg64(6, 5)?;
    a.b_cond(Condition::Hi, planned)?;
    // (count + 1) · heads · RUN · 2 within the OUT set.
    a.load(Width::Dword, 5, 31, RUN)?;
    a.mul_reg64(6, 9, 5)?;
    a.lsl_imm64(6, 6, 1)?;
    a.mov_imm64(5, OUT_BYTES)?;
    a.cmp_reg64(6, 5)?;
    a.b_cond(Condition::Hi, planned)?;
    a.add_imm64(11, 11, 1)?;
    a.mov_reg64(12, 14)?;
    a.b(grow)?;
    a.bind(planned)?;
    a.lsl_imm64(5, 4, 3)?;
    a.mov_sp(6)?;
    a.add_reg64(5, 5, 6)?;
    a.store(Width::Dword, 3, 5, SET_T0)?;
    a.store(Width::Dword, 11, 5, SET_COUNT)?;
    a.store(Width::Dword, 12, 5, SET_NB)
}

/// X{dst} = frame word WORD of set X4. Uses X5, X6.
fn set_word(a: &mut RngdAssembler, dst: u8, word: u32) -> Result<(), String> {
    a.lsl_imm64(5, 4, 3)?;
    a.mov_sp(6)?;
    a.add_reg64(5, 5, 6)?;
    a.load(Width::Dword, dst, 5, word)
}

/// Bounded vector-unit path. One transfer brings every token's mask row and
/// a second writes +0 over all probability rows. Each token's bound n8 (the
/// last enabled position rounded up to eight) limits its score load; RUN,
/// the largest bound rounded up to sixteen (the whole key range when a token
/// has no enabled position), is the slice row length of the vector-unit
/// Mains, whose final transfer writes positions 0..RUN of each head's KV
/// block. Positions past RUN keep +0: their masked exponential is +0. Token
/// batches share one load and one store transfer: the DMA loads batch k+1
/// and stores batch k-1 while the core computes batch k.
fn emit_bounded(
    a: &mut RngdAssembler,
    stalled: Label,
    data: Label,
    page: Label,
) -> Result<(), String> {
    phase_reset(a)?;
    // Zero fragment; caches of the transfer destinations hold no dirty line.
    buffer(a, 11, ZERO_OFFSET, None)?;
    for offset in (0..256).step_by(8) {
        a.store(Width::Dword, 31, 11, offset)?;
    }
    a.mov_imm64(9, 256)?;
    lines(a, DC_CVAC, 11, 9)?;
    buffer(a, 11, MASKS_OFFSET, None)?;
    a.load(Width::Dword, 9, 31, ROWS)?;
    a.load(Width::Dword, 10, 31, POSITIONS)?;
    a.mul_reg64(9, 9, 10)?;
    lines(a, DC_CIVAC, 11, 9)?;
    buffer(a, 11, IN_OFFSET, None)?;
    a.mov_imm64(9, 2 * IN_STRIDE)?;
    lines(a, DC_CIVAC, 11, 9)?;
    // Descriptor 0: mask rows; descriptor 1: +0 over the probability rows.
    buffer(a, 11, MASKS_OFFSET, None)?;
    a.load(Width::Dword, 10, 31, M_PTR)?;
    a.load(Width::Dword, 9, 31, ROWS)?;
    a.load(Width::Dword, 12, 31, POSITIONS)?;
    a.mul_reg64(9, 9, 12)?;
    descriptor(a, 0, 11, 10, 9)?;
    buffer(a, 27, DESCRIPTOR_OFFSET + 256, None)?;
    for offset in (0..256).step_by(8) {
        a.store(Width::Dword, 31, 27, offset)?;
    }
    buffer(a, 11, ZERO_OFFSET, None)?;
    a.store(Width::Dword, 11, 27, 0x10)?;
    a.load(Width::Dword, 10, 31, P_PTR)?;
    a.store(Width::Dword, 10, 27, 0x18)?;
    a.load(Width::Dword, 9, 31, ROWS)?;
    a.load(Width::Dword, 10, 31, P_BYTES)?;
    a.mul_reg64(9, 9, 10)?;
    a.lsr_imm64(9, 9, 8)?;
    a.mov_imm64(5, 1)?;
    a.mov_imm64(6, 256)?;
    for (limits, strides) in [(0x20_u32, 0x30_u32), (0x50, 0x60)] {
        a.store(Width::Half, 5, 27, limits)?;
        a.store(Width::Half, 9, 27, limits + 2)?;
        for axis in 2..8 {
            a.store(Width::Half, 5, 27, limits + 2 * axis)?;
        }
        a.store(Width::Word, 6, 27, strides)?;
    }
    a.store(Width::Word, 6, 27, 0x64)?;
    a.dsb_sy();
    for line in (0..256).step_by(64) {
        a.add_imm64(8, 27, line)?;
        a.dc_cvac(8)?;
    }
    a.dsb_sy();
    post(a, 2, stalled)?;
    a.begin_tuc_queue_with_timeout(12, 13, 14, 16, Some(stalled))?;
    buffer(a, 11, MASKS_OFFSET, None)?;
    a.load(Width::Dword, 9, 31, ROWS)?;
    a.load(Width::Dword, 10, 31, POSITIONS)?;
    a.mul_reg64(9, 9, 10)?;
    lines(a, DC_IVAC, 11, 9)?;
    // Bounds: X21 token, X22 largest n8, X23 tokens without an enabled
    // position. Uses X24.
    a.mov_imm64(21, 0)?;
    a.mov_imm64(22, 0)?;
    a.mov_imm64(23, 0)?;
    let (scan, scanned) = (a.label(), a.label());
    a.bind(scan)?;
    a.load(Width::Dword, 1, 31, ROWS)?;
    a.cmp_reg64(21, 1)?;
    a.b_cond(Condition::Cs, scanned)?;
    buffer(a, 2, MASKS_OFFSET, None)?;
    a.load(Width::Dword, 1, 31, POSITIONS)?;
    a.mul_reg64(1, 1, 21)?;
    a.add_reg64(2, 2, 1)?;
    mask_bound(a)?;
    a.add_imm64(24, 23, 1)?;
    a.cmp_imm64(9, 0)?;
    a.csel64(23, 24, 23, Condition::Eq)?;
    a.add_imm64(9, 9, 7)?;
    a.lsr_imm64(9, 9, 3)?;
    a.lsl_imm64(9, 9, 3)?;
    a.cmp_reg64(9, 22)?;
    a.csel64(22, 9, 22, Condition::Hi)?;
    buffer(a, 1, BOUNDS_OFFSET, None)?;
    a.lsl_imm64(2, 21, 3)?;
    a.add_reg64(1, 1, 2)?;
    a.store(Width::Dword, 9, 1, 0)?;
    a.add_imm64(21, 21, 1)?;
    a.b(scan)?;
    a.bind(scanned)?;
    // RUN = 16-position cover of the largest bound, or the key range.
    a.add_imm64(22, 22, 15)?;
    a.lsr_imm64(22, 22, 4)?;
    a.lsl_imm64(22, 22, 4)?;
    a.mov_imm64(1, 16)?;
    a.cmp_reg64(22, 1)?;
    a.csel64(22, 22, 1, Condition::Hi)?;
    a.load(Width::Dword, 1, 31, POSITIONS)?;
    a.cmp_imm64(23, 0)?;
    a.csel64(22, 22, 1, Condition::Eq)?;
    a.store(Width::Dword, 22, 31, RUN)?;
    phase_mark(a, 0)?;
    // Load set X4's batch: count · heads rows of nb · kv · 4 bytes, packed.
    let load = |a: &mut RngdAssembler| -> Result<(), String> {
        set_word(a, 3, SET_T0)?;
        set_word(a, 12, SET_COUNT)?;
        set_word(a, 9, SET_NB)?;
        a.load(Width::Dword, 10, 31, HEADS)?;
        a.mul_reg64(12, 12, 10)?;
        a.load(Width::Dword, 10, 31, KV)?;
        a.mul_reg64(9, 9, 10)?;
        a.lsl_imm64(9, 9, 2)?;
        a.load(Width::Dword, 10, 31, S_BYTES)?;
        a.mul_reg64(10, 10, 3)?;
        a.load(Width::Dword, 11, 31, S_PTR)?;
        a.add_reg64(10, 10, 11)?;
        buffer(a, 11, IN_OFFSET, Some((4, IN_STRIDE)))?;
        a.load(Width::Dword, 13, 31, POSITIONS)?;
        a.load(Width::Dword, 14, 31, KV)?;
        a.mul_reg64(13, 13, 14)?;
        a.lsl_imm64(13, 13, 2)?;
        rows_descriptor(a, 0, 11, 10, 9, 12, 13, 9)
    };
    // Store set X4's batch staging into slices t0 .. t0 + count.
    let store = |a: &mut RngdAssembler| -> Result<(), String> {
        set_word(a, 3, SET_T0)?;
        set_word(a, 12, SET_COUNT)?;
        buffer(a, 11, OUT_OFFSET, Some((4, OUT_STRIDE)))?;
        a.load(Width::Dword, 9, 31, HEADS)?;
        a.load(Width::Dword, 10, 31, RUN)?;
        a.mul_reg64(9, 9, 10)?;
        a.lsl_imm64(9, 9, 1)?;
        a.mul_reg64(13, 9, 12)?;
        lines(a, DC_CVAC, 11, 13)?;
        a.mov_imm64(10, SLICE_STRIDE)?;
        a.mul_reg64(10, 3, 10)?;
        a.mov_imm64(13, SLICE_WINDOW)?;
        a.add_reg64(10, 10, 13)?;
        a.mov_imm64(14, SLICE_STRIDE)?;
        rows_descriptor(a, 1, 10, 11, 9, 12, 9, 14)
    };
    a.mov_imm64(3, 0)?;
    a.mov_imm64(4, 0)?;
    plan_batch(a)?;
    a.mov_imm64(4, 0)?;
    load(a)?;
    post(a, 1, stalled)?;
    a.store(Width::Dword, 31, 31, BATCH)?;
    let (next, finished) = (a.label(), a.label());
    a.bind(next)?;
    a.begin_tuc_queue_with_timeout(12, 13, 14, 16, Some(stalled))?;
    phase_mark(a, 1)?;
    // Batch k = BATCH in set k&1 arrived: drop stale lines of its rows.
    a.load(Width::Dword, 1, 31, BATCH)?;
    a.mov_imm64(2, 1)?;
    a.and_reg64(4, 1, 2)?;
    set_word(a, 12, SET_COUNT)?;
    set_word(a, 9, SET_NB)?;
    a.load(Width::Dword, 10, 31, HEADS)?;
    a.mul_reg64(12, 12, 10)?;
    a.mul_reg64(9, 9, 12)?;
    a.load(Width::Dword, 10, 31, KV)?;
    a.mul_reg64(9, 9, 10)?;
    a.lsl_imm64(9, 9, 2)?;
    buffer(a, 11, IN_OFFSET, Some((4, IN_STRIDE)))?;
    lines(a, DC_IVAC, 11, 9)?;
    // Next batch start.
    set_word(a, 3, SET_T0)?;
    set_word(a, 1, SET_COUNT)?;
    a.add_reg64(3, 3, 1)?;
    a.store(Width::Dword, 3, 31, NEXT_T0)?;
    // Batch: store batch k-1 with the load of batch k+1.
    let (with_store, posted, store_only, load_only) =
        (a.label(), a.label(), a.label(), a.label());
    a.load(Width::Dword, 1, 31, BATCH)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Ne, with_store)?;
    a.load(Width::Dword, 3, 31, NEXT_T0)?;
    a.load(Width::Dword, 1, 31, ROWS)?;
    a.cmp_reg64(3, 1)?;
    a.b_cond(Condition::Cs, posted)?;
    a.b(load_only)?;
    a.bind(with_store)?;
    a.load(Width::Dword, 1, 31, BATCH)?;
    a.sub_imm64(1, 1, 1)?;
    a.mov_imm64(2, 1)?;
    a.and_reg64(4, 1, 2)?;
    store(a)?;
    a.load(Width::Dword, 3, 31, NEXT_T0)?;
    a.load(Width::Dword, 1, 31, ROWS)?;
    a.cmp_reg64(3, 1)?;
    a.b_cond(Condition::Cs, store_only)?;
    // X4 = set of batch k+1.
    a.load(Width::Dword, 1, 31, BATCH)?;
    a.add_imm64(1, 1, 1)?;
    a.mov_imm64(2, 1)?;
    a.and_reg64(4, 1, 2)?;
    plan_batch(a)?;
    load(a)?;
    post(a, 2, stalled)?;
    a.b(posted)?;
    a.bind(load_only)?;
    a.mov_imm64(4, 1)?;
    plan_batch(a)?;
    load(a)?;
    post(a, 1, stalled)?;
    a.b(posted)?;
    a.bind(store_only)?;
    a.mov_reg64(26, 27)?;
    post(a, 1, stalled)?;
    a.bind(posted)?;
    phase_mark(a, 4)?;
    // Compute batch k from set k&1: X21 token, X22 tokens left, X23 rows.
    a.load(Width::Dword, 1, 31, BATCH)?;
    a.mov_imm64(2, 1)?;
    a.and_reg64(4, 1, 2)?;
    set_word(a, 21, SET_T0)?;
    set_word(a, 22, SET_COUNT)?;
    set_word(a, 13, SET_NB)?;
    a.load(Width::Dword, 10, 31, KV)?;
    a.mul_reg64(13, 13, 10)?;
    a.lsl_imm64(13, 13, 2)?;
    buffer(a, 23, IN_OFFSET, Some((4, IN_STRIDE)))?;
    buffer(a, 24, OUT_OFFSET, Some((4, OUT_STRIDE)))?;
    let (token, tokens_done) = (a.label(), a.label());
    a.bind(token)?;
    a.cmp_imm64(22, 0)?;
    a.b_cond(Condition::Eq, tokens_done)?;
    token_bound(a, 9, 21, false)?;
    buffer(a, 2, MASKS_OFFSET, None)?;
    a.load(Width::Dword, 5, 31, POSITIONS)?;
    a.mul_reg64(5, 5, 21)?;
    a.add_reg64(2, 2, 5)?;
    buffer(a, 3, LANES_OFFSET, None)?;
    lane_masks(a)?;
    buffer(a, 2, LANES_OFFSET, None)?;
    a.mov_reg64(1, 23)?;
    a.mov_reg64(3, 24)?;
    bounded_token(a)?;
    // Next token: rows heads · row stride on, staging heads · RUN · 2 on.
    a.load(Width::Dword, 5, 31, HEADS)?;
    a.mul_reg64(6, 5, 13)?;
    a.add_reg64(23, 23, 6)?;
    a.load(Width::Dword, 6, 31, RUN)?;
    a.mul_reg64(6, 6, 5)?;
    a.lsl_imm64(6, 6, 1)?;
    a.add_reg64(24, 24, 6)?;
    a.add_imm64(21, 21, 1)?;
    a.sub_imm64(22, 22, 1)?;
    a.b(token)?;
    a.bind(tokens_done)?;
    phase_mark(a, 2)?;
    a.load(Width::Dword, 1, 31, BATCH)?;
    a.add_imm64(1, 1, 1)?;
    a.store(Width::Dword, 1, 31, BATCH)?;
    a.load(Width::Dword, 3, 31, NEXT_T0)?;
    a.load(Width::Dword, 2, 31, ROWS)?;
    a.cmp_reg64(3, 2)?;
    a.b_cond(Condition::Cs, finished)?;
    a.b(next)?;
    a.bind(finished)?;
    // The last batch's store, then the vector-unit batch.
    a.begin_tuc_queue_with_timeout(12, 13, 14, 16, Some(stalled))?;
    a.load(Width::Dword, 1, 31, BATCH)?;
    a.sub_imm64(1, 1, 1)?;
    a.mov_imm64(2, 1)?;
    a.and_reg64(4, 1, 2)?;
    store(a)?;
    a.mov_reg64(26, 27)?;
    post(a, 1, stalled)?;
    a.begin_tuc_queue_with_timeout(12, 13, 14, 16, Some(stalled))?;
    phase_mark(a, 1)?;
    a.load(Width::Dword, 3, 31, ROWS)?;
    vector_batch(a, stalled, data, page)?;
    phase_mark(a, 3)
}

/// Emit the replacement body of `softmax_rows`.
pub(crate) fn emit_softmax_rows(
    arguments: SoftmaxArguments,
) -> Result<NativeDeviceTask, String> {
    emit_softmax_rows_on(arguments, true)
}

/// `softmax_rows` with the vector-unit probabilities (`vector`) or with the
/// core's exponential, sum and division throughout.
pub(crate) fn emit_softmax_rows_on(
    arguments: SoftmaxArguments,
    vector: bool,
) -> Result<NativeDeviceTask, String> {
    let mut a = RngdAssembler::new();
    let (done, returned, unsupported, direct) =
        (a.label(), a.label(), a.label(), a.label());
    let bounded = a.label();
    let stalled = a.label();
    let (vector_data, vector_page) = (a.label(), a.label());
    a.reserve_stack(FRAME)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    for (slot, local) in [
        (arguments.scores, S_PTR),
        (arguments.mask, M_PTR),
        (arguments.probabilities, P_PTR),
    ] {
        a.load(Width::Dword, 1, 19, slot * 8)?;
        a.add_reg64(1, 20, 1)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    for (slot, local) in [
        (arguments.rows, ROWS),
        (arguments.heads, HEADS),
        (arguments.kv_heads, KV),
        (arguments.positions, POSITIONS),
    ] {
        a.load(Width::Dword, 1, 19, slot * 8)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    a.mov_imm64(1, u64::from(arguments.scale))?;
    a.add_reg64(1, 19, 1)?;
    a.load(Width::Word, 1, 1, 0)?;
    a.store(Width::Word, 1, 31, SCALE)?;
    a.store(Width::Dword, 31, 31, VECTOR)?;
    a.store(Width::Dword, 31, 31, BOUNDED)?;
    // Shapes: positions a positive multiple of 16 up to MAX_POSITIONS, KV
    // heads dividing the heads (kv · positions then a multiple of 16).
    a.load(Width::Dword, 1, 31, POSITIONS)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, unsupported)?;
    a.mov_imm64(2, 15)?;
    a.and_reg64(2, 1, 2)?;
    a.cmp_imm64(2, 0)?;
    a.b_cond(Condition::Ne, unsupported)?;
    a.mov_imm64(2, MAX_POSITIONS)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Hi, unsupported)?;
    a.load(Width::Dword, 2, 31, HEADS)?;
    a.load(Width::Dword, 3, 31, KV)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Eq, unsupported)?;
    a.udiv_reg64(4, 2, 3)?;
    a.mul_reg64(5, 4, 3)?;
    a.cmp_reg64(5, 2)?;
    a.b_cond(Condition::Ne, unsupported)?;
    a.cmp_imm64(4, 0)?;
    a.b_cond(Condition::Eq, unsupported)?;
    a.store(Width::Dword, 4, 31, GROUP)?;
    // Row bytes per token: scores heads·positions·kv·4, probabilities
    // heads·positions·2.
    a.mul_reg64(5, 2, 1)?;
    a.mul_reg64(6, 5, 3)?;
    a.lsl_imm64(5, 6, 2)?;
    a.store(Width::Dword, 5, 31, S_BYTES)?;
    a.lsl_imm64(6, 6, 1)?;
    a.store(Width::Dword, 6, 31, P_BYTES)?;
    a.store(Width::Dword, 1, 31, RUN)?;
    // Constants: s16 scale, v17 0x7fff, s18 floor, v30 0x10000, exp lanes.
    let constants = |a: &mut RngdAssembler| -> Result<(), String> {
        a.load(Width::Word, 1, 31, SCALE)?;
        a.fmov_s_from_w(16, 1)?;
        a.mov_imm64(1, 0x7fff)?;
        a.emit_word(three(0x4e04_0c00, HALF, 1, 0)); // dup v17.4s, w1
        a.mov_imm64(1, u64::from(FLOOR))?;
        a.emit_word(three(0x4e04_0c00, 18, 1, 0)); // dup v18.4s, w1
        a.mov_imm64(1, 0x1_0000)?;
        a.emit_word(three(0x4e04_0c00, LSB, 1, 0)); // dup v30.4s, w1
        exp_constants(a, &ELEMENTWISE_EXP, 1)
    };
    constants(&mut a)?;
    a.store(Width::Dword, 31, 31, TOKEN)?;
    // Pipelined path: HBM operands on 256-byte boundaries whose per-token
    // spans fit the buffers, mask rows whole 32-byte pieces.
    for local in [S_PTR, M_PTR, P_PTR] {
        a.load(Width::Dword, 1, 31, local)?;
        a.mov_imm64(2, LOCAL_WINDOW)?;
        a.cmp_reg64(1, 2)?;
        a.b_cond(Condition::Cc, direct)?;
        a.mov_imm64(2, 255)?;
        a.and_reg64(1, 1, 2)?;
        a.cmp_imm64(1, 0)?;
        a.b_cond(Condition::Ne, direct)?;
    }
    for (local, limit) in [
        (S_BYTES, IN_BYTES),
        (P_BYTES, OUT_BYTES),
        (POSITIONS, MASK_BYTES),
    ] {
        a.load(Width::Dword, 1, 31, local)?;
        a.mov_imm64(2, limit)?;
        a.cmp_reg64(1, 2)?;
        a.b_cond(Condition::Hi, direct)?;
        a.mov_imm64(2, 31)?;
        a.and_reg64(1, 1, 2)?;
        a.cmp_imm64(1, 0)?;
        a.b_cond(Condition::Ne, direct)?;
    }
    // Vector-unit probabilities: tokens fit the lead PE's slices, heads fit
    // its register-file rows and each head's KV block is whole 64-byte
    // fragments (the block transfers take the widest fragment that divides
    // the head rows).
    if vector {
        let (not_vector, not_bounded) = (a.label(), a.label());
        a.load(Width::Dword, 1, 31, HEADS)?;
        a.cmp_imm64(1, VECTOR_HEADS as u16)?;
        a.b_cond(Condition::Hi, not_vector)?;
        a.load(Width::Dword, 1, 31, POSITIONS)?;
        a.mov_imm64(2, 31)?;
        a.and_reg64(1, 1, 2)?;
        a.cmp_imm64(1, 0)?;
        a.b_cond(Condition::Ne, not_vector)?;
        // Bounded path: one or two KV heads, the rows in chunks whose mask
        // rows fit the mask buffer; more rows than one chunk take chunks of
        // VECTOR_TOKENS rows.
        a.load(Width::Dword, 1, 31, KV)?;
        a.cmp_imm64(1, 2)?;
        a.b_cond(Condition::Hi, not_bounded)?;
        a.load(Width::Dword, 1, 31, POSITIONS)?;
        a.mov_imm64(2, LANES_BYTES / 4)?;
        a.cmp_reg64(1, 2)?;
        a.b_cond(Condition::Hi, not_bounded)?;
        a.mov_imm64(2, MASKS_BYTES)?;
        a.udiv_reg64(2, 2, 1)?;
        a.mov_imm64(3, VECTOR_TOKENS)?;
        a.cmp_reg64(2, 3)?;
        a.csel64(2, 2, 3, Condition::Cc)?;
        a.store(Width::Dword, 2, 31, CHUNK_ROWS)?;
        a.load(Width::Dword, 1, 31, ROWS)?;
        // Rows beyond one chunk take chunks of VECTOR_TOKENS rows alone.
        let whole = a.label();
        a.cmp_reg64(1, 2)?;
        a.b_cond(Condition::Ls, whole)?;
        a.cmp_reg64(2, 3)?;
        a.b_cond(Condition::Cc, not_bounded)?;
        a.bind(whole)?;
        a.store(Width::Dword, 1, 31, ROWS_LEFT)?;
        a.cmp_reg64(1, 2)?;
        a.csel64(1, 1, 2, Condition::Cc)?;
        a.store(Width::Dword, 1, 31, ROWS)?;
        a.mov_imm64(1, 1)?;
        a.store(Width::Dword, 1, 31, VECTOR)?;
        a.store(Width::Dword, 1, 31, BOUNDED)?;
        a.b(bounded)?;
        a.bind(not_bounded)?;
        a.load(Width::Dword, 1, 31, ROWS)?;
        a.cmp_imm64(1, VECTOR_TOKENS as u16)?;
        a.b_cond(Condition::Hi, not_vector)?;
        a.mov_imm64(1, 1)?;
        a.store(Width::Dword, 1, 31, VECTOR)?;
        a.bind(not_vector)?;
    }
    // Load token X3 into set X4: scores (descriptor 0) and mask (1). The
    // destination lines leave the cache first: a dirty line of an earlier
    // stack user written back after the transfer would replace its bytes.
    let load = |a: &mut RngdAssembler, first: u8| -> Result<(), String> {
        a.load(Width::Dword, 9, 31, S_BYTES)?;
        a.mul_reg64(10, 9, 3)?;
        a.load(Width::Dword, 11, 31, S_PTR)?;
        a.add_reg64(10, 10, 11)?;
        buffer(a, 11, IN_OFFSET, Some((4, IN_STRIDE)))?;
        lines(a, DC_CIVAC, 11, 9)?;
        descriptor(a, first, 11, 10, 9)?;
        a.load(Width::Dword, 9, 31, POSITIONS)?;
        a.mul_reg64(10, 9, 3)?;
        a.load(Width::Dword, 11, 31, M_PTR)?;
        a.add_reg64(10, 10, 11)?;
        buffer(a, 11, MASK_OFFSET, Some((4, MASK_BYTES)))?;
        lines(a, DC_CIVAC, 11, 9)?;
        descriptor(a, first + 1, 11, 10, 9)
    };
    // Store token X3 from set X4 (descriptor `index`).
    let store = |a: &mut RngdAssembler, index: u8| -> Result<(), String> {
        a.load(Width::Dword, 9, 31, P_BYTES)?;
        a.mul_reg64(10, 9, 3)?;
        a.load(Width::Dword, 11, 31, P_PTR)?;
        a.add_reg64(10, 10, 11)?;
        buffer(a, 11, OUT_OFFSET, Some((4, OUT_STRIDE)))?;
        lines(a, DC_CVAC, 11, 9)?;
        descriptor(a, index, 10, 11, 9)?;
        // The head blocks also go to slice t's run.
        let skip = a.label();
        a.load(Width::Dword, 5, 31, VECTOR)?;
        a.cmp_imm64(5, 0)?;
        a.b_cond(Condition::Eq, skip)?;
        buffer(
            a,
            27 + index,
            DESCRIPTOR_OFFSET + 256 * u64::from(index + 1),
            None,
        )?;
        block_descriptor(a, 27 + index, true)?;
        a.bind(skip)
    };
    a.mov_imm64(3, 0)?;
    a.mov_imm64(4, 0)?;
    load(&mut a, 0)?;
    post(&mut a, 2, stalled)?;
    let (next, finished) = (a.label(), a.label());
    a.bind(next)?;
    a.begin_tuc_queue_with_timeout(12, 13, 14, 16, Some(stalled))?;
    a.load(Width::Dword, 3, 31, TOKEN)?;
    a.load(Width::Dword, 1, 31, ROWS)?;
    a.cmp_reg64(3, 1)?;
    a.b_cond(Condition::Cs, finished)?;
    // Token t arrived: drop stale lines of its scores and mask.
    a.mov_imm64(1, 1)?;
    a.and_reg64(4, 3, 1)?;
    buffer(&mut a, 11, IN_OFFSET, Some((4, IN_STRIDE)))?;
    a.load(Width::Dword, 9, 31, S_BYTES)?;
    lines(&mut a, DC_IVAC, 11, 9)?;
    buffer(&mut a, 11, MASK_OFFSET, Some((4, MASK_BYTES)))?;
    a.load(Width::Dword, 9, 31, POSITIONS)?;
    lines(&mut a, DC_IVAC, 11, 9)?;
    // Batch: store token t-1 with the load of token t+1.
    let (with_store, posted, store_only) = (a.label(), a.label(), a.label());
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Ne, with_store)?;
    a.load(Width::Dword, 1, 31, ROWS)?;
    a.cmp_imm64(1, 1)?;
    a.b_cond(Condition::Eq, posted)?;
    a.mov_imm64(3, 1)?;
    a.mov_imm64(4, 1)?;
    load(&mut a, 0)?;
    post(&mut a, 2, stalled)?;
    a.b(posted)?;
    a.bind(with_store)?;
    a.sub_imm64(3, 3, 1)?;
    a.mov_imm64(1, 1)?;
    a.and_reg64(4, 3, 1)?;
    store(&mut a, 2)?;
    a.load(Width::Dword, 3, 31, TOKEN)?;
    a.add_imm64(3, 3, 1)?;
    a.load(Width::Dword, 1, 31, ROWS)?;
    a.cmp_reg64(3, 1)?;
    a.b_cond(Condition::Cs, store_only)?;
    a.mov_imm64(1, 1)?;
    a.and_reg64(4, 3, 1)?;
    load(&mut a, 0)?;
    post_store(&mut a, 3, stalled)?;
    a.b(posted)?;
    a.bind(store_only)?;
    a.mov_reg64(26, 28)?;
    a.mov_reg64(27, 29)?;
    post_store(&mut a, 1, stalled)?;
    a.bind(posted)?;
    // Compute token t from set t&1.
    a.load(Width::Dword, 3, 31, TOKEN)?;
    a.mov_imm64(1, 1)?;
    a.and_reg64(4, 3, 1)?;
    buffer(&mut a, 1, IN_OFFSET, Some((4, IN_STRIDE)))?;
    buffer(&mut a, 2, MASK_OFFSET, Some((4, MASK_BYTES)))?;
    buffer(&mut a, 3, OUT_OFFSET, Some((4, OUT_STRIDE)))?;
    token(&mut a)?;
    a.load(Width::Dword, 3, 31, TOKEN)?;
    a.add_imm64(3, 3, 1)?;
    a.store(Width::Dword, 3, 31, TOKEN)?;
    a.b(next)?;
    a.bind(finished)?;
    // The last token's store.
    a.load(Width::Dword, 3, 31, ROWS)?;
    a.sub_imm64(3, 3, 1)?;
    a.mov_imm64(1, 1)?;
    a.and_reg64(4, 3, 1)?;
    store(&mut a, 0)?;
    post_store(&mut a, 1, stalled)?;
    a.begin_tuc_queue_with_timeout(12, 13, 14, 16, Some(stalled))?;
    if vector {
        a.load(Width::Dword, 1, 31, VECTOR)?;
        a.cmp_imm64(1, 0)?;
        a.b_cond(Condition::Eq, done)?;
        a.load(Width::Dword, 3, 31, ROWS)?;
        vector_batch(&mut a, stalled, vector_data, vector_page)?;
    }
    a.b(done)?;

    // Direct path: every token computed on its own addresses.
    a.bind(direct)?;
    let (direct_next, direct_done) = (a.label(), a.label());
    a.bind(direct_next)?;
    a.load(Width::Dword, 3, 31, TOKEN)?;
    a.load(Width::Dword, 1, 31, ROWS)?;
    a.cmp_reg64(3, 1)?;
    a.b_cond(Condition::Cs, direct_done)?;
    for (local, bytes, register) in [
        (S_PTR, S_BYTES, 1_u8),
        (M_PTR, POSITIONS, 2),
        (P_PTR, P_BYTES, 4),
    ] {
        a.load(Width::Dword, 5, 31, bytes)?;
        a.mul_reg64(5, 5, 3)?;
        a.load(Width::Dword, register, 31, local)?;
        a.add_reg64(register, register, 5)?;
    }
    a.mov_reg64(3, 4)?;
    token(&mut a)?;
    a.load(Width::Dword, 3, 31, TOKEN)?;
    a.add_imm64(3, 3, 1)?;
    a.store(Width::Dword, 3, 31, TOKEN)?;
    a.b(direct_next)?;
    a.bind(direct_done)?;
    a.b(done)?;

    if vector {
        a.bind(bounded)?;
        emit_bounded(&mut a, stalled, vector_data, vector_page)?;
        // Next chunk: the operands move past this chunk's rows.
        a.load(Width::Dword, 1, 31, ROWS)?;
        a.load(Width::Dword, 2, 31, ROWS_LEFT)?;
        a.sub_reg64(2, 2, 1)?;
        a.store(Width::Dword, 2, 31, ROWS_LEFT)?;
        a.cmp_imm64(2, 0)?;
        a.b_cond(Condition::Eq, done)?;
        for (local, bytes) in
            [(S_PTR, S_BYTES), (M_PTR, POSITIONS), (P_PTR, P_BYTES)]
        {
            a.load(Width::Dword, 3, 31, bytes)?;
            a.mul_reg64(3, 3, 1)?;
            a.load(Width::Dword, 4, 31, local)?;
            a.add_reg64(4, 4, 3)?;
            a.store(Width::Dword, 4, 31, local)?;
        }
        a.load(Width::Dword, 3, 31, CHUNK_ROWS)?;
        a.cmp_reg64(2, 3)?;
        a.csel64(2, 2, 3, Condition::Cc)?;
        a.store(Width::Dword, 2, 31, ROWS)?;
        constants(&mut a)?;
        a.b(bounded)?;
    }

    a.bind(unsupported)?;
    a.mov_imm64(0, 1)?;
    a.b(returned)?;
    a.bind(stalled)?;
    a.b(returned)?;
    a.bind(done)?;
    a.mov_imm64(0, 0)?;
    a.bind(returned)?;
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.release_stack(FRAME)?;
    a.ret(30)?;
    if vector {
        // Main templates and the SRAM page table on 64-byte boundaries.
        while !a.word_count().is_multiple_of(16) {
            a.emit_word(0xd503_201f);
        }
        a.bind(vector_data)?;
        a.append_data_aligned(&vector_mains()?, 4)?;
        while !a.word_count().is_multiple_of(16) {
            a.emit_word(0);
        }
        a.bind(vector_page)?;
        a.append_data_aligned(&crate::compiler::device::sram_page_table(), 4)?;
    }
    Ok(NativeDeviceTask {
        bytes: a.finish()?,
        required_load_alignment: 256,
    })
}

/// Leaf lowering of the masked row softmaxes `(scores, mask, probabilities,
/// rows, heads, kv_heads, positions, scale)` of each marked closure, selected
/// by structure.
pub(crate) struct SoftmaxLeaves;

impl crate::compiler::descriptor::LeafLowering for SoftmaxLeaves {
    fn name(&self) -> &str {
        "source softmax"
    }

    fn lower(
        &self,
        context: &crate::compiler::descriptor::LeafContext<'_>,
    ) -> Result<crate::compiler::descriptor::LeafLowered, String> {
        use crate::compiler::native_codegen::{Composite, composite};
        let mut bodies = Vec::new();
        for &record in context.closure {
            if composite(context.image, record) != Some(Composite::Softmax) {
                continue;
            }
            let task = emit_softmax_rows(SoftmaxArguments {
                scores: 0,
                mask: 1,
                probabilities: 2,
                rows: 3,
                heads: 4,
                kv_heads: 5,
                positions: 6,
                scale: crate::compiler::native_codegen::float_offset(0),
            })?;
            bodies.push(crate::compiler::descriptor::LeafBody {
                record,
                task,
                native_stack_bytes: STACK_BYTES,
            });
        }
        Ok(crate::compiler::descriptor::LeafLowered {
            bodies,
            workspace_bytes: 0,
        })
    }
}

/// Register-file slots of `transpose_bf16(source, target, rows, columns,
/// source_stride, target_stride)`.
#[derive(Copy, Clone, Debug)]
pub(crate) struct TransposeArguments {
    pub(crate) source: u32,
    pub(crate) target: u32,
    pub(crate) rows: u32,
    pub(crate) columns: u32,
    pub(crate) source_stride: u32,
    pub(crate) target_stride: u32,
}

/// `target[c·target_stride + r] = source[r·source_stride + c]`. Operands in
/// the PE-local window with whole 8×8 blocks transpose eight rows at a time
/// through three TRN stages; every other placement moves one element a step.
pub(crate) fn emit_transpose_bf16(
    arguments: TransposeArguments,
) -> Result<NativeDeviceTask, String> {
    let mut a = RngdAssembler::new();
    let (scalar, done) = (a.label(), a.label());
    a.sub_imm64(31, 31, 96)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    // X21 source, X22 target, X23 rows, X24 columns, X25/X26 strides (bytes).
    for (slot, register, base) in [
        (arguments.source, 21_u8, true),
        (arguments.target, 22, true),
        (arguments.rows, 23, false),
        (arguments.columns, 24, false),
        (arguments.source_stride, 25, false),
        (arguments.target_stride, 26, false),
    ] {
        a.load(Width::Dword, register, 19, slot * 8)?;
        if base {
            a.add_reg64(register, 20, register)?;
        }
    }
    a.lsl_imm64(25, 25, 1)?;
    a.lsl_imm64(26, 26, 1)?;
    a.mov_imm64(1, LOCAL_WINDOW)?;
    for register in [21_u8, 22] {
        a.cmp_reg64(register, 1)?;
        a.b_cond(Condition::Cs, scalar)?;
    }
    a.mov_imm64(1, 7)?;
    for register in [23_u8, 24] {
        a.and_reg64(2, register, 1)?;
        a.cmp_imm64(2, 0)?;
        a.b_cond(Condition::Ne, scalar)?;
    }
    // Blocks: X27 row, X28 column.
    let (rows, rows_done, columns, columns_done) =
        (a.label(), a.label(), a.label(), a.label());
    a.mov_imm64(27, 0)?;
    a.bind(rows)?;
    a.cmp_reg64(27, 23)?;
    a.b_cond(Condition::Cs, rows_done)?;
    a.mov_imm64(28, 0)?;
    a.bind(columns)?;
    a.cmp_reg64(28, 24)?;
    a.b_cond(Condition::Cs, columns_done)?;
    // X1 = source + row·stride + column·2.
    a.mul_reg64(1, 27, 25)?;
    a.add_reg64(1, 1, 21)?;
    a.lsl_imm64(2, 28, 1)?;
    a.add_reg64(1, 1, 2)?;
    for row in 0..8_u32 {
        a.emit_word(0x3dc0_0020 | row); // ldr qR, [x1]
        a.add_reg64(1, 1, 25)?;
    }
    for pair in 0..4_u8 {
        let (x, y) = (2 * pair, 2 * pair + 1);
        a.emit_word(three(0x4e40_2800, 16 + x, x, y)); // trn1 .8h
        a.emit_word(three(0x4e40_6800, 16 + y, x, y)); // trn2 .8h
    }
    for (t0, t2, u0, u2) in [
        (16_u8, 18, 24, 26),
        (17, 19, 25, 27),
        (20, 22, 28, 30),
        (21, 23, 29, 31),
    ] {
        a.emit_word(three(0x4e80_2800, u0, t0, t2)); // trn1 .4s
        a.emit_word(three(0x4e80_6800, u2, t0, t2)); // trn2 .4s
    }
    for (u, v, low, high) in [
        (24_u8, 28, 0_u8, 4),
        (25, 29, 1, 5),
        (26, 30, 2, 6),
        (27, 31, 3, 7),
    ] {
        a.emit_word(three(0x4ec0_2800, low, u, v)); // trn1 .2d
        a.emit_word(three(0x4ec0_6800, high, u, v)); // trn2 .2d
    }
    // X1 = target + column·stride + row·2.
    a.mul_reg64(1, 28, 26)?;
    a.add_reg64(1, 1, 22)?;
    a.lsl_imm64(2, 27, 1)?;
    a.add_reg64(1, 1, 2)?;
    for column in 0..8_u32 {
        a.emit_word(0x3d80_0020 | column); // str qC, [x1]
        a.add_reg64(1, 1, 26)?;
    }
    a.add_imm64(28, 28, 8)?;
    a.b(columns)?;
    a.bind(columns_done)?;
    a.add_imm64(27, 27, 8)?;
    a.b(rows)?;
    a.bind(rows_done)?;
    a.b(done)?;
    // One element a step.
    a.bind(scalar)?;
    let (row_loop, row_end, column_loop, column_end) =
        (a.label(), a.label(), a.label(), a.label());
    a.mov_imm64(27, 0)?;
    a.bind(row_loop)?;
    a.cmp_reg64(27, 23)?;
    a.b_cond(Condition::Cs, row_end)?;
    a.mov_imm64(28, 0)?;
    a.bind(column_loop)?;
    a.cmp_reg64(28, 24)?;
    a.b_cond(Condition::Cs, column_end)?;
    a.mul_reg64(1, 27, 25)?;
    a.add_reg64(1, 1, 21)?;
    a.lsl_imm64(2, 28, 1)?;
    a.add_reg64(1, 1, 2)?;
    a.load(Width::Half, 3, 1, 0)?;
    a.mul_reg64(1, 28, 26)?;
    a.add_reg64(1, 1, 22)?;
    a.lsl_imm64(2, 27, 1)?;
    a.add_reg64(1, 1, 2)?;
    a.store(Width::Half, 3, 1, 0)?;
    a.add_imm64(28, 28, 1)?;
    a.b(column_loop)?;
    a.bind(column_end)?;
    a.add_imm64(27, 27, 1)?;
    a.b(row_loop)?;
    a.bind(row_end)?;
    a.bind(done)?;
    a.mov_imm64(0, 0)?;
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.add_imm64(31, 31, 96)?;
    a.ret(30)?;
    Ok(NativeDeviceTask {
        bytes: a.finish()?,
        required_load_alignment: 256,
    })
}

/// Leaf lowering of the strided BF16 transposes of each closure, selected by
/// structure.
pub(crate) struct TransposeLeaves;

impl crate::compiler::descriptor::LeafLowering for TransposeLeaves {
    fn name(&self) -> &str {
        "source transpose"
    }

    fn lower(
        &self,
        context: &crate::compiler::descriptor::LeafContext<'_>,
    ) -> Result<crate::compiler::descriptor::LeafLowered, String> {
        use crate::compiler::native_codegen::{Composite, composite};
        let mut bodies = Vec::new();
        for &record in context.closure {
            if composite(context.image, record) != Some(Composite::Transpose) {
                continue;
            }
            let task = emit_transpose_bf16(TransposeArguments {
                source: 0,
                target: 1,
                rows: 2,
                columns: 3,
                source_stride: 4,
                target_stride: 5,
            })?;
            bodies.push(crate::compiler::descriptor::LeafBody {
                record,
                task,
                native_stack_bytes: 112,
            });
        }
        Ok(crate::compiler::descriptor::LeafLowered {
            bodies,
            workspace_bytes: 0,
        })
    }
}

/// The transfer descriptor at X{at}: X{src} → X{dst} in fragments of
/// X{fragment} bytes over `axes`, each `(count, source stride, destination
/// stride)` registers (X31 reads as zero), then cleaned. Uses X7, X8.
pub(crate) fn transfer_descriptor(
    a: &mut RngdAssembler,
    at: u8,
    src: u8,
    dst: u8,
    fragment: u8,
    axes: &[(u8, u8, u8)],
) -> Result<(), String> {
    if axes.len() > 7 {
        return Err(String::from("transfer descriptor axes"));
    }
    for offset in (0..256).step_by(8) {
        a.store(Width::Dword, 31, at, offset)?;
    }
    a.store(Width::Dword, src, at, 0x10)?;
    a.store(Width::Dword, dst, at, 0x18)?;
    a.mov_imm64(7, 1)?;
    for (limits, strides, side) in
        [(0x20_u32, 0x30_u32, 0_usize), (0x50, 0x60, 1)]
    {
        for axis in 0..8_usize {
            let register = if axis >= 1 && axis <= axes.len() {
                axes[axis - 1].0
            } else {
                7
            };
            a.store(Width::Half, register, at, limits + 2 * axis as u32)?;
        }
        a.store(Width::Word, fragment, at, strides)?;
        for (index, axis) in axes.iter().enumerate() {
            let stride = if side == 0 { axis.1 } else { axis.2 };
            a.store(Width::Word, stride, at, strides + 4 * (index as u32 + 1))?;
        }
    }
    a.dsb_sy();
    for line in (0..256).step_by(64) {
        a.add_imm64(8, at, line)?;
        a.dc_cvac(8)?;
    }
    a.dsb_sy();
    Ok(())
}

/// X{dst} = the widest of 256, 128, 64 and 32 bytes that divides X{value}.
/// Uses X{scratch}.
pub(crate) fn fragment_of(
    a: &mut RngdAssembler,
    dst: u8,
    value: u8,
    scratch: u8,
) -> Result<(), String> {
    widest_fragment(a, dst, value, scratch)
}

/// Start the dense body's phase clock. Uses X9.
fn dense_phase_reset(a: &mut RngdAssembler) -> Result<(), String> {
    if phase_base().is_none() {
        return Ok(());
    }
    a.emit_word(0xd53b_e049); // mrs x9, cntvct_el0
    a.store(Width::Dword, 9, 31, E_TICKS)
}

/// Add the ticks since the last mark to phase `index` (20 setup and +0
/// fill, 21 a chunk's batch). Uses X9..X12.
fn dense_phase_mark(a: &mut RngdAssembler, index: u64) -> Result<(), String> {
    let Some(base) = phase_base() else {
        return Ok(());
    };
    a.emit_word(0xd53b_e049); // mrs x9, cntvct_el0
    a.load(Width::Dword, 10, 31, E_TICKS)?;
    a.store(Width::Dword, 9, 31, E_TICKS)?;
    a.sub_reg64(9, 9, 10)?;
    a.mov_imm64(10, base + 16 * index)?;
    a.emit_word(0xa940_314b); // ldp x11, x12, [x10]
    a.emit_word(0x9100_056b); // add x11, x11, #1
    a.emit_word(0x8b09_018c); // add x12, x12, x9
    a.emit_word(0xa900_314b); // stp x11, x12, [x10]
    a.dc_civac(10)
}

/// X{dst} = region base + `offset`. Uses X10.
fn dense_region(
    a: &mut RngdAssembler,
    dst: u8,
    offset: u64,
) -> Result<(), String> {
    a.load(Width::Dword, dst, 31, E_REGION)?;
    if offset == 0 {
        return Ok(());
    }
    a.mov_imm64(10, offset)?;
    a.add_reg64(dst, dst, 10)
}

/// Body of the dense path's probabilities over register-file slots 0..7:
/// scores `S[rows·heads, kv·positions]` FP32 (KV blocks of `positions` back
/// to back), weight rows `MW[rows, positions]` and offset rows
/// `MC[rows, positions]` FP32, probabilities `P[rows·heads, kv·positions]`
/// BF16, rows, heads, kv heads, positions. The caller holds heads within
/// VECTOR_HEADS, positions a multiple of 32 within 256, and every operand on
/// 256-byte boundaries in HBM.
pub(crate) fn emit_dense_probabilities() -> Result<NativeDeviceTask, String> {
    use crate::compiler::isa::TucCommand as C;
    use crate::compiler::native_stream::{
        BRANCH_COUNT16, Pair, pair_main, pair_main_f32, pair_patch,
    };
    let mut a = RngdAssembler::new();
    let (returned, stalled, chunk, finished, filled, skip) = (
        a.label(),
        a.label(),
        a.label(),
        a.label(),
        a.label(),
        a.label(),
    );
    a.b(skip)?;
    let mut pair_bytes = Vec::new();
    for main in [
        pair_main_f32(Pair::Mul, DS, DMW, DV)?,
        pair_main(Pair::Add, true, DMC, DV, 0)?,
    ] {
        pair_bytes.extend_from_slice(main.bytes());
        pair_bytes
            .resize(pair_bytes.len().next_multiple_of(MAIN_STEP as usize), 0);
    }
    let pair_data = a.append_data_aligned(&pair_bytes, 16)?;
    let vector_data = a.append_data_aligned(&vector_mains()?, 16)?;
    let page =
        a.append_data_aligned(&crate::compiler::device::sram_page_table(), 64)?;
    a.bind(skip)?;
    a.reserve_stack(E_FRAME)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    dense_phase_reset(&mut a)?;
    for (slot, local) in [(0_u32, E_S), (1, E_MW), (2, E_MC), (3, E_P)] {
        a.load(Width::Dword, 1, 19, slot * 8)?;
        a.add_reg64(1, 20, 1)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    for (slot, local) in [(4_u32, E_LEFT), (5, E_HEADS), (6, E_KV), (7, E_POS)]
    {
        a.load(Width::Dword, 1, 19, slot * 8)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    a.load(Width::Dword, 1, 31, E_HEADS)?;
    a.load(Width::Dword, 2, 31, E_KV)?;
    a.load(Width::Dword, 3, 31, E_POS)?;
    a.udiv_reg64(4, 1, 2)?;
    a.store(Width::Dword, 4, 31, E_GROUP)?;
    a.mul_reg64(4, 1, 3)?;
    a.add_imm64(4, 4, 127)?;
    a.lsr_imm64(4, 4, 7)?;
    a.store(Width::Dword, 4, 31, E_UNITS)?;
    a.mul_reg64(4, 2, 3)?;
    a.lsl_imm64(4, 4, 1)?;
    a.store(Width::Dword, 4, 31, E_W2)?;
    a.add_imm64(1, 31, E_LOCALS as u16)?;
    a.add_imm64(1, 1, 255)?;
    a.align_down_256(1, 1)?;
    a.store(Width::Dword, 1, 31, E_REGION)?;
    // The lead PE window: ((([0xfffe0] + 0x80) << 3) + ([0xfffe8] & 3)) << 29.
    a.mov_imm64(3, 0xfffe0)?;
    a.load(Width::Dword, 2, 3, 0)?;
    a.load(Width::Dword, 4, 3, 8)?;
    a.add_imm64(2, 2, 0x80)?;
    a.lsl_imm64(2, 2, 3)?;
    a.mov_imm64(3, 3)?;
    a.and_reg64(4, 4, 3)?;
    a.add_reg64(2, 2, 4)?;
    a.lsl_imm64(2, 2, 29)?;
    a.store(Width::Dword, 2, 31, E_WINDOW)?;
    // Main copies: the pair Mains, then the vector Mains and their pieces.
    for (data, offset, bytes) in [
        (pair_data, ER_PAIR, 2 * MAIN_STEP),
        (vector_data, ER_VECTOR, 3 * MAIN_STEP + 3 * 64),
    ] {
        a.adr(1, data)?;
        dense_region(&mut a, 2, offset)?;
        a.mov_imm64(4, bytes / 8)?;
        // X3 and X5..X8 take new values below.
        crate::compiler::native_core::copy_words(
            &mut a,
            1,
            2,
            4,
            3,
            [5, 6, 7, 8],
        )?;
    }
    for index in 0..2_u64 {
        dense_region(&mut a, 23, ER_PAIR + MAIN_STEP * index)?;
        a.load(Width::Dword, 3, 31, E_UNITS)?;
        pair_patch(&mut a)?;
    }
    // Vector Mains over `heads` rows of `positions`: X4 flits, X5 accesses
    // per row, X6 flits per row, X7 register-file rows per result.
    dense_region(&mut a, 23, ER_VECTOR)?;
    a.load(Width::Dword, 1, 31, E_HEADS)?;
    a.load(Width::Dword, 2, 31, E_POS)?;
    a.mul_reg64(4, 1, 2)?;
    a.lsr_imm64(4, 4, 3)?;
    a.lsr_imm64(5, 2, 2)?;
    a.lsr_imm64(6, 2, 3)?;
    a.add_imm64(7, 1, 7)?;
    a.lsr_imm64(7, 7, 3)?;
    for main in 0..3_u32 {
        let at = main * MAIN_STEP as u32;
        a.store(Width::Half, 4, 23, at + 0x20)?;
        a.store(Width::Word, 4, 23, at + 0x50)?;
        if main < 2 {
            a.store(Width::Byte, 5, 23, at + 0x3b3)?;
            a.lsr_imm64(8, 5, 8)?;
            a.store(Width::Byte, 8, 23, at + 0x3b4)?;
            a.store(Width::Half, 5, 23, at + 0x3c0)?;
            a.store(Width::Half, 1, 23, at + 0x3c2)?;
        }
        if main > 0 {
            for indexer in [0x468_u32, 0x488] {
                if main == 1 && indexer == 0x488 {
                    continue;
                }
                a.store(Width::Half, 6, 23, at + indexer + 2)?;
                a.store(Width::Half, 1, 23, at + indexer + 4)?;
            }
        }
        if main == 2 {
            a.store(Width::Half, 4, 23, at + 0x110)?;
            a.lsl_imm64(8, 7, 5)?;
            a.store(Width::Half, 8, 23, at + 0x45a)?;
        }
    }
    let pieces = 3 * MAIN_STEP as u32;
    a.mov_imm64(9, u64::from(pieces))?;
    a.add_reg64(9, 23, 9)?;
    a.store(Width::Byte, 7, 9, 64 + 0x12)?;
    a.store(Width::Byte, 7, 9, 128 + 0x10)?;
    a.store(Width::Byte, 7, 9, 128 + 0x12)?;
    // Zero fragment, then clean the region's Mains and fragment.
    dense_region(&mut a, 1, ER_ZERO)?;
    for offset in (0..256).step_by(8) {
        a.store(Width::Dword, 31, 1, offset)?;
    }
    a.dsb_sy();
    dense_region(&mut a, 1, ER_PAIR)?;
    a.mov_imm64(4, 0)?;
    a.mov_imm64(6, ER_ZERO + 256 - ER_PAIR)?;
    let clean = a.label();
    a.bind(clean)?;
    a.add_reg64(5, 1, 4)?;
    a.dc_cvac(5)?;
    a.add_imm64(4, 4, 64)?;
    a.cmp_reg64(4, 6)?;
    a.b_cond(Condition::Cc, clean)?;
    a.dsb_sy();
    // LOADSFR operand words: page table, pieces, the five Mains.
    a.adr(1, page)?;
    a.mov_imm64(2, 0xff_0200_1000_0000)?;
    a.orr_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 31, E_OPS)?;
    for (slot, sfr, piece) in [
        (1_u32, 0xff_0100_u64, 0_u32),
        (2, 0xff_0140, 0),
        (3, 0xff_0180, 1),
        (4, 0xff_01c0, 0),
        (5, 0xff_0180, 2),
    ] {
        a.mov_imm64(1, u64::from(pieces + 64 * piece))?;
        a.add_reg64(1, 23, 1)?;
        a.mov_imm64(2, (sfr << 32) | (8 << 24))?;
        a.orr_reg64(1, 1, 2)?;
        a.store(Width::Dword, 1, 31, E_OPS + 8 * slot)?;
    }
    for (slot, offset) in [
        (6_u32, ER_PAIR),
        (7, ER_PAIR + MAIN_STEP),
        (8, ER_VECTOR),
        (9, ER_VECTOR + MAIN_STEP),
        (10, ER_VECTOR + 2 * MAIN_STEP),
    ] {
        dense_region(&mut a, 1, offset)?;
        a.mov_imm64(2, 0xff_1000_a500_0000)?;
        a.orr_reg64(1, 1, 2)?;
        a.store(Width::Dword, 1, 31, E_OPS + 8 * slot)?;
    }
    let imm = TucOperand::Immediate;
    let empty = [imm(0); 4];
    let stack = |slot: u32| {
        [TucOperand::Stack(E_OPS + 8 * slot), imm(0), imm(0), imm(0)]
    };
    let load = C::registers(4, [0; 4], false)?;
    let dma = C::dma_w([0, 1, 2, 3])?;
    let wait_dma = C::wait(false, 1, 0);
    let spread = |kind: u32| -> [TucOperand; 4] {
        std::array::from_fn(|pe| {
            TucOperand::Stack(E_SLOTS + 32 * kind + 8 * pe as u32)
        })
    };
    // Probability rows of several KV heads: +0 over every row first, each
    // fused PE over its run of ceil(rows / PEs) rows from a zero fragment
    // that the first transfer puts in its slice 0.
    a.load(Width::Dword, 1, 31, E_KV)?;
    a.cmp_imm64(1, 1)?;
    a.b_cond(Condition::Ls, filled)?;
    a.load(Width::Dword, 1, 31, E_LEFT)?;
    a.add_imm64(1, 1, (E_PES - 1) as u16)?;
    a.lsr_imm64(1, 1, E_PES.trailing_zeros() as u8)?;
    a.store(Width::Dword, 1, 31, E_SHARE)?;
    for pe in 0..E_PES {
        let (empty, described) = (a.label(), a.label());
        // X19 = the PE's first row, X11 = its rows.
        a.load(Width::Dword, 1, 31, E_SHARE)?;
        a.mov_imm64(2, pe)?;
        a.mul_reg64(19, 1, 2)?;
        a.load(Width::Dword, 2, 31, E_LEFT)?;
        a.cmp_reg64(2, 19)?;
        a.b_cond(Condition::Ls, empty)?;
        a.sub_reg64(11, 2, 19)?;
        a.cmp_reg64(11, 1)?;
        a.csel64(11, 11, 1, Condition::Cc)?;
        dense_region(&mut a, 21, ER_CHUNK + 256 * pe)?;
        dense_region(&mut a, 22, ER_CHUNK + 256 * (E_PES + pe))?;
        dense_region(&mut a, 1, ER_ZERO)?;
        if pe > 0 {
            a.load(Width::Dword, 10, 31, E_WINDOW)?;
            a.add_reg64(1, 1, 10)?;
        }
        a.mov_imm64(2, SLICE_WINDOW + u64::from(DZERO))?;
        a.mov_imm64(3, 256)?;
        transfer_descriptor(&mut a, 21, 1, 2, 3, &[])?;
        // X12 row bytes / fragment, X13 fragment, X14 row bytes.
        a.load(Width::Dword, 1, 31, E_HEADS)?;
        a.load(Width::Dword, 14, 31, E_W2)?;
        a.mul_reg64(14, 14, 1)?;
        fragment_of(&mut a, 13, 14, 5)?;
        a.udiv_reg64(12, 14, 13)?;
        a.mov_imm64(1, SLICE_WINDOW + u64::from(DZERO))?;
        a.load(Width::Dword, 2, 31, E_P)?;
        a.mul_reg64(3, 19, 14)?;
        a.add_reg64(2, 2, 3)?;
        transfer_descriptor(
            &mut a,
            22,
            1,
            2,
            13,
            &[(12, 31, 13), (11, 31, 14)],
        )?;
        for (kind, register) in [21_u8, 22].into_iter().enumerate() {
            if pe > 0 {
                a.load(Width::Dword, 10, 31, E_WINDOW)?;
                a.add_reg64(register, register, 10)?;
            }
            a.store(
                Width::Dword,
                register,
                31,
                E_SLOTS + 32 * kind as u32 + 8 * pe as u32,
            )?;
        }
        a.b(described)?;
        a.bind(empty)?;
        a.mov_imm64(1, 0xffff_ffff)?;
        for kind in 0..2_u32 {
            a.store(Width::Dword, 1, 31, E_SLOTS + 32 * kind + 8 * pe as u32)?;
        }
        a.bind(described)?;
    }
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(stalled))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(
        &[
            (dma, spread(0)),
            (wait_dma, empty),
            (dma, spread(1)),
            (wait_dma, empty),
        ],
        11,
        [12, 13, 14, 15],
        Some(stalled),
    )?;
    a.bind(filled)?;
    dense_phase_mark(&mut a, 20)?;

    a.bind(chunk)?;
    a.load(Width::Dword, 1, 31, E_LEFT)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, finished)?;
    a.mov_imm64(2, VECTOR_TOKENS * E_PES)?;
    a.cmp_reg64(1, 2)?;
    a.csel64(1, 1, 2, Condition::Cc)?;
    a.store(Width::Dword, 1, 31, E_N)?;
    // Tokens per PE: ceil(n / PEs).
    a.add_imm64(1, 1, (E_PES - 1) as u16)?;
    a.lsr_imm64(1, 1, E_PES.trailing_zeros() as u8)?;
    a.store(Width::Dword, 1, 31, E_SHARE)?;
    for pe in 0..E_PES {
        let (empty, filled) = (a.label(), a.label());
        // X19 = the PE's first token, X11 = its tokens.
        a.load(Width::Dword, 1, 31, E_SHARE)?;
        a.mov_imm64(2, pe)?;
        a.mul_reg64(19, 1, 2)?;
        a.load(Width::Dword, 2, 31, E_N)?;
        a.cmp_reg64(2, 19)?;
        a.b_cond(Condition::Ls, empty)?;
        a.sub_reg64(11, 2, 19)?;
        a.cmp_reg64(11, 1)?;
        a.csel64(11, 11, 1, Condition::Cc)?;
        // Descriptors X21 scores, X22 weights, X24 offsets, X26
        // probabilities. X12 positions·4, X13 fragment, X14 count, X15
        // group, X16 kv, X17 heads, X18 row bytes FP32 (kv·positions·4).
        for (register, kind) in [(21_u8, 0_u64), (22, 1), (24, 2), (26, 3)] {
            dense_region(
                &mut a,
                register,
                ER_CHUNK + 256 * (E_PES * kind + pe),
            )?;
        }
        a.load(Width::Dword, 12, 31, E_POS)?;
        a.lsl_imm64(12, 12, 2)?;
        fragment_of(&mut a, 13, 12, 5)?;
        a.udiv_reg64(14, 12, 13)?;
        a.load(Width::Dword, 15, 31, E_GROUP)?;
        a.load(Width::Dword, 16, 31, E_KV)?;
        a.load(Width::Dword, 17, 31, E_HEADS)?;
        a.load(Width::Dword, 18, 31, E_W2)?;
        a.lsl_imm64(18, 18, 1)?;
        // Scores: [fragments, group head, kv block, token] → slices.
        // X1 source, X2 destination; X3 group·row + positions·4, X4 group ·
        // positions·4, X5 heads·row, X6 slice stride.
        a.mul_reg64(3, 15, 18)?;
        a.add_reg64(3, 3, 12)?;
        a.mul_reg64(4, 15, 12)?;
        a.mul_reg64(5, 17, 18)?;
        a.mov_imm64(6, SLICE_STRIDE)?;
        a.load(Width::Dword, 1, 31, E_S)?;
        a.mul_reg64(2, 19, 5)?;
        a.add_reg64(1, 1, 2)?;
        a.mov_imm64(2, SLICE_WINDOW + u64::from(DS))?;
        transfer_descriptor(
            &mut a,
            21,
            1,
            2,
            13,
            &[(14, 13, 13), (15, 18, 12), (16, 3, 4), (11, 5, 6)],
        )?;
        // Weight and offset rows: one per token, repeated for every head.
        for (register, local, sram) in [(22_u8, E_MW, DMW), (24, E_MC, DMC)] {
            a.load(Width::Dword, 1, 31, local)?;
            a.mul_reg64(2, 19, 12)?;
            a.add_reg64(1, 1, 2)?;
            a.mov_imm64(2, SLICE_WINDOW + u64::from(sram))?;
            transfer_descriptor(
                &mut a,
                register,
                1,
                2,
                13,
                &[(14, 13, 13), (17, 31, 12), (11, 12, 6)],
            )?;
        }
        // Probabilities: slices → each head's KV block. X12 positions·2, X13
        // fragment, X14 count, X18 row bytes BF16, X3 group·positions·2, X4
        // group·row + positions·2, X5 heads·row.
        a.load(Width::Dword, 12, 31, E_POS)?;
        a.lsl_imm64(12, 12, 1)?;
        fragment_of(&mut a, 13, 12, 5)?;
        a.udiv_reg64(14, 12, 13)?;
        a.load(Width::Dword, 18, 31, E_W2)?;
        a.mul_reg64(3, 15, 12)?;
        a.mul_reg64(4, 15, 18)?;
        a.add_reg64(4, 4, 12)?;
        a.mul_reg64(5, 17, 18)?;
        a.mov_imm64(1, SLICE_WINDOW)?;
        a.load(Width::Dword, 2, 31, E_P)?;
        a.mul_reg64(7, 19, 5)?;
        a.add_reg64(2, 2, 7)?;
        transfer_descriptor(
            &mut a,
            26,
            1,
            2,
            13,
            &[(14, 13, 13), (15, 12, 18), (16, 3, 4), (11, 6, 5)],
        )?;
        // Slots: the descriptor through the lead window for PE p > 0.
        for (kind, register) in [21_u8, 22, 24, 26].into_iter().enumerate() {
            if pe > 0 {
                a.load(Width::Dword, 10, 31, E_WINDOW)?;
                a.add_reg64(register, register, 10)?;
            }
            a.store(
                Width::Dword,
                register,
                31,
                E_SLOTS + 32 * kind as u32 + 8 * pe as u32,
            )?;
        }
        a.b(filled)?;
        a.bind(empty)?;
        a.mov_imm64(1, 0xffff_ffff)?;
        for kind in 0..4_u32 {
            a.store(Width::Dword, 1, 31, E_SLOTS + 32 * kind + 8 * pe as u32)?;
        }
        a.bind(filled)?;
    }
    let branch = (
        C::registers(2, [0, 1, 0, 0], false)?,
        [
            imm(BRANCH_COUNT16),
            imm(0x0000_0008_00ff_1230),
            imm(0),
            imm(0),
        ],
    );
    let mut commands = vec![
        (
            C::imm_to_sfr(0, 1)?,
            [imm(0x0000_0001_00ff_0030), imm(0), imm(0), imm(0)],
        ),
        (load, stack(0)),
        (
            C::imm_to_sfr(0, 128)?,
            [imm(0x0000_0001_00ff_0200), imm(0), imm(0), imm(0)],
        ),
    ];
    for kind in 0..3_u32 {
        commands.extend([(dma, spread(kind)), (wait_dma, empty)]);
    }
    for main in [6_u32, 7] {
        commands.extend([
            (load, stack(main)),
            branch,
            (C::execute(false, 0, 0x2b), empty),
            (C::wait(false, 0, 0), empty),
        ]);
    }
    for (row, main) in [(3_u32, 8_u32), (5, 9)] {
        for slot in [1, 2, row, 4] {
            commands.push((load, stack(slot)));
        }
        commands.extend([
            (load, stack(main)),
            (C::execute(false, 0, 0x20b), empty),
            (C::wait(false, 0, 0), empty),
        ]);
    }
    commands.extend([
        (load, stack(10)),
        (C::execute(false, 0, 0x2b), empty),
        (C::wait(false, 0, 0), empty),
        (dma, spread(3)),
        (wait_dma, empty),
    ]);
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(stalled))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(
        &commands,
        11,
        [12, 13, 14, 15],
        Some(stalled),
    )?;
    dense_phase_mark(&mut a, 21)?;
    // Next chunk: scores and probabilities n·heads rows on, weight and offset
    // rows n rows on.
    a.load(Width::Dword, 11, 31, E_N)?;
    a.load(Width::Dword, 17, 31, E_HEADS)?;
    a.load(Width::Dword, 18, 31, E_W2)?;
    a.mul_reg64(1, 11, 17)?;
    a.mul_reg64(1, 1, 18)?;
    a.load(Width::Dword, 2, 31, E_P)?;
    a.add_reg64(2, 2, 1)?;
    a.store(Width::Dword, 2, 31, E_P)?;
    a.load(Width::Dword, 2, 31, E_S)?;
    a.add_reg64(2, 2, 1)?;
    a.add_reg64(2, 2, 1)?;
    a.store(Width::Dword, 2, 31, E_S)?;
    a.load(Width::Dword, 1, 31, E_POS)?;
    a.mul_reg64(1, 1, 11)?;
    a.lsl_imm64(1, 1, 2)?;
    for local in [E_MW, E_MC] {
        a.load(Width::Dword, 2, 31, local)?;
        a.add_reg64(2, 2, 1)?;
        a.store(Width::Dword, 2, 31, local)?;
    }
    a.load(Width::Dword, 1, 31, E_LEFT)?;
    a.sub_reg64(1, 1, 11)?;
    a.store(Width::Dword, 1, 31, E_LEFT)?;
    a.b(chunk)?;
    a.bind(finished)?;
    a.mov_imm64(0, 0)?;
    a.b(returned)?;
    a.bind(stalled)?;
    a.bind(returned)?;
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.release_stack(E_FRAME)?;
    a.ret(30)?;
    Ok(NativeDeviceTask {
        bytes: a.finish()?,
        required_load_alignment: 256,
    })
}
