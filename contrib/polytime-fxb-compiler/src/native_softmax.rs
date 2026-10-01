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
//! 128 positions) the core writes each head's BF16 masked scores into its KV
//! block and the floor past the last enabled position; the token's head
//! blocks also go to slice t of the lead PE. After the last token three
//! Mains reduce each row's maximum and exponential sum into vector register
//! file rows and write `bf16(exp(x - max) / sum)` in place, and one DMA puts
//! the rows into the heads' KV blocks.

use crate::{device::NativeDeviceTask,
    isa::{Condition, Label, RngdAssembler, TucCommand, TucOperand, Width},
    native_core::{ELEMENTWISE_EXP, HALF, LSB, exp8, exp_constants, narrow8, three}};

/// Register-file slots of the leaf: seven integer slots and the FP32 scale.
#[derive(Clone, Copy, Debug)]
pub struct SoftmaxArguments {
    pub scores: u32,
    pub mask: u32,
    pub probabilities: u32,
    pub rows: u32,
    pub heads: u32,
    pub kv_heads: u32,
    pub positions: u32,
    pub scale: u32,
}

const LOCAL_WINDOW: u64 = 0x1000_0000;
/// Widest key range: the per-head value buffer holds 4096 FP32.
const MAX_POSITIONS: u64 = 4096;
const IN_BYTES: u64 = 16 * 1024;
const OUT_BYTES: u64 = 8 * 1024;
const MASK_BYTES: u64 = 256;

// Frame locals after the saved X19..X30.
const S_PTR: u32 = 96;
const M_PTR: u32 = 104;
const P_PTR: u32 = 112;
const ROWS: u32 = 120;
const HEADS: u32 = 128;
const KV: u32 = 136;
const POSITIONS: u32 = 144;
const S_BYTES: u32 = 152;
const P_BYTES: u32 = 160;
const TOKEN: u32 = 168;
const GROUP: u32 = 176;
const SCALE: u32 = 184;
/// Nonzero when the probabilities come from the vector units.
const VECTOR: u32 = 192;
/// LOADSFR operand words of the vector-unit batch.
const OPERANDS: u32 = 200;
const LOCALS: u32 = 384;
// Buffer offsets from the 256-byte aligned base above the locals.
const T_OFFSET: u64 = 0;
const IN_OFFSET: u64 = MAX_POSITIONS * 4;
const IN_STRIDE: u64 = IN_BYTES + 1024;
const MASK_OFFSET: u64 = IN_OFFSET + 2 * IN_STRIDE;
const OUT_OFFSET: u64 = MASK_OFFSET + 2 * MASK_BYTES;
const OUT_STRIDE: u64 = OUT_BYTES + 512;
const DESCRIPTOR_OFFSET: u64 = OUT_OFFSET + 2 * OUT_STRIDE;
/// Descriptors 0, 1 load a token, 2, 3 store it (probability rows and the
/// slice run), 4 moves the vector-unit probabilities.
const DESCRIPTORS: u64 = 5;
const MAINS_OFFSET: u64 = DESCRIPTOR_OFFSET + DESCRIPTORS * 256;
const MAIN_STEP: u64 = 1344;
const PIECES_OFFSET: u64 = MAINS_OFFSET + 3 * MAIN_STEP;
const FRAME: u32 = LOCALS + 256 + (PIECES_OFFSET + 3 * 64) as u32;
/// Native stack of the softmax body.
pub const STACK_BYTES: usize = FRAME as usize + 16;

const DC_IVAC: u32 = 0xd508_7620;
const DC_CVAC: u32 = 0xd50b_7a20;
const DC_CIVAC: u32 = 0xd50b_7e20;
const FLOOR: u32 = 0xff7f_0000;

/// X{dst} = aligned buffer base + `offset` (+ X{set} · `stride`). Uses X5, X6.
fn buffer(a: &mut RngdAssembler, dst: u8, offset: u64, set: Option<(u8, u64)>)
    -> Result<(), String>
{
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
fn lines(a: &mut RngdAssembler, word: u32, base: u8, bytes: u8) -> Result<(), String> {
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
fn descriptor(a: &mut RngdAssembler, index: u8, destination: u8, source: u8, bytes: u8)
    -> Result<(), String>
{
    let register = 26 + index;
    buffer(a, register, DESCRIPTOR_OFFSET + 256 * u64::from(index), None)?;
    for offset in (0..256).step_by(8) {
        a.store(Width::Dword, 31, register, offset)?;
    }
    a.store(Width::Dword, source, register, 0x10)?;
    a.store(Width::Dword, destination, register, 0x18)?;
    let (fine, set) = (a.label(), a.label());
    a.mov_imm64(5, 255)?;
    a.orr_reg64(6, source, destination)?;
    a.orr_reg64(6, 6, bytes)?;
    a.and_reg64(5, 6, 5)?;
    a.cmp_imm64(5, 0)?;
    a.b_cond(Condition::Ne, fine)?;
    a.mov_imm64(7, 256)?;
    a.lsr_imm64(6, bytes, 8)?;
    a.b(set)?;
    a.bind(fine)?;
    a.mov_imm64(7, 32)?;
    a.lsr_imm64(6, bytes, 5)?;
    a.bind(set)?;
    a.mov_imm64(5, 1)?;
    for (limits, strides) in [(0x20_u32, 0x30_u32), (0x50, 0x60)] {
        a.store(Width::Half, 5, register, limits)?;
        a.store(Width::Half, 6, register, limits + 2)?;
        for axis in 2..8 { a.store(Width::Half, 5, register, limits + 2 * axis)?; }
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

/// Wait for the posted batch, then post DMA_W for descriptors X26.. (count)
/// and a tag wait.
fn post(a: &mut RngdAssembler, count: usize, stalled: Label) -> Result<(), String> {
    let empty = TucOperand::Immediate(0xffff_ffff);
    let mut commands = (0..count).map(|index| Ok((TucCommand::dma_w([0, 1, 2, 3])?,
        [TucOperand::Register(26 + index as u8), empty, empty, empty])))
        .collect::<Result<Vec<_>, String>>()?;
    commands.push((TucCommand::wait(false, 1, 0), [TucOperand::Immediate(0); 4]));
    a.begin_tuc_queue_with_timeout(12, 13, 14, 16, Some(stalled))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_timeout(&commands, 12, [13, 14, 15, 16], Some(stalled))
}

/// Post `count` descriptors, plus the slice-run store at X{26 + count} on
/// the vector-unit path.
fn post_store(a: &mut RngdAssembler, count: usize, stalled: Label) -> Result<(), String> {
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
    let (scan, found, scanned, byte) = (a.label(), a.label(), a.label(), a.label());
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
    for _ in 0..4 { a.emit_word(0xac81_10e4); } // stp q4, q4, [x7], #32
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
        a.emit_word(crate::native_core::prefetch(6, line));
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
    // Probabilities of positions 0..n8 into the KV block at X13; a sum not
    // above zero leaves the block at +0.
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

// Vector-unit probabilities. Slice t of the lead PE holds token t's head
// rows (BF16 masked scores, `positions` each); three route-10 Mains reduce
// each row's maximum into vector register file row 0, its exponential sum
// into row `count`, and write `bf16(exp(x - max) / sum)` in place.
const SLICE_WINDOW: u64 = 0x1000_0000;
const SLICE_STRIDE: u64 = 0x40_0000;
const VECTOR_TOKENS: u64 = 64;
const VECTOR_HEADS: u64 = 16;

/// Reduction, exponential and division Mains of `rows` rows of `positions`
/// BF16 values at SRAM 0, as the supplied attention softmax sets them; the
/// row and position counts are 1 here and the batch patches them.
fn vector_mains() -> Result<Vec<u8>, String> {
    use crate::isa::MainSfrImage;
    let base = |route: u8, commit: bool| -> Result<MainSfrImage, String> {
        let mut m = MainSfrImage::zeroed();
        m.set_u32(0x0c, 0x0008_0080)?;
        for offset in 0x10..0x18 { m.set_u8(offset, 0xff)?; }
        for axis in 0..8 { m.set_u16(0x20 + axis * 2, 1)?; }
        m.set_u8(0x1c, 16)?;
        m.set_i32(0x30, 16)?;
        m.set_u32(0x50, 1)?;
        m.set_u16(0x54, 4)?;
        m.set_u8(0x59, 8)?;
        m.set_u8(0x5c, 1)?;
        m.set_u8(0x80, route)?;
        if commit {
            for axis in 0..8 { m.set_u16(0x110 + axis * 2, 1)?; }
            m.set_i32(0x120, 16)?;
            m.set_u8(0x10c, 16)?;
            m.set_u8(0x10d, 16)?;
            for offset in 0x140..0x160 { m.set_u8(offset, 0xff)?; }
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
        for axis in 0..8 { m.set_u16(0x3c0 + axis * 2, 1)?; }
        m.set_u8(0x3d1, 1)?;
        Ok(())
    };
    // Register-file reader: one FP32 per row, read for every access of it.
    let indexer = |m: &mut MainSfrImage, at: usize| -> Result<(), String> {
        for axis in 0..8 { m.set_u16(at + axis * 2, 1)?; }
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

/// Descriptor at X{at} between OUT-layout rows (`kv` blocks of `positions`
/// per head row) and a slice run of the heads' own blocks back to back.
/// `to_slice`: X{rows} at X11 → slice X3; else slices from 0 → probability
/// rows over X3 tokens. Uses X5..X10.
fn block_descriptor(a: &mut RngdAssembler, at: u8, to_slice: bool) -> Result<(), String> {
    for offset in (0..256).step_by(8) {
        a.store(Width::Dword, 31, at, offset)?;
    }
    a.load(Width::Dword, 5, 31, POSITIONS)?;
    a.lsl_imm64(5, 5, 1)?; // A2 = positions · 2
    a.load(Width::Dword, 6, 31, KV)?;
    a.mul_reg64(6, 6, 5)?; // row = kv · A2
    a.load(Width::Dword, 7, 31, GROUP)?;
    a.mul_reg64(8, 7, 6)?;
    a.add_reg64(8, 8, 5)?; // OUT KV-block step = group · row + A2
    a.mul_reg64(9, 7, 5)?; // slice KV-block step = group · A2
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
    // Limits: [1, positions/128, group, kv, tokens or 1, 1, 1, 1].
    a.mov_imm64(7, 1)?;
    for base in [0x20_u32, 0x50] {
        for axis in 0..8 { a.store(Width::Half, 7, at, base + 2 * axis)?; }
    }
    a.lsr_imm64(10, 5, 8)?;
    for base in [0x20_u32, 0x50] { a.store(Width::Half, 10, at, base + 2)?; }
    a.load(Width::Dword, 10, 31, GROUP)?;
    for base in [0x20_u32, 0x50] { a.store(Width::Half, 10, at, base + 4)?; }
    a.load(Width::Dword, 10, 31, KV)?;
    for base in [0x20_u32, 0x50] { a.store(Width::Half, 10, at, base + 6)?; }
    if !to_slice {
        for base in [0x20_u32, 0x50] { a.store(Width::Half, 3, at, base + 8)?; }
    }
    // Strides: fragment 256 on axes 0 and 1.
    a.mov_imm64(10, 256)?;
    for base in [0x30_u32, 0x60] {
        a.store(Width::Word, 10, at, base)?;
        a.store(Width::Word, 10, at, base + 4)?;
    }
    // OUT side: head row step and KV-block step; slice side: A2 and group · A2.
    let (out_strides, slice_strides) = if to_slice { (0x30_u32, 0x60_u32) } else { (0x60, 0x30) };
    a.store(Width::Word, 6, at, out_strides + 8)?;
    a.store(Width::Word, 8, at, out_strides + 12)?;
    a.store(Width::Word, 5, at, slice_strides + 8)?;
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
fn vector_batch(a: &mut RngdAssembler, stalled: Label, data: Label, page: Label)
    -> Result<(), String>
{
    use crate::isa::TucCommand as C;
    // X23 = Main copies.
    buffer(a, 23, MAINS_OFFSET, None)?;
    a.adr(1, data)?;
    a.mov_reg64(2, 23)?;
    a.mov_imm64(4, (3 * MAIN_STEP + 3 * 64) / 8)?;
    let copy = a.label();
    a.bind(copy)?;
    a.load(Width::Dword, 5, 1, 0)?;
    a.store(Width::Dword, 5, 2, 0)?;
    a.add_imm64(1, 1, 8)?;
    a.add_imm64(2, 2, 8)?;
    a.sub_imm64(4, 4, 1)?;
    a.cmp_imm64(4, 0)?;
    a.b_cond(Condition::Ne, copy)?;
    // X1 heads, X2 positions; X4 flits, X5 accesses per row, X6 flits per
    // row, X7 register-file rows per result.
    a.load(Width::Dword, 1, 31, HEADS)?;
    a.load(Width::Dword, 2, 31, POSITIONS)?;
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
                if main == 1 && indexer == 0x488 { continue; }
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
    for (slot, sfr, piece) in [(1_u32, 0xff_0100_u64, 0_u32), (2, 0xff_0140, 0), (3, 0xff_0180, 1),
        (4, 0xff_01c0, 0), (5, 0xff_0180, 2)] {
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
    let stack = |slot: u32| [TucOperand::Stack(OPERANDS + 8 * slot), imm(0), imm(0), imm(0)];
    let load = C::registers(4, [0; 4], false)?;
    let mut commands = vec![
        (C::imm_to_sfr(0, 1)?, [imm(0x0000_0001_00ff_0030), imm(0), imm(0), imm(0)]),
        (load, stack(0)),
        (C::imm_to_sfr(0, 128)?, [imm(0x0000_0001_00ff_0200), imm(0), imm(0), imm(0)]),
    ];
    for (row, main) in [(3_u32, 6_u32), (5, 7)] {
        for slot in [1, 2, row, 4] { commands.push((load, stack(slot))); }
        commands.push((load, stack(main)));
        commands.push((C::execute(false, 0, 0x20b), empty));
        commands.push((C::wait(false, 0, 0), empty));
    }
    commands.push((load, stack(8)));
    commands.push((C::execute(false, 0, 0x2b), empty));
    commands.push((C::wait(false, 0, 0), empty));
    let blank = imm(0xffff_ffff);
    commands.push((C::dma_w([0, 1, 2, 3])?, [TucOperand::Register(26), blank, blank, blank]));
    commands.push((C::wait(false, 1, 0), empty));
    a.begin_tuc_queue_with_timeout(12, 13, 14, 16, Some(stalled))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(&commands, 12, [13, 14, 15, 16], Some(stalled))
}

/// Emit the replacement body of `softmax_rows`.
pub fn emit_softmax_rows(arguments: SoftmaxArguments) -> Result<NativeDeviceTask, String> {
    emit_softmax_rows_on(arguments, true)
}

/// `softmax_rows` with the vector-unit probabilities (`vector`) or with the
/// core's exponential, sum and division throughout.
pub fn emit_softmax_rows_on(arguments: SoftmaxArguments, vector: bool)
    -> Result<NativeDeviceTask, String>
{
    let mut a = RngdAssembler::new();
    let (done, returned, unsupported, direct) = (a.label(), a.label(), a.label(), a.label());
    let stalled = a.label();
    let (vector_data, vector_page) = (a.label(), a.label());
    a.reserve_stack(FRAME)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    for (slot, local) in [(arguments.scores, S_PTR), (arguments.mask, M_PTR),
        (arguments.probabilities, P_PTR)] {
        a.load(Width::Dword, 1, 19, slot * 8)?;
        a.add_reg64(1, 20, 1)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    for (slot, local) in [(arguments.rows, ROWS), (arguments.heads, HEADS),
        (arguments.kv_heads, KV), (arguments.positions, POSITIONS)] {
        a.load(Width::Dword, 1, 19, slot * 8)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    a.mov_imm64(1, u64::from(arguments.scale))?;
    a.add_reg64(1, 19, 1)?;
    a.load(Width::Word, 1, 1, 0)?;
    a.store(Width::Word, 1, 31, SCALE)?;
    a.store(Width::Dword, 31, 31, VECTOR)?;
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
    // Constants: s16 scale, v17 0x7fff, s18 floor, v30 0x10000, exp lanes.
    a.load(Width::Word, 1, 31, SCALE)?;
    a.fmov_s_from_w(16, 1)?;
    a.mov_imm64(1, 0x7fff)?;
    a.emit_word(three(0x4e04_0c00, HALF, 1, 0)); // dup v17.4s, w1
    a.mov_imm64(1, u64::from(FLOOR))?;
    a.emit_word(three(0x4e04_0c00, 18, 1, 0)); // dup v18.4s, w1
    a.mov_imm64(1, 0x1_0000)?;
    a.emit_word(three(0x4e04_0c00, LSB, 1, 0)); // dup v30.4s, w1
    exp_constants(&mut a, &ELEMENTWISE_EXP, 1)?;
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
    for (local, limit) in [(S_BYTES, IN_BYTES), (P_BYTES, OUT_BYTES), (POSITIONS, MASK_BYTES)] {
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
    // its register-file rows and each head's KV block is whole 256-byte
    // fragments.
    if vector {
        let not_vector = a.label();
        a.load(Width::Dword, 1, 31, ROWS)?;
        a.cmp_imm64(1, VECTOR_TOKENS as u16)?;
        a.b_cond(Condition::Hi, not_vector)?;
        a.load(Width::Dword, 1, 31, HEADS)?;
        a.cmp_imm64(1, VECTOR_HEADS as u16)?;
        a.b_cond(Condition::Hi, not_vector)?;
        a.load(Width::Dword, 1, 31, POSITIONS)?;
        a.mov_imm64(2, 127)?;
        a.and_reg64(1, 1, 2)?;
        a.cmp_imm64(1, 0)?;
        a.b_cond(Condition::Ne, not_vector)?;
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
        buffer(a, 27 + index, DESCRIPTOR_OFFSET + 256 * u64::from(index + 1), None)?;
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
    for (local, bytes, register) in [(S_PTR, S_BYTES, 1_u8), (M_PTR, POSITIONS, 2),
        (P_PTR, P_BYTES, 4)] {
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
        while a.word_count() % 16 != 0 { a.emit_word(0xd503_201f); }
        a.bind(vector_data)?;
        a.append_data_aligned(&vector_mains()?, 4)?;
        while a.word_count() % 16 != 0 { a.emit_word(0); }
        a.bind(vector_page)?;
        a.append_data_aligned(&crate::device::sram_page_table(), 4)?;
    }
    Ok(NativeDeviceTask { bytes: a.finish()?, required_load_alignment: 256 })
}

/// Leaf lowering of the source `softmax_rows(scores, mask, probabilities,
/// rows, heads, kv_heads, positions, scale)` records of each marked closure.
pub struct SoftmaxLeaves;

impl crate::descriptor::LeafLowering for SoftmaxLeaves {
    fn name(&self) -> &str { "source softmax" }

    fn lower(&self, context: &crate::descriptor::LeafContext<'_>)
        -> Result<crate::descriptor::LeafLowered, String>
    {
        use polyasm_format::executable::ScalarType;
        let mut bodies = Vec::new();
        for &record in context.closure {
            let Some(symbol) = context.image.record_name(record) else { continue };
            let Some(function) = context.image.program().function_by_record(record) else { continue };
            let types = function.params.iter().map(|parameter| parameter.ty).collect::<Vec<_>>();
            let mut expected = vec![ScalarType::I64; 7];
            expected.push(ScalarType::F32);
            if !crate::native_codegen::names(symbol, "softmax_rows") || types != expected
                || !function.returns.is_empty() { continue; }
            let task = emit_softmax_rows(SoftmaxArguments { scores: 0, mask: 1,
                probabilities: 2, rows: 3, heads: 4, kv_heads: 5, positions: 6,
                scale: crate::native_codegen::float_offset(0) })?;
            bodies.push(crate::descriptor::LeafBody { record, task, native_stack_bytes: STACK_BYTES });
        }
        Ok(crate::descriptor::LeafLowered { bodies, workspace_bytes: 0 })
    }
}

/// Register-file slots of `transpose_bf16(source, target, rows, columns,
/// source_stride, target_stride)`.
#[derive(Clone, Copy, Debug)]
pub struct TransposeArguments {
    pub source: u32,
    pub target: u32,
    pub rows: u32,
    pub columns: u32,
    pub source_stride: u32,
    pub target_stride: u32,
}

/// `target[c·target_stride + r] = source[r·source_stride + c]`. Operands in
/// the PE-local window with whole 8×8 blocks transpose eight rows at a time
/// through three TRN stages; every other placement moves one element a step.
pub fn emit_transpose_bf16(arguments: TransposeArguments) -> Result<NativeDeviceTask, String> {
    let mut a = RngdAssembler::new();
    let (scalar, done) = (a.label(), a.label());
    a.sub_imm64(31, 31, 96)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    // X21 source, X22 target, X23 rows, X24 columns, X25/X26 strides (bytes).
    for (slot, register, base) in [(arguments.source, 21_u8, true), (arguments.target, 22, true),
        (arguments.rows, 23, false), (arguments.columns, 24, false),
        (arguments.source_stride, 25, false), (arguments.target_stride, 26, false)] {
        a.load(Width::Dword, register, 19, slot * 8)?;
        if base { a.add_reg64(register, 20, register)?; }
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
    let (rows, rows_done, columns, columns_done) = (a.label(), a.label(), a.label(), a.label());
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
    for (t0, t2, u0, u2) in [(16_u8, 18, 24, 26), (17, 19, 25, 27), (20, 22, 28, 30), (21, 23, 29, 31)] {
        a.emit_word(three(0x4e80_2800, u0, t0, t2)); // trn1 .4s
        a.emit_word(three(0x4e80_6800, u2, t0, t2)); // trn2 .4s
    }
    for (u, v, low, high) in [(24_u8, 28, 0_u8, 4), (25, 29, 1, 5), (26, 30, 2, 6), (27, 31, 3, 7)] {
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
    let (row_loop, row_end, column_loop, column_end) = (a.label(), a.label(), a.label(), a.label());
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
    Ok(NativeDeviceTask { bytes: a.finish()?, required_load_alignment: 256 })
}

/// Leaf lowering of the source `transpose_bf16` records of each closure.
pub struct TransposeLeaves;

impl crate::descriptor::LeafLowering for TransposeLeaves {
    fn name(&self) -> &str { "source transpose" }

    fn lower(&self, context: &crate::descriptor::LeafContext<'_>)
        -> Result<crate::descriptor::LeafLowered, String>
    {
        use polyasm_format::executable::ScalarType;
        let mut bodies = Vec::new();
        for &record in context.closure {
            let Some(symbol) = context.image.record_name(record) else { continue };
            let Some(function) = context.image.program().function_by_record(record) else { continue };
            if !crate::native_codegen::names(symbol, "transpose_bf16") || function.params.len() != 6
                || function.params.iter().any(|parameter| parameter.ty != ScalarType::I64)
                || !function.returns.is_empty() { continue; }
            let task = emit_transpose_bf16(TransposeArguments { source: 0, target: 1, rows: 2,
                columns: 3, source_stride: 4, target_stride: 5 })?;
            bodies.push(crate::descriptor::LeafBody { record, task, native_stack_bytes: 112 });
        }
        Ok(crate::descriptor::LeafLowered { bodies, workspace_bytes: 0 })
    }
}
