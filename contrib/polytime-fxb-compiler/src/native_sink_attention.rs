//! Grouped-query attention with per-head sinks and sliding-window masks:
//! the GPT-OSS `attend` record behind `full_attention` and
//! `sliding_window_attention`, as a PE core ASIMD body.
//!
//! Words: 0 query [B·q, Qh·D], 1 gather [B, G], 2 K cache, 3 V cache,
//! 4 mask [B·q, M], 5 sinks [Qh], 6 output, 7 FP32 workspace, 8 B, 9 q,
//! 10 G, 11 M, 12 Qh, 13 KVh, 14 D, 15 scale bits, 16 window W. Mask column
//! `c` of query row `i` reads gather entry `origin(i) + c`, with
//! `origin = clamp(G − q + ⌊i/W⌋·W − W, 0, G − M)` when `0 < W` and `M < G`.
//!
//! The query heads of one KV head take FP32 lanes (up to eight), and each
//! lane keeps the source's order: column-order `Σ q·k` with separate
//! products and sums, `bf16(dot · scale)`, the peak over the sink and the
//! selected scores (strict `>`), `exp(sink − peak) + Σ exp(s − peak)` in
//! column order, `bf16(w / den)`, column-order `Σ p·v`, BF16 output.
//! Columns run in chunks of [`CHUNK`]: three passes (scores and peak; the
//! exponentials and the denominator; probabilities and the value sum) keep
//! the source's two-pass softmax exact for any M. Score chunks of a long M
//! round-trip through the body's workspace.
//!
//! Staging: mask and gather spans move by the embedded copy routine from
//! their 32-byte aligned cover; the K or V slices `[slot·KVh·D + kv·D, +D]`
//! of a chunk whose selected slots span at most [`CHUNK`] rows move with one
//! strided tensor DMA (fragment 2·D bytes, stride 2·KVh·D); a wider spread
//! reads the slices in place. The exponential is [`native_core::exp8`].

use polyasm_format::executable::Opcode;

use crate::{
    descriptor::{LeafBody, LeafContext, LeafLowered, LeafLowering},
    device::NativeDeviceTask,
    isa::{Condition, Label, RngdAssembler, TucCommand, TucOperand, Width},
    native_core::{self, ELEMENTWISE_EXP, exp8, three, widen},
    native_moe::{clean, copy, ldp_q_post, ldr_q, ldr_q_post, narrow, round_bf16, splat_register,
        str_q_post, vector_constants},
    native_probe::{CASE_LIMIT, Generator, Probe, bf16_bits, bf16_round, bf16_value, reached_opcodes,
        run_case, signature},
};

/// Mask columns of one chunk.
pub const CHUNK: u64 = 256;
/// Query heads of one KV head, at most eight: they share the FP32 lanes.
const LANES: u64 = 8;
/// Largest head width.
const MAX_WIDTH: u64 = 64;
const EMPTY_SLOT: u64 = 0xffff_ffff;

/// Compile-time bound of one attention body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttentionPlan {
    /// Largest mask width M of any call; sizes the score workspace.
    pub max_columns: u64,
}

impl Default for AttentionPlan {
    /// The GPT-OSS-120B context: 131072 positions.
    fn default() -> Self { Self { max_columns: 131_072 } }
}

impl AttentionPlan {
    fn chunks(&self) -> u64 { self.max_columns.div_ceil(CHUNK).max(1) }
    /// Linear-memory bytes: one score row of 32 bytes per mask column.
    pub fn workspace_bytes(&self) -> u64 { self.chunks() * CHUNK * 32 }
    fn arena(&self) -> Arena {
        let mut at = 0;
        let mut take = |bytes: u64| { let start = at; at = (at + bytes).next_multiple_of(256); start };
        let mask = take(CHUNK + 64);
        let gather = take(4 * CHUNK + 64);
        let slots = take(8 * CHUNK);
        let pointers = take(8 * CHUNK);
        let stage = take(2 * MAX_WIDTH * CHUNK);
        let scores = take(32 * CHUNK);
        let transposed = take(32 * MAX_WIDTH);
        let accumulators = take(4 * LANES * MAX_WIDTH);
        let output = take(2 * LANES * MAX_WIDTH);
        let counts = take(8 * self.chunks());
        let query = take(2 * LANES * MAX_WIDTH + 64);
        let sinks = take(2 * LANES + 64);
        let descriptor = take(256);
        Arena { mask, gather, slots, pointers, stage, scores, transposed, accumulators, output,
            counts, query, sinks, descriptor, bytes: at }
    }
    fn frame(&self) -> u32 { (LOCALS + 256 + self.arena().bytes as u32).next_multiple_of(16) }
    /// Native stack of the body and its embedded copy routine.
    pub fn stack_bytes(&self) -> usize {
        self.frame() as usize + crate::native_copy::STACK_BYTES + 64
    }
}

#[derive(Clone, Copy, Debug)]
struct Arena {
    mask: u64,
    gather: u64,
    slots: u64,
    pointers: u64,
    stage: u64,
    scores: u64,
    transposed: u64,
    accumulators: u64,
    output: u64,
    counts: u64,
    query: u64,
    sinks: u64,
    descriptor: u64,
    bytes: u64,
}

// Frame: X19..X30 at 0, q8..q15 at 96, then the locals.
const QSAVE: u32 = 96;
const L_QUERY: u32 = 224;
const L_GATHER: u32 = 232;
const L_KEYS: u32 = 240;
const L_VALUES: u32 = 248;
const L_MASK: u32 = 256;
const L_SINKS: u32 = 264;
const L_OUTPUT: u32 = 272;
const L_B: u32 = 280;
const L_QN: u32 = 288;
const L_G: u32 = 296;
const L_M: u32 = 304;
const L_QH: u32 = 312;
const L_KVH: u32 = 320;
const L_D: u32 = 328;
const L_SCALE: u32 = 336;
const L_W: u32 = 344;
const L_GROUP: u32 = 352;
const L_LINE: u32 = 360;
const L_KV: u32 = 368;
const L_ORIGIN: u32 = 376;
const L_SEQ: u32 = 384;
const L_CHUNKS: u32 = 392;
const L_ROW_BYTES: u32 = 400;
const L_QUERY_BYTES: u32 = 408;
const L_ARENA: u32 = 416;
const L_SINGLE: u32 = 424;
const L_WORKSPACE: u32 = 432;
const L_K: u32 = 440;
const L_NSEL: u32 = 448;
const L_LOW: u32 = 456;
const L_SLICE: u32 = 472;
const L_HEAD: u32 = 480;
const L_QUARTER: u32 = 488;
const LOCALS: u32 = 512;

// Vector registers held across the passes.
const PEAK: [u8; 2] = [8, 9];
const DEN: [u8; 2] = [10, 11];
const SCALE: u8 = 12;
const SINK: [u8; 2] = [13, 14];

fn arena(a: &mut RngdAssembler, dst: u8, offset: u64) -> Result<(), String> {
    a.load(Width::Dword, dst, 31, L_ARENA)?;
    if offset == 0 { return Ok(()); }
    if offset < 4096 { return a.add_imm64(dst, dst, offset as u16); }
    a.mov_imm64(10, offset)?;
    a.add_reg64(dst, dst, 10)
}

/// `fmul vD.4s, vN.4s, vM.s[lane]`.
fn fmul_lane(a: &mut RngdAssembler, d: u8, n: u8, m: u8, lane: u8) {
    let (m, lane) = (u32::from(m), u32::from(lane));
    a.emit_word(0x4f80_9000 | ((lane & 1) << 21) | (((m >> 4) & 1) << 20) | ((m & 15) << 16)
        | (((lane >> 1) & 1) << 11) | (u32::from(n) << 5) | u32::from(d));
}

/// Copy X{bytes} bytes from X{src} to the arena at `offset` from their
/// 32-byte aligned cover; X0 = the arena address of the byte X{src} held.
/// Uses X1..X8 and the copy routine's X9..X12.
fn stage_span(a: &mut RngdAssembler, entry: Label, offset: u64, src: u8, bytes: u8)
    -> Result<(), String>
{
    a.mov_imm64(5, 31)?;
    a.and_reg64(6, src, 5)?; // misalignment
    a.sub_reg64(7, src, 6)?; // aligned source
    a.add_reg64(8, bytes, 6)?;
    a.add_imm64(8, 8, 31)?;
    a.mov_imm64(5, !31_u64)?;
    a.and_reg64(8, 8, 5)?; // covered bytes
    arena(a, 4, offset)?;
    a.add_reg64(0, 4, 6)?;
    a.mov_reg64(1, 0)?;
    copy(a, entry, 4, 7, 8)?;
    a.mov_reg64(0, 1)
}

/// One strided tensor DMA: X{rows} fragments of `fragment` bytes from
/// X{src} at stride X{stride} into the arena at `offset`, packed.
fn gather_rows(a: &mut RngdAssembler, map: &Arena, offset: u64, src: u8, rows: u8, stride: u8,
    fragment: u8, stalled: Label) -> Result<(), String>
{
    arena(a, 22, map.descriptor)?;
    for at in (0..256).step_by(8) { a.store(Width::Dword, 31, 22, at)?; }
    a.store(Width::Dword, src, 22, 0x10)?;
    arena(a, 1, offset)?;
    a.store(Width::Dword, 1, 22, 0x18)?;
    a.mov_imm64(1, 1)?;
    a.store(Width::Half, 1, 22, 0x20)?;
    a.store(Width::Half, 1, 22, 0x50)?;
    a.store(Width::Word, fragment, 22, 0x30)?;
    a.store(Width::Word, fragment, 22, 0x60)?;
    a.store(Width::Half, rows, 22, 0x22)?;
    a.store(Width::Half, rows, 22, 0x52)?;
    a.store(Width::Word, stride, 22, 0x34)?;
    a.store(Width::Word, fragment, 22, 0x64)?;
    for axis in 2..8_u32 {
        a.store(Width::Half, 1, 22, 0x20 + 2 * axis)?;
        a.store(Width::Half, 1, 22, 0x50 + 2 * axis)?;
    }
    clean(a, 22, 256)?;
    // Destination lines leave the data cache before and after the transfer.
    arena(a, 1, offset)?;
    a.mul_reg64(2, rows, fragment)?;
    maintain(a, 1, 2, 0xd50b_7e20)?; // dc civac
    let blank = TucOperand::Immediate(EMPTY_SLOT);
    let commands = [(TucCommand::dma_w([0, 1, 2, 3])?, [TucOperand::Register(22), blank, blank, blank]),
        (TucCommand::wait(false, 1, 0), [TucOperand::Immediate(0); 4])];
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(stalled))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(&commands, 11, [12, 13, 14, 15], Some(stalled))?;
    arena(a, 1, offset)?;
    a.mul_reg64(2, rows, fragment)?;
    maintain(a, 1, 2, 0xd508_7620) // dc ivac
}

/// Cache maintenance `op` (DC with Xt in bits 0..4) over [X{address},
/// +X{bytes}) in 64-byte lines. Uses X3, X4.
fn maintain(a: &mut RngdAssembler, address: u8, bytes: u8, op: u32) -> Result<(), String> {
    let (next, done) = (a.label(), a.label());
    a.mov_imm64(4, !63_u64)?;
    a.and_reg64(3, address, 4)?;
    a.add_reg64(4, address, bytes)?;
    a.dsb_sy();
    a.bind(next)?;
    a.cmp_reg64(3, 4)?;
    a.b_cond(Condition::Cs, done)?;
    a.emit_word(op | 3);
    a.add_imm64(3, 3, 64)?;
    a.b(next)?;
    a.bind(done)?;
    a.dsb_sy();
    Ok(())
}

/// Selected slots and their K or V slice pointers of chunk X23 (`cache` the
/// frame slot of the cache address). Leaves the count in L_NSEL.
fn select_chunk(a: &mut RngdAssembler, entry: Label, map: &Arena, cache: u32, stalled: Label)
    -> Result<(), String>
{
    // c0 and the chunk width.
    a.mov_imm64(5, CHUNK)?;
    a.mul_reg64(24, 23, 5)?; // X24 = c0
    a.load(Width::Dword, 2, 31, L_M)?;
    a.sub_reg64(25, 2, 24)?;
    a.cmp_reg64(25, 5)?;
    a.csel64(25, 25, 5, Condition::Cc)?; // X25 = cw
    // Mask span.
    a.load(Width::Dword, 1, 31, L_LINE)?;
    a.load(Width::Dword, 2, 31, L_M)?;
    a.mul_reg64(1, 1, 2)?;
    a.add_reg64(1, 1, 24)?;
    a.load(Width::Dword, 2, 31, L_MASK)?;
    a.add_reg64(26, 1, 2)?;
    stage_span(a, entry, map.mask, 26, 25)?;
    a.mov_reg64(27, 0)?; // X27 = mask bytes
    // Gather entries origin + c0 .. within G.
    a.load(Width::Dword, 1, 31, L_ORIGIN)?;
    a.add_reg64(1, 1, 24)?; // first entry
    a.load(Width::Dword, 2, 31, L_G)?;
    a.mov_imm64(28, 0)?; // X28 = gather count
    let (no_gather, gathered) = (a.label(), a.label());
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cs, no_gather)?;
    a.sub_reg64(28, 2, 1)?;
    a.cmp_reg64(28, 25)?;
    a.csel64(28, 28, 25, Condition::Cc)?;
    a.load(Width::Dword, 3, 31, L_SEQ)?;
    a.mul_reg64(3, 3, 2)?;
    a.add_reg64(1, 1, 3)?;
    a.lsl_imm64(1, 1, 2)?;
    a.load(Width::Dword, 2, 31, L_GATHER)?;
    a.add_reg64(26, 1, 2)?;
    a.lsl_imm64(2, 28, 2)?;
    stage_span(a, entry, map.gather, 26, 2)?;
    a.mov_reg64(26, 0)?; // X26 = gather entries
    a.b(gathered)?;
    a.bind(no_gather)?;
    a.mov_imm64(26, 0)?;
    a.bind(gathered)?;
    // Scan: slot list, its low and high slot.
    arena(a, 3, map.slots)?;
    a.mov_imm64(4, 0)?; // column
    a.mov_imm64(24, 0)?; // count
    a.mov_imm64(6, u64::MAX >> 1)?; // low
    a.mov_imm64(7, 0)?; // high
    let (scan, scanned, skip) = (a.label(), a.label(), a.label());
    a.bind(scan)?;
    a.cmp_reg64(4, 28)?;
    a.b_cond(Condition::Cs, scanned)?;
    a.add_reg64(1, 27, 4)?;
    a.load(Width::Byte, 1, 1, 0)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, skip)?;
    a.lsl_imm64(1, 4, 2)?;
    a.add_reg64(1, 26, 1)?;
    a.load(Width::Word, 2, 1, 0)?;
    a.mov_imm64(1, 0x8000_0000)?;
    a.and_reg64(1, 2, 1)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Ne, skip)?; // negative slot
    a.store(Width::Dword, 2, 3, 0)?;
    a.add_imm64(3, 3, 8)?;
    a.add_imm64(24, 24, 1)?;
    a.cmp_reg64(2, 6)?;
    a.csel64(6, 2, 6, Condition::Cc)?;
    a.cmp_reg64(2, 7)?;
    a.csel64(7, 2, 7, Condition::Hi)?;
    a.bind(skip)?;
    a.add_imm64(4, 4, 1)?;
    a.b(scan)?;
    a.bind(scanned)?;
    a.store(Width::Dword, 24, 31, L_NSEL)?;
    // Slice pointers: a span of at most CHUNK rows moves in one DMA.
    let (pointers, direct, done) = (a.label(), a.label(), a.label());
    a.cmp_imm64(24, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.sub_reg64(5, 7, 6)?;
    a.cmp_imm64(5, CHUNK as u16)?;
    a.b_cond(Condition::Cs, direct)?;
    a.store(Width::Dword, 6, 31, L_LOW)?;
    a.add_imm64(25, 5, 1)?; // rows
    a.load(Width::Dword, 1, 31, L_ROW_BYTES)?;
    a.mul_reg64(26, 6, 1)?;
    a.load(Width::Dword, 2, 31, cache)?;
    a.add_reg64(26, 26, 2)?;
    a.load(Width::Dword, 2, 31, L_SLICE)?;
    a.add_reg64(26, 26, 2)?; // source slice of the low slot
    a.mov_reg64(27, 1)?; // stride
    a.load(Width::Dword, 28, 31, L_D)?;
    a.lsl_imm64(28, 28, 1)?; // fragment
    gather_rows(a, map, map.stage, 26, 25, 27, 28, stalled)?;
    // pointer = stage + (slot − low)·2D.
    arena(a, 3, map.slots)?;
    arena(a, 4, map.pointers)?;
    arena(a, 5, map.stage)?;
    a.load(Width::Dword, 6, 31, L_LOW)?;
    a.load(Width::Dword, 24, 31, L_NSEL)?;
    a.bind(pointers)?;
    a.load(Width::Dword, 1, 3, 0)?;
    a.sub_reg64(1, 1, 6)?;
    a.mul_reg64(1, 1, 28)?;
    a.add_reg64(1, 1, 5)?;
    a.store(Width::Dword, 1, 4, 0)?;
    a.add_imm64(3, 3, 8)?;
    a.add_imm64(4, 4, 8)?;
    a.sub_imm64(24, 24, 1)?;
    a.cmp_imm64(24, 0)?;
    a.b_cond(Condition::Ne, pointers)?;
    a.b(done)?;
    // pointer = cache + slot·row + slice.
    a.bind(direct)?;
    arena(a, 3, map.slots)?;
    arena(a, 4, map.pointers)?;
    a.load(Width::Dword, 5, 31, L_ROW_BYTES)?;
    a.load(Width::Dword, 6, 31, cache)?;
    a.load(Width::Dword, 7, 31, L_SLICE)?;
    a.add_reg64(6, 6, 7)?;
    let in_place = a.label();
    a.bind(in_place)?;
    a.load(Width::Dword, 1, 3, 0)?;
    a.mul_reg64(1, 1, 5)?;
    a.add_reg64(1, 1, 6)?;
    a.store(Width::Dword, 1, 4, 0)?;
    a.add_imm64(3, 3, 8)?;
    a.add_imm64(4, 4, 8)?;
    a.sub_imm64(24, 24, 1)?;
    a.cmp_imm64(24, 0)?;
    a.b_cond(Condition::Ne, in_place)?;
    a.bind(done)
}

/// Score chunk X23 between the arena and the workspace (`out` true writes).
fn score_chunk(a: &mut RngdAssembler, entry: Label, map: &Arena, out: bool) -> Result<(), String> {
    let done = a.label();
    a.load(Width::Dword, 1, 31, L_SINGLE)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Ne, done)?;
    a.load(Width::Dword, 3, 31, L_NSEL)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.lsl_imm64(3, 3, 5)?;
    a.mov_imm64(2, 32 * CHUNK)?;
    a.mul_reg64(2, 23, 2)?;
    a.load(Width::Dword, 1, 31, L_WORKSPACE)?;
    a.add_reg64(2, 2, 1)?;
    arena(a, 1, map.scores)?;
    if out { copy(a, entry, 2, 1, 3)?; } else { copy(a, entry, 1, 2, 3)?; }
    a.bind(done)
}

/// Chunk count of chunk X23 in L_NSEL from the counts table.
fn load_count(a: &mut RngdAssembler, map: &Arena) -> Result<(), String> {
    arena(a, 1, map.counts)?;
    a.lsl_imm64(2, 23, 3)?;
    a.add_reg64(1, 1, 2)?;
    a.load(Width::Dword, 2, 1, 0)?;
    a.store(Width::Dword, 2, 31, L_NSEL)
}

/// The device body of `attend(words)`. Status X0: 0 done; 1 a geometry
/// outside the body (KVh = 0, Qh off the multiples of KVh, more than eight
/// query heads per KV head, D off the multiples of 16 or above 64, M above
/// the compiled bound); 37 a device stall.
pub fn emit_attention(plan: &AttentionPlan, workspace: u64) -> Result<NativeDeviceTask, String> {
    let map = plan.arena();
    let frame = plan.frame();
    let mut a = RngdAssembler::new();
    let copy_entry = a.label();
    let (outside, finished, stalled, returned) = (a.label(), a.label(), a.label(), a.label());
    a.reserve_stack(frame)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    for pair in 0..4_u32 {
        let (t1, t2) = (8 + 2 * pair, 9 + 2 * pair);
        a.emit_word(0xad00_0000 | (((QSAVE + 32 * pair) / 16) << 15) | (t2 << 10) | (31 << 5) | t1);
    }
    a.add_imm64(1, 31, (LOCALS + 255) as u16)?;
    a.align_down_256(1, 1)?;
    a.store(Width::Dword, 1, 31, L_ARENA)?;
    a.mov_imm64(1, workspace)?;
    a.add_reg64(1, 1, 20)?;
    a.store(Width::Dword, 1, 31, L_WORKSPACE)?;
    a.load(Width::Dword, 2, 19, 0)?;
    a.add_reg64(2, 2, 20)?; // words
    for (index, local) in [(0_u32, L_QUERY), (1, L_GATHER), (2, L_KEYS), (3, L_VALUES), (4, L_MASK),
        (5, L_SINKS), (6, L_OUTPUT)] {
        a.load(Width::Dword, 1, 2, 8 * index)?;
        a.add_reg64(1, 1, 20)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    for (index, local) in [(8_u32, L_B), (9, L_QN), (10, L_G), (11, L_M), (12, L_QH), (13, L_KVH),
        (14, L_D), (16, L_W)] {
        a.load(Width::Dword, 1, 2, 8 * index)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    a.load(Width::Word, 1, 2, 8 * 15)?;
    a.store(Width::Dword, 1, 31, L_SCALE)?;
    // Geometry.
    a.load(Width::Dword, 1, 31, L_KVH)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, outside)?;
    a.load(Width::Dword, 2, 31, L_QH)?;
    a.udiv_reg64(3, 2, 1)?;
    a.mul_reg64(4, 3, 1)?;
    a.cmp_reg64(4, 2)?;
    a.b_cond(Condition::Ne, outside)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Eq, finished)?;
    a.cmp_imm64(3, LANES as u16)?;
    a.b_cond(Condition::Hi, outside)?;
    a.store(Width::Dword, 3, 31, L_GROUP)?;
    a.load(Width::Dword, 1, 31, L_D)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, outside)?;
    a.cmp_imm64(1, MAX_WIDTH as u16)?;
    a.b_cond(Condition::Hi, outside)?;
    a.mov_imm64(2, 15)?;
    a.and_reg64(2, 1, 2)?;
    a.cmp_imm64(2, 0)?;
    a.b_cond(Condition::Ne, outside)?;
    a.load(Width::Dword, 1, 31, L_M)?;
    a.mov_imm64(2, plan.max_columns)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Hi, outside)?;
    a.add_imm64(1, 1, (CHUNK - 1) as u16)?;
    a.lsr_imm64(1, 1, CHUNK.trailing_zeros() as u8)?;
    a.store(Width::Dword, 1, 31, L_CHUNKS)?;
    a.cmp_imm64(1, 1)?;
    a.mov_imm64(2, 1)?;
    a.csel64(2, 2, 31, Condition::Ls)?;
    a.store(Width::Dword, 2, 31, L_SINGLE)?;
    // Bytes of one cache slot row and one query row.
    a.load(Width::Dword, 1, 31, L_KVH)?;
    a.load(Width::Dword, 2, 31, L_D)?;
    a.mul_reg64(1, 1, 2)?;
    a.lsl_imm64(1, 1, 1)?;
    a.store(Width::Dword, 1, 31, L_ROW_BYTES)?;
    a.load(Width::Dword, 1, 31, L_QH)?;
    a.mul_reg64(1, 1, 2)?;
    a.lsl_imm64(1, 1, 1)?;
    a.store(Width::Dword, 1, 31, L_QUERY_BYTES)?;

    // Lines.
    a.store(Width::Dword, 31, 31, L_LINE)?;
    let next_line = a.label();
    a.bind(next_line)?;
    a.load(Width::Dword, 1, 31, L_LINE)?;
    a.load(Width::Dword, 2, 31, L_B)?;
    a.load(Width::Dword, 3, 31, L_QN)?;
    a.mul_reg64(2, 2, 3)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cs, finished)?;
    origin(&mut a)?;
    a.store(Width::Dword, 31, 31, L_KV)?;
    let next_kv = a.label();
    let line_done = a.label();
    a.bind(next_kv)?;
    a.load(Width::Dword, 1, 31, L_KV)?;
    a.load(Width::Dword, 2, 31, L_KVH)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cs, line_done)?;
    kv_group(&mut a, copy_entry, &map, stalled)?;
    a.load(Width::Dword, 1, 31, L_KV)?;
    a.add_imm64(1, 1, 1)?;
    a.store(Width::Dword, 1, 31, L_KV)?;
    a.b(next_kv)?;
    a.bind(line_done)?;
    a.load(Width::Dword, 1, 31, L_LINE)?;
    a.add_imm64(1, 1, 1)?;
    a.store(Width::Dword, 1, 31, L_LINE)?;
    a.b(next_line)?;

    a.bind(outside)?;
    a.mov_imm64(0, 1)?;
    a.b(returned)?;
    a.bind(finished)?;
    a.mov_imm64(0, 0)?;
    a.b(returned)?;
    a.bind(stalled)?;
    a.mov_imm64(0, 37)?;
    a.bind(returned)?;
    for pair in 0..4_u32 {
        let (t1, t2) = (8 + 2 * pair, 9 + 2 * pair);
        a.emit_word(0xad40_0000 | (((QSAVE + 32 * pair) / 16) << 15) | (t2 << 10) | (31 << 5) | t1);
    }
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.release_stack(frame)?;
    a.ret(30)?;
    native_core::append_copy(&mut a, copy_entry)?;
    Ok(NativeDeviceTask { bytes: a.finish()?, required_load_alignment: 256 })
}

/// L_SEQ and L_ORIGIN of line L_LINE.
fn origin(a: &mut RngdAssembler) -> Result<(), String> {
    a.load(Width::Dword, 1, 31, L_LINE)?;
    a.load(Width::Dword, 2, 31, L_QN)?;
    a.udiv_reg64(3, 1, 2)?;
    a.store(Width::Dword, 3, 31, L_SEQ)?;
    a.mul_reg64(4, 3, 2)?;
    a.sub_reg64(4, 1, 4)?; // row
    let (zero, done) = (a.label(), a.label());
    a.load(Width::Dword, 5, 31, L_W)?;
    a.cmp_imm64(5, 0)?;
    a.b_cond(Condition::Eq, zero)?;
    a.load(Width::Dword, 6, 31, L_M)?;
    a.load(Width::Dword, 7, 31, L_G)?;
    a.cmp_reg64(6, 7)?;
    a.b_cond(Condition::Cs, zero)?;
    // lead = G − q saturated; t = lead + ⌊row/W⌋·W saturating-minus W.
    a.sub_reg64(1, 7, 2)?;
    a.cmp_reg64(7, 2)?;
    a.csel64(1, 1, 31, Condition::Hi)?;
    a.udiv_reg64(3, 4, 5)?;
    a.mul_reg64(3, 3, 5)?;
    a.add_reg64(1, 1, 3)?;
    a.sub_reg64(3, 1, 5)?;
    a.cmp_reg64(1, 5)?;
    a.csel64(1, 3, 31, Condition::Hi)?;
    a.sub_reg64(3, 7, 6)?; // G − M
    a.cmp_reg64(1, 3)?;
    a.csel64(1, 1, 3, Condition::Cc)?;
    a.store(Width::Dword, 1, 31, L_ORIGIN)?;
    a.b(done)?;
    a.bind(zero)?;
    a.store(Width::Dword, 31, 31, L_ORIGIN)?;
    a.bind(done)
}

/// Stage the query rows of KV head L_KV into the transposed lane table and
/// its sinks into the sink lanes; zero the value accumulators.
fn prepare_group(a: &mut RngdAssembler, entry: Label, map: &Arena) -> Result<(), String> {
    // Query rows line·Qh·D + kv·group·D, group·D BF16 values.
    a.load(Width::Dword, 1, 31, L_LINE)?;
    a.load(Width::Dword, 2, 31, L_QUERY_BYTES)?;
    a.mul_reg64(1, 1, 2)?;
    a.load(Width::Dword, 2, 31, L_KV)?;
    a.load(Width::Dword, 3, 31, L_GROUP)?;
    a.mul_reg64(2, 2, 3)?;
    a.load(Width::Dword, 4, 31, L_D)?;
    a.mul_reg64(2, 2, 4)?;
    a.lsl_imm64(2, 2, 1)?;
    a.add_reg64(1, 1, 2)?;
    a.load(Width::Dword, 2, 31, L_QUERY)?;
    a.add_reg64(26, 1, 2)?;
    a.mul_reg64(27, 3, 4)?;
    a.lsl_imm64(27, 27, 1)?;
    stage_span(a, entry, map.query, 26, 27)?;
    a.mov_reg64(26, 0)?;
    // Transposed lanes: T[l][j] = q[j·D + l] for j < group, 0 beyond.
    arena(a, 1, map.transposed)?;
    for offset in (0..(32 * MAX_WIDTH) as u32).step_by(8) { a.store(Width::Dword, 31, 1, offset)?; }
    a.load(Width::Dword, 3, 31, L_GROUP)?;
    a.load(Width::Dword, 4, 31, L_D)?;
    a.mov_imm64(5, 0)?; // j
    let (head, heads_done) = (a.label(), a.label());
    a.bind(head)?;
    a.cmp_reg64(5, 3)?;
    a.b_cond(Condition::Cs, heads_done)?;
    a.mov_imm64(6, 0)?; // l
    let (lane, lanes_done) = (a.label(), a.label());
    a.bind(lane)?;
    a.cmp_reg64(6, 4)?;
    a.b_cond(Condition::Cs, lanes_done)?;
    a.mul_reg64(7, 5, 4)?;
    a.add_reg64(7, 7, 6)?;
    a.lsl_imm64(7, 7, 1)?;
    a.add_reg64(7, 7, 26)?;
    a.load(Width::Half, 8, 7, 0)?;
    a.lsl_imm64(8, 8, 16)?;
    a.lsl_imm64(7, 6, 5)?;
    a.add_reg64(7, 7, 1)?;
    a.lsl_imm64(2, 5, 2)?;
    a.add_reg64(7, 7, 2)?;
    a.store(Width::Word, 8, 7, 0)?;
    a.add_imm64(6, 6, 1)?;
    a.b(lane)?;
    a.bind(lanes_done)?;
    a.add_imm64(5, 5, 1)?;
    a.b(head)?;
    a.bind(heads_done)?;
    // Sinks: lanes j < group from sinks[kv·group + j].
    a.load(Width::Dword, 1, 31, L_KV)?;
    a.load(Width::Dword, 2, 31, L_GROUP)?;
    a.mul_reg64(1, 1, 2)?;
    a.lsl_imm64(1, 1, 1)?;
    a.load(Width::Dword, 3, 31, L_SINKS)?;
    a.add_reg64(26, 1, 3)?;
    a.lsl_imm64(27, 2, 1)?;
    stage_span(a, entry, map.sinks, 26, 27)?;
    arena(a, 1, map.output)?; // eight FP32 sink lanes, zero beyond the group
    for offset in (0..32).step_by(8) { a.store(Width::Dword, 31, 1, offset)?; }
    a.load(Width::Dword, 2, 31, L_GROUP)?;
    let (sink, sinks_done) = (a.label(), a.label());
    a.bind(sink)?;
    a.cmp_imm64(2, 0)?;
    a.b_cond(Condition::Eq, sinks_done)?;
    a.load(Width::Half, 3, 0, 0)?;
    a.lsl_imm64(3, 3, 16)?;
    a.store(Width::Word, 3, 1, 0)?;
    a.add_imm64(0, 0, 2)?;
    a.add_imm64(1, 1, 4)?;
    a.sub_imm64(2, 2, 1)?;
    a.b(sink)?;
    a.bind(sinks_done)?;
    arena(a, 1, map.output)?;
    ldp_q_post(a, SINK[0], SINK[1], 1);
    // Accumulators.
    arena(a, 1, map.accumulators)?;
    for offset in (0..(4 * LANES * MAX_WIDTH) as u32).step_by(8) { a.store(Width::Dword, 31, 1, offset)?; }
    Ok(())
}

/// Scores of the selected slots of one chunk: lanes `bf16(Σ_l q·k · scale)`
/// in the score rows, and the peak.
fn chunk_scores(a: &mut RngdAssembler, map: &Arena) -> Result<(), String> {
    let (next, done) = (a.label(), a.label());
    arena(a, 26, map.pointers)?;
    arena(a, 27, map.scores)?;
    a.load(Width::Dword, 24, 31, L_NSEL)?;
    a.load(Width::Dword, 28, 31, L_D)?;
    a.lsr_imm64(28, 28, 3)?; // eight lanes a step
    a.bind(next)?;
    a.cmp_imm64(24, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.load(Width::Dword, 1, 26, 0)?; // slice
    arena(a, 2, map.transposed)?;
    a.emit_word(0x6f00_e400); // movi v0.2d, #0
    a.emit_word(0x6f00_e401);
    a.mov_reg64(3, 28)?;
    let step = a.label();
    a.bind(step)?;
    ldr_q_post(a, 16, 1, 16);
    widen(a, 4, 5, 16);
    for e in 0..8_u8 {
        let (k, lane) = (if e < 4 { 4 } else { 5 }, e % 4);
        ldp_q_post(a, 2, 3, 2);
        fmul_lane(a, 6, 2, k, lane);
        fmul_lane(a, 7, 3, k, lane);
        a.emit_word(three(0x4e20_d400, 0, 0, 6));
        a.emit_word(three(0x4e20_d400, 1, 1, 7));
    }
    a.sub_imm64(3, 3, 1)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Ne, step)?;
    a.emit_word(three(0x6e20_dc00, 0, 0, SCALE));
    a.emit_word(three(0x6e20_dc00, 1, 1, SCALE));
    round_bf16(a, 0, 6);
    round_bf16(a, 1, 6);
    a.emit_word(0xac81_0760 | 0); // stp q0, q1, [x27], #32
    // peak = score > peak ? score : peak.
    for (score, peak) in [(0, PEAK[0]), (1, PEAK[1])] {
        a.emit_word(three(0x6ea0_e400, 6, score, peak)); // fcmgt v6 = score > peak
        a.emit_word(three(0x6ea0_1c00, peak, score, 6)); // bit peak, score, v6
    }
    a.add_imm64(26, 26, 8)?;
    a.sub_imm64(24, 24, 1)?;
    a.b(next)?;
    a.bind(done)
}

/// `w = exp(s − peak)` over the selected rows of one chunk, `den += w` in
/// order.
fn chunk_weights(a: &mut RngdAssembler, map: &Arena) -> Result<(), String> {
    let (next, done) = (a.label(), a.label());
    arena(a, 27, map.scores)?;
    a.load(Width::Dword, 24, 31, L_NSEL)?;
    a.bind(next)?;
    a.cmp_imm64(24, 0)?;
    a.b_cond(Condition::Eq, done)?;
    ldr_q(a, 2, 27);
    a.add_imm64(1, 27, 16)?;
    ldr_q(a, 3, 1);
    a.emit_word(three(0x4ea0_d400, 2, 2, PEAK[0])); // fsub
    a.emit_word(three(0x4ea0_d400, 3, 3, PEAK[1]));
    exp8(a, &ELEMENTWISE_EXP, [2, 3]);
    a.emit_word(three(0x4e20_d400, DEN[0], DEN[0], 2));
    a.emit_word(three(0x4e20_d400, DEN[1], DEN[1], 3));
    a.emit_word(0xac81_0f62); // stp q2, q3, [x27], #32
    a.sub_imm64(24, 24, 1)?;
    a.b(next)?;
    a.bind(done)
}

/// `p = bf16(w / den)` and `acc[j][l] += p_j · v[l]` over the selected rows
/// of one chunk, sixteen lanes of l at a time.
fn chunk_values(a: &mut RngdAssembler, map: &Arena) -> Result<(), String> {
    // Probabilities in place.
    let (next, done) = (a.label(), a.label());
    arena(a, 27, map.scores)?;
    a.load(Width::Dword, 24, 31, L_NSEL)?;
    a.bind(next)?;
    a.cmp_imm64(24, 0)?;
    a.b_cond(Condition::Eq, done)?;
    ldr_q(a, 2, 27);
    a.add_imm64(1, 27, 16)?;
    ldr_q(a, 3, 1);
    a.emit_word(three(0x6e20_fc00, 2, 2, DEN[0])); // fdiv
    a.emit_word(three(0x6e20_fc00, 3, 3, DEN[1]));
    round_bf16(a, 2, 6);
    round_bf16(a, 3, 6);
    a.emit_word(0xac81_0f62); // stp q2, q3, [x27], #32
    a.sub_imm64(24, 24, 1)?;
    a.b(next)?;
    a.bind(done)?;
    // Heads j < group, quarters of sixteen lanes.
    a.store(Width::Dword, 31, 31, L_HEAD)?;
    let (head, heads_done) = (a.label(), a.label());
    a.bind(head)?;
    a.load(Width::Dword, 1, 31, L_HEAD)?;
    a.load(Width::Dword, 2, 31, L_GROUP)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cs, heads_done)?;
    a.store(Width::Dword, 31, 31, L_QUARTER)?;
    let (quarter, quarters_done) = (a.label(), a.label());
    a.bind(quarter)?;
    a.load(Width::Dword, 1, 31, L_QUARTER)?;
    a.lsl_imm64(1, 1, 4)?;
    a.load(Width::Dword, 2, 31, L_D)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cs, quarters_done)?;
    // X25 = &acc[j][16·quarter], X1 = lane byte offset of the value slice.
    a.load(Width::Dword, 3, 31, L_HEAD)?;
    a.lsl_imm64(3, 3, 8)?; // 64 lanes × 4 bytes a head
    arena(a, 25, map.accumulators)?;
    a.add_reg64(25, 25, 3)?;
    a.lsl_imm64(3, 1, 2)?;
    a.add_reg64(25, 25, 3)?;
    a.lsl_imm64(28, 1, 1)?; // value byte offset
    ldp_q_post(a, 0, 1, 25);
    ldp_q_post(a, 2, 3, 25);
    a.sub_imm64(25, 25, 64)?;
    arena(a, 26, map.pointers)?;
    arena(a, 27, map.scores)?;
    a.load(Width::Dword, 4, 31, L_HEAD)?;
    a.lsl_imm64(4, 4, 2)?;
    a.add_reg64(27, 27, 4)?; // p of head j
    a.load(Width::Dword, 24, 31, L_NSEL)?;
    let (row, rows_done) = (a.label(), a.label());
    a.bind(row)?;
    a.cmp_imm64(24, 0)?;
    a.b_cond(Condition::Eq, rows_done)?;
    a.load(Width::Dword, 5, 26, 0)?;
    a.add_reg64(5, 5, 28)?;
    ldp_q_post(a, 16, 18, 5);
    widen(a, 4, 5, 16);
    widen(a, 6, 7, 18);
    a.emit_word(0x4d40_c800 | (27 << 5) | 20); // ld1r {v20.4s}, [x27]
    for (acc, v) in [(0, 4), (1, 5), (2, 6), (3, 7)] {
        a.emit_word(three(0x6e20_dc00, v, v, 20)); // p · v
        a.emit_word(three(0x4e20_d400, acc, acc, v));
    }
    a.add_imm64(26, 26, 8)?;
    a.add_imm64(27, 27, 32)?;
    a.sub_imm64(24, 24, 1)?;
    a.b(row)?;
    a.bind(rows_done)?;
    a.emit_word(0xac81_0720); // stp q0, q1, [x25], #32
    a.emit_word(0xac81_0f22); // stp q2, q3, [x25], #32
    a.load(Width::Dword, 1, 31, L_QUARTER)?;
    a.add_imm64(1, 1, 1)?;
    a.store(Width::Dword, 1, 31, L_QUARTER)?;
    a.b(quarter)?;
    a.bind(quarters_done)?;
    a.load(Width::Dword, 1, 31, L_HEAD)?;
    a.add_imm64(1, 1, 1)?;
    a.store(Width::Dword, 1, 31, L_HEAD)?;
    a.b(head)?;
    a.bind(heads_done)
}

/// The three passes of KV head L_KV of line L_LINE and its output rows.
fn kv_group(a: &mut RngdAssembler, entry: Label, map: &Arena, stalled: Label) -> Result<(), String> {
    prepare_group(a, entry, map)?;
    vector_constants(a)?;
    a.load(Width::Dword, 1, 31, L_SCALE)?;
    splat_register(a, SCALE, 1);
    a.emit_word(0x4ea0_1c00 | (u32::from(SINK[0]) << 16) | (u32::from(SINK[0]) << 5) | u32::from(PEAK[0]));
    a.emit_word(0x4ea0_1c00 | (u32::from(SINK[1]) << 16) | (u32::from(SINK[1]) << 5) | u32::from(PEAK[1]));
    // Slice offset kv·D·2 within a slot row.
    a.load(Width::Dword, 1, 31, L_KV)?;
    a.load(Width::Dword, 2, 31, L_D)?;
    a.mul_reg64(1, 1, 2)?;
    a.lsl_imm64(1, 1, 1)?;
    a.store(Width::Dword, 1, 31, L_SLICE)?;
    // Pass 1: scores and the peak.
    let chunks = |a: &mut RngdAssembler, body: &dyn Fn(&mut RngdAssembler) -> Result<(), String>|
        -> Result<(), String>
    {
        let (next, done) = (a.label(), a.label());
        a.store(Width::Dword, 31, 31, L_K)?;
        a.bind(next)?;
        a.load(Width::Dword, 23, 31, L_K)?;
        a.load(Width::Dword, 1, 31, L_CHUNKS)?;
        a.cmp_reg64(23, 1)?;
        a.b_cond(Condition::Cs, done)?;
        body(a)?;
        a.load(Width::Dword, 23, 31, L_K)?;
        a.add_imm64(23, 23, 1)?;
        a.store(Width::Dword, 23, 31, L_K)?;
        a.b(next)?;
        a.bind(done)
    };
    chunks(a, &|a| {
        select_chunk(a, entry, map, L_KEYS, stalled)?;
        a.load(Width::Dword, 23, 31, L_K)?;
        arena(a, 1, map.counts)?;
        a.lsl_imm64(2, 23, 3)?;
        a.add_reg64(1, 1, 2)?;
        a.load(Width::Dword, 2, 31, L_NSEL)?;
        a.store(Width::Dword, 2, 1, 0)?;
        vector_constants(a)?;
        chunk_scores(a, map)?;
        a.load(Width::Dword, 23, 31, L_K)?;
        score_chunk(a, entry, map, true)
    })?;
    // den = exp(sink − peak).
    vector_constants(a)?;
    a.emit_word(three(0x4ea0_d400, DEN[0], SINK[0], PEAK[0]));
    a.emit_word(three(0x4ea0_d400, DEN[1], SINK[1], PEAK[1]));
    a.emit_word(0x4ea0_1c00 | (u32::from(DEN[0]) << 16) | (u32::from(DEN[0]) << 5) | 2);
    a.emit_word(0x4ea0_1c00 | (u32::from(DEN[1]) << 16) | (u32::from(DEN[1]) << 5) | 3);
    exp8(a, &ELEMENTWISE_EXP, [2, 3]);
    a.emit_word(0x4ea0_1c00 | (2 << 16) | (2 << 5) | u32::from(DEN[0]));
    a.emit_word(0x4ea0_1c00 | (3 << 16) | (3 << 5) | u32::from(DEN[1]));
    // Pass 2: weights and the denominator.
    chunks(a, &|a| {
        load_count(a, map)?;
        score_chunk(a, entry, map, false)?;
        vector_constants(a)?;
        chunk_weights(a, map)?;
        a.load(Width::Dword, 23, 31, L_K)?;
        score_chunk(a, entry, map, true)
    })?;
    // Pass 3: probabilities and the value sums.
    chunks(a, &|a| {
        load_count(a, map)?;
        score_chunk(a, entry, map, false)?;
        a.load(Width::Dword, 23, 31, L_K)?;
        select_chunk(a, entry, map, L_VALUES, stalled)?;
        vector_constants(a)?;
        chunk_values(a, map)
    })?;
    // Output rows: group heads × D values at line·Qh·D + kv·group·D.
    vector_constants(a)?;
    arena(a, 1, map.accumulators)?;
    arena(a, 3, map.output)?;
    a.load(Width::Dword, 4, 31, L_GROUP)?;
    let (head, heads_done) = (a.label(), a.label());
    a.bind(head)?;
    a.cmp_imm64(4, 0)?;
    a.b_cond(Condition::Eq, heads_done)?;
    a.load(Width::Dword, 6, 31, L_D)?;
    a.lsr_imm64(6, 6, 3)?;
    a.mov_reg64(2, 1)?;
    let lanes = a.label();
    a.bind(lanes)?;
    ldp_q_post(a, 0, 1, 2);
    narrow(a, 0, 1, 6, 7);
    str_q_post(a, 6, 3, 16);
    a.sub_imm64(6, 6, 1)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Ne, lanes)?;
    a.add_imm64(1, 1, (4 * MAX_WIDTH) as u16)?;
    a.sub_imm64(4, 4, 1)?;
    a.b(head)?;
    a.bind(heads_done)?;
    a.load(Width::Dword, 1, 31, L_LINE)?;
    a.load(Width::Dword, 2, 31, L_QUERY_BYTES)?;
    a.mul_reg64(1, 1, 2)?;
    a.load(Width::Dword, 2, 31, L_KV)?;
    a.load(Width::Dword, 3, 31, L_GROUP)?;
    a.mul_reg64(2, 2, 3)?;
    a.load(Width::Dword, 4, 31, L_D)?;
    a.mul_reg64(2, 2, 4)?;
    a.lsl_imm64(2, 2, 1)?;
    a.add_reg64(1, 1, 2)?;
    a.load(Width::Dword, 2, 31, L_OUTPUT)?;
    a.add_reg64(1, 1, 2)?;
    a.mul_reg64(3, 3, 4)?;
    a.lsl_imm64(3, 3, 1)?;
    arena(a, 2, map.output)?;
    copy(a, entry, 1, 2, 3)
}

// ---------------------------------------------------------------------------
// Selection by execution.

/// One generated attention problem in the source word order.
#[derive(Clone, Debug)]
pub struct AttentionCase {
    pub batch: usize,
    pub queries: usize,
    pub gather_width: usize,
    pub mask_width: usize,
    pub query_heads: usize,
    pub kv_heads: usize,
    pub head_width: usize,
    pub scale: f32,
    pub window: usize,
    pub slots: usize,
    pub query: Vec<u16>,
    pub gather: Vec<i32>,
    pub keys: Vec<u16>,
    pub values: Vec<u16>,
    pub mask: Vec<u8>,
    pub sinks: Vec<u16>,
}

impl AttentionCase {
    #[allow(clippy::too_many_arguments)]
    pub fn generate(seed: u64, batch: usize, queries: usize, gather_width: usize,
        mask_width: usize, query_heads: usize, kv_heads: usize, head_width: usize, window: usize,
        slots: usize) -> Self
    {
        let mut g = Generator::new(seed);
        let values = |count: usize, scale: f32, g: &mut Generator| -> Vec<u16> {
            (0..count).map(|_| bf16_bits(g.unit() * scale)).collect()
        };
        let query = values(batch * queries * query_heads * head_width, 1.0, &mut g);
        let keys = values(slots * kv_heads * head_width, 1.0, &mut g);
        let cache_values = values(slots * kv_heads * head_width, 1.0, &mut g);
        let sinks = values(query_heads, 2.0, &mut g);
        let gather = (0..batch * gather_width).map(|index| {
            // Mostly consecutive slots with a padding entry now and then.
            if g.below(9) == 0 { -1 } else { ((index * 3 + 1) % slots) as i32 }
        }).collect();
        let mask = (0..batch * queries * mask_width).map(|_| u8::from(g.below(5) != 0)).collect();
        Self { batch, queries, gather_width, mask_width, query_heads, kv_heads, head_width,
            scale: 0.125, window, slots, query, gather, keys, values: cache_values, mask, sinks }
    }
}

fn read_bf16(values: &[u16], index: usize) -> f32 { bf16_value(values[index]) }

fn exp(value: f32) -> f32 {
    wasm_direct_core::math::elementary::exponential(f64::from(value))
}

/// The source `attend` over one case: BF16 output [B·q, Qh·D].
pub fn reference(case: &AttentionCase) -> Vec<u16> {
    let (b, q, gw, mw) = (case.batch, case.queries, case.gather_width, case.mask_width);
    let (qh, kvh, d) = (case.query_heads, case.kv_heads, case.head_width);
    let group = qh / kvh;
    let (kv_width, query_width) = (kvh * d, qh * d);
    let lead = gw.saturating_sub(q);
    let mut output = vec![0_u16; b * q * query_width];
    let mut scores = vec![0.0_f32; mw];
    for sequence in 0..b {
        for row in 0..q {
            let origin = if case.window == 0 || mw >= gw { 0 } else {
                (lead + (row / case.window) * case.window).saturating_sub(case.window).min(gw - mw)
            };
            let line = sequence * q + row;
            let selected = |column: usize| -> Option<usize> {
                let entry = origin + column;
                if entry >= gw || case.mask[line * mw + column] == 0 { return None; }
                let slot = case.gather[sequence * gw + entry];
                (slot >= 0).then_some(slot as usize)
            };
            for head in 0..qh {
                let kv = head / group;
                let sink = read_bf16(&case.sinks, head);
                let mut peak = sink;
                for (column, score) in scores.iter_mut().enumerate() {
                    *score = match selected(column) {
                        Some(slot) => {
                            let mut dot = 0.0_f32;
                            for lane in 0..d {
                                dot += read_bf16(&case.query, line * query_width + head * d + lane)
                                    * read_bf16(&case.keys, slot * kv_width + kv * d + lane);
                            }
                            bf16_round(dot * case.scale)
                        }
                        None => f32::NEG_INFINITY,
                    };
                    if *score > peak { peak = *score; }
                }
                let mut denominator = exp(sink - peak);
                for score in scores.iter_mut() {
                    let weight = exp(*score - peak);
                    *score = weight;
                    denominator += weight;
                }
                for score in scores.iter_mut() { *score = bf16_round(*score / denominator); }
                for lane in 0..d {
                    let mut sum = 0.0_f32;
                    for (column, &score) in scores.iter().enumerate() {
                        if let Some(slot) = selected(column) {
                            sum += score * read_bf16(&case.values, slot * kv_width + kv * d + lane);
                        }
                    }
                    output[line * query_width + head * d + lane] = bf16_bits(sum);
                }
            }
        }
    }
    output
}

fn bytes16(values: &[u16]) -> Vec<u8> { values.iter().flat_map(|v| v.to_le_bytes()).collect() }

/// Run `record` as `attend(words)` on `case`.
pub fn run_attention(probe: &mut Probe, record: u32, case: &AttentionCase) -> Option<Vec<u16>> {
    let gather: Vec<u8> = case.gather.iter().flat_map(|v| v.to_le_bytes()).collect();
    let rows = case.batch * case.queries * case.query_heads * case.head_width;
    let addresses = [
        probe.place(&bytes16(&case.query)).ok()?,
        probe.place(&gather).ok()?,
        probe.place(&bytes16(&case.keys)).ok()?,
        probe.place(&bytes16(&case.values)).ok()?,
        probe.place(&case.mask).ok()?,
        probe.place(&bytes16(&case.sinks)).ok()?,
        probe.place(&vec![0_u8; 2 * rows]).ok()?,
        probe.place(&vec![0_u8; 4 * case.mask_width.max(1)]).ok()?,
    ];
    let mut words: Vec<u64> = addresses.to_vec();
    words.extend([case.batch, case.queries, case.gather_width, case.mask_width, case.query_heads,
        case.kv_heads, case.head_width].map(|v| v as u64));
    words.push(u64::from(case.scale.to_bits()));
    words.push(case.window as u64);
    let words = probe.place(&words.iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<_>>()).ok()?;
    probe.call(record, &[words])?;
    let bytes = probe.read(addresses[6], 2 * rows).ok()?;
    Some(bytes.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect())
}

/// The selection cases: a full mask (M = G) and a sliding mask (M < G,
/// window 2), two sequences of three query rows, four query heads over two
/// KV heads of width 16, each against [`reference`].
fn attention_case(probe: &mut Probe, record: u32) -> Option<bool> {
    let full = AttentionCase::generate(0x5a71 + u64::from(record), 2, 3, 10, 10, 4, 2, 16, 0, 24);
    let sliding = AttentionCase::generate(0x5a72 + u64::from(record), 2, 3, 7, 5, 4, 2, 16, 2, 24);
    Some(run_attention(probe, record, &full)? == reference(&full)
        && run_attention(probe, record, &sliding)? == reference(&sliding))
}

/// The attention records of a closure: one integer argument, the
/// exponential reached, the generated cases equal to [`reference`].
pub fn find_attention(image: &polytime::RuntimeImage, polyasm: &[u8], closure: &[u32]) -> Vec<u32> {
    let polyasm = std::sync::Arc::new(polyasm.to_vec());
    let mut found = Vec::new();
    for &record in closure {
        let Some(shape) = signature(image, record) else { continue };
        if shape.integers != 1 || shape.floats != 0 || shape.returns != 0 { continue; }
        let opcodes = reached_opcodes(image, record);
        if !(opcodes.contains(&Opcode::Fexp32) && opcodes.contains(&Opcode::Fmul32)) { continue; }
        if run_case(&polyasm, CASE_LIMIT, move |probe| attention_case(probe, record)) {
            found.push(record);
        }
    }
    found
}

/// Leaf lowering of the closure's sink-attention record. A stage's optional
/// `attention` object names `max_columns`, the largest mask width M.
#[derive(Clone, Debug, Default)]
pub struct SinkAttentionLeaves;

impl LeafLowering for SinkAttentionLeaves {
    fn name(&self) -> &str { "sink attention" }

    fn stage_key(&self) -> Option<&str> { Some("attention") }

    fn lower(&self, context: &LeafContext<'_>) -> Result<LeafLowered, String> {
        let mut plan = AttentionPlan::default();
        if let Some(columns) = context.stage.get("attention").and_then(|object| object.get("max_columns"))
            .and_then(|value| value.as_u64()) { plan.max_columns = columns; }
        let mut bodies = Vec::new();
        let mut workspace_bytes = 0;
        let mut records = find_attention(context.image, context.polyasm_bytes, context.closure);
        // The stage root that only forwards its words keeps its body when
        // the record it calls answers the cases.
        if records.len() > 1 { records.retain(|&record| record != context.root_record); }
        for record in records {
            let task = emit_attention(&plan, context.workspace_offset)?;
            workspace_bytes = plan.workspace_bytes();
            bodies.push(LeafBody { record, task, native_stack_bytes: plan.stack_bytes() });
        }
        Ok(LeafLowered { bodies, workspace_bytes })
    }
}
